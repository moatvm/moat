#!/usr/bin/env bash
# Fetches the source of every Debian package in the image `base`, in exactly the versions that are in it. Many of them are
# under the GPL, so whoever passes the image on has to offer it (docs/release.md).
#
#   deploy/images/base-sources.sh IMAGE OUT_DIR
#
# IMAGE is there for all PLATFORMS (default: linux/amd64 linux/arm64). OUT_DIR gets a directory for each source package,
# and in `packages` which binary packages come from which source. What is there already is kept if it is right. Files come
# from Debian's mirrors or, if they are gone there, from snapshot.debian.org, which has all that ever were. This fails if
# anything is missing. Needs docker.
set -euo pipefail

image=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
docker=${DOCKER:-docker}
platforms=${PLATFORMS:-linux/amd64 linux/arm64}

# One line for each binary package: name, version, architecture, its source and the version of that. Then one for each
# source that something in there was built with and has parts of.
# shellcheck disable=SC2016 # these are fields of dpkg
list='dpkg-query -W -f "package \${Package} \${Version} \${Architecture} \${source:Package} \${source:Version}\n"
  dpkg-query -W -f "\${Built-Using}, \${Static-Built-Using}\n" | tr "," "\n" |
    sed -n "s/^ *\([^ ]*\) (= \([^)]*\)).*/built-using - - - \1 \2/p"'
: >"$out/packages.new"
for platform in $platforms; do
  "$docker" run --rm --platform "$platform" --network none "$image" sh -c "$list" >>"$out/packages.new"
done
sort -u "$out/packages.new" >"$out/packages"
rm "$out/packages.new"
awk '{ print $5, $6 }' "$out/packages" | sort -u >"$out/sources"

# The image has all that this needs: curl, jq and sha1sum. It runs as whoever has called this, so that the files are theirs.
"$docker" run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$out:/out" -w /out "$image" bash -s <<'FETCH'
set -euo pipefail

fetch_source() {
  set -euo pipefail
  source=$1 version=$2
  # A version can have a colon, which is no good in the name of a file on every system.
  dir=${source}_${version//:/%3a}
  mkdir -p "$dir"
  fail() { echo "sources: $source $version: $1" >&2; exit 1; }
  get() { curl -fsSL --retry 6 --retry-all-errors --connect-timeout 20 --max-time 900 "$@"; }

  # The .dsc names all other files. It has the version without the epoch in its name.
  dsc=${source}_${version#*:}.dsc
  read -r sha1 archive path < <(
    get "https://snapshot.debian.org/mr/package/$source/$version/srcfiles?fileinfo=1" |
      jq -r --arg dsc "$dsc" '[.fileinfo | to_entries[] | .key as $sha1 | .value[] | select(.name == $dsc) |
        [$sha1, .archive_name, .path]] | sort_by(.[1]) | first // empty | join(" ")'
  ) || fail "snapshot.debian.org does not know it"
  sum() { "$1" <"$dir/$2" | cut -d' ' -f1; }
  if [ ! -f "$dir/$dsc" ] || [ "$(sum sha1sum "$dsc")" != "$sha1" ]; then
    get -o "$dir/$dsc" "https://snapshot.debian.org/file/$sha1"
    [ "$(sum sha1sum "$dsc")" = "$sha1" ] || fail "$dsc is not what Debian has published"
  fi

  files() { awk -v sums="Checksums-$1:" '$0 ~ /^[^ ]/ { on = ($1 == sums); next } on { print $1, $3 }' "$dir/$dsc"; }
  [ -n "$(files Sha256)" ] || fail "$dsc names no files"
  while read -r sha256 name; do
    case $name in */* | .*) fail "$dsc names '$name'" ;; esac
    is_right() { [ -f "$dir/$name" ] && [ "$(sum sha256sum "$name")" = "$sha256" ]; }
    is_right && continue
    # The mirrors are faster, but have only what is in Debian now.
    curl -fsSL --connect-timeout 20 --max-time 900 -o "$dir/$name" "https://deb.debian.org/$archive$path/$name" 2>/dev/null &&
      is_right && continue
    sha1=$(files Sha1 | awk -v name="$name" '$2 == name { print $1 }')
    [ -n "$sha1" ] || fail "$dsc has no SHA-1 of $name"
    get -o "$dir/$name" "https://snapshot.debian.org/file/$sha1"
    is_right || fail "$name is not what $dsc says"
  done < <(files Sha256)
}
export -f fetch_source
# Not more at once: snapshot.debian.org is slow with whoever asks a lot.
xargs -P 6 -n 2 bash -c 'fetch_source "$@" || exit 255' fetch </out/sources
FETCH

# Sources of an earlier image do not belong to this one.
for dir in "$out"/*/; do
  dir=$(basename "$dir")
  version=${dir#*_}
  grep -qxF "${dir%%_*} ${version//%3a/:}" "$out/sources" || rm -rf "${out:?}/$dir"
done
echo "sources: $(wc -l <"$out/sources" | tr -d ' ') source packages in $out"
