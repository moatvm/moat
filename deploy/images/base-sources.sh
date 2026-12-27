#!/usr/bin/env bash
# Fetches the source of every Debian package in the image `base`, in exactly the versions that are in it, and of what
# those were built with and have parts of. Many of them are under the GPL, so whoever passes the image on has to offer it
# (docs/release.md).
#
#   deploy/images/base-sources.sh IMAGE OUT_DIR
#
# IMAGE is there for all PLATFORMS (default: linux/amd64 linux/arm64). OUT_DIR is empty or from an earlier call, and gets a
# directory for each source package. In `packages` is which binary packages come from which source. What is there already
# is kept if it is right. Files come from Debian's mirrors or, if they are gone there, from snapshot.debian.org, which has
# all that ever were. This fails if anything is missing. Needs docker with the image store of containerd.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
image=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
docker=${DOCKER:-docker}
platforms=${PLATFORMS:-linux/amd64 linux/arm64}

if [ -n "$(ls -A "$out")" ] && [ ! -f "$out/sources" ]; then
  echo "sources: $out has something else in it" >&2
  exit 1
fi
# What earlier calls have put there, also one that has failed.
cat "$out/sources" "$out/sources.old" 2>/dev/null | sort -u >"$out/sources.new" || true
mv "$out/sources.new" "$out/sources.old"

# shellcheck disable=SC2086 # PLATFORMS is a list
"$docker" save "$image" |
  "$docker" run --rm -i --network none -v "$root/deploy/images/packages.py:/packages.py:ro" "$image" \
    python3 -I /packages.py $platforms >"$out/packages.new"
mv "$out/packages.new" "$out/packages"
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

# Sources of an earlier image do not belong to this one. Nothing else is removed.
comm -23 "$out/sources.old" "$out/sources" | while read -r source version; do
  rm -rf "${out:?}/${source}_${version//:/%3a}"
done
rm "$out/sources.old"
echo "sources: $(wc -l <"$out/sources" | tr -d ' ') source packages in $out"
