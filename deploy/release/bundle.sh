#!/usr/bin/env bash
# Packs what `make parts` has made into the bundle of a release, with the scripts that install it and the licenses of
# everything in it.
#
#   deploy/release/bundle.sh DIST SOURCES OUT_DIR
#
# SOURCES is what sources.sh has fetched. Runs in the directory of the source, on the system the bundle is for.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../versions.env
. "$root/deploy/versions.env"
dist=$1 sources=$2 out=$3
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
case $(uname -s) in
  Darwin) system=macos-aarch64 target=aarch64-apple-darwin init=aarch64-unknown-linux-musl programs="moatvm" ;;
  *) system=linux-x86_64 target=x86_64-unknown-linux-gnu init=x86_64-unknown-linux-musl programs="moatvm moatvm-vmd" ;;
esac
name=moat-$version-$system

work=$(mktemp -d "$out/bundle.XXXXXX")
trap 'rm -rf "$work"' EXIT
bundle=$work/$name
mkdir "$bundle"
cp -R "$dist/bin" "$dist/lib" "$bundle/"
cp "$root/LICENSE" "$root/NOTICE" "$root/CHANGELOG.md" "$bundle/"
cp "$root/deploy/release/README.txt" "$bundle/README"
# In the places they have in the repository, so that they work the same.
mkdir "$bundle/deploy"
cp -R "$root/images" "$bundle/"
cp "$root/deploy/build-image.sh" "$root/deploy/build-images.sh" "$bundle/deploy/"
[ "$system" != linux-x86_64 ] || cp -R "$root/deploy/install.sh" "$root/deploy/systemd" "$bundle/deploy/"

licenses=$bundle/licenses
mkdir "$licenses"
# from ARCHIVE FILE NAME: a license out of a source archive.
from() { mkdir -p "$licenses/$(dirname "$3")"; tar -xJOf "$sources/$1.tar.xz" "$1/$2" > "$licenses/$3"; }
from "linux-$KERNEL_VERSION" COPYING linux/COPYING
from "linux-$KERNEL_VERSION" LICENSES/preferred/GPL-2.0 linux/GPL-2.0
from "linux-$KERNEL_VERSION" LICENSES/exceptions/Linux-syscall-note linux/Linux-syscall-note
from "e2fsprogs-$E2FSPROGS_VERSION" NOTICE e2fsprogs/NOTICE
from "libarchive-$LIBARCHIVE_VERSION" COPYING libarchive/COPYING
[ ! -d "$dist/licenses/firecracker" ] || cp -R "$dist/licenses/firecracker" "$licenses/"
# The standard library of Rust, and musl, which is in moat-init.
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$licenses/rust-standard-library.html"

# The crates in the programs, with the files that each brings.
crates() {
  for program in $programs; do
    cargo tree --locked -p "$program" -e normal --target "$target" --prefix none -f '{p}|{l}'
  done
  cargo tree --locked -p moatvm-init -e normal --target "$init" --prefix none -f '{p}|{l}'
}
(cd "$root" && crates) | sed 's/ (\*)$//' | sort -u > "$work/crates"
while IFS='|' read -r package license; do
  # Our own have a path, and lines between the trees are empty.
  case $package in '' | *"($root"*) continue ;; esac
  crate=${package%% *} rest=${package#* v}
  # One directory per registry, and `cargo package` makes one of its own.
  from=
  for dir in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$crate-${rest%% *}"; do
    [ ! -d "$dir" ] || from=$dir
  done
  [ -n "$from" ] || { echo "bundle: the source of $crate ${rest%% *} is not there" >&2; exit 1; }
  to=$licenses/crates/$crate-${rest%% *}
  mkdir -p "$to"
  find "$from" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' \
    -o -iname 'unlicense*' \) -exec cp {} "$to/" \;
  # These crates name the MIT license, but the file is only in their repository, https://github.com/madsmtm/objc2.
  case $crate in objc2 | objc2-* | block2 | dispatch2) cp "$root/deploy/release/licenses/objc2-MIT.txt" "$to/LICENSE-MIT.txt" ;; esac
  [ -n "$(ls "$to")" ] || { echo "bundle: $crate has no license file" >&2; exit 1; }
  echo "$crate ${rest%% *}: $license" >> "$licenses/crates/LIST"
done < "$work/crates"

# Nothing in a bundle depends on who has made it, and with GNU tar the same files give the same bytes.
chmod -R u=rwX,go=rX "$bundle"
if [[ $(tar --version) == *GNU* ]]; then
  tar -cf - --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -C "$work" "$name" |
    gzip -9n > "$out/$name.tar.gz"
else
  COPYFILE_DISABLE=1 tar -cf - --uid 0 --gid 0 --uname '' --gname '' --no-xattrs -C "$work" "$name" |
    gzip -9n > "$out/$name.tar.gz"
fi
