#!/usr/bin/env bash
# Builds the pinned mke2fs (deploy/versions.env), the program that makes the root file systems. Moat brings its own,
# because it has to read an archive: distributions have versions that cannot, or build it without libarchive. Needs a C
# compiler, make and Git, and takes about a minute.
#
#   deploy/build-mke2fs.sh [OUT_DIR]      default OUT_DIR: ${XDG_CACHE_HOME:-~/.cache}/moat/artifacts
#
# Writes mke2fs to OUT_DIR, which needs nothing but the C library, and debugfs and e2fsck, with which the tests look at
# what it has made: macOS has neither. Does nothing when they are there in the pinned version.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=versions.env
. "$root/deploy/versions.env"
out=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/moat/artifacts}
mkdir -p "$out"
out=$(cd "$out" && pwd)

sha256() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | awk '{print $1}'; }

patch=$root/deploy/mke2fs.patch
# This script is part of the version: it decides what is built in.
version="$E2FSPROGS_SHA256 $LIBARCHIVE_SHA256 $(sha256 "$patch") $(sha256 "$root/deploy/build-mke2fs.sh")"
stamp=$out/mke2fs.version
if [ -x "$out/mke2fs" ] && [ -x "$out/debugfs" ] && [ -x "$out/e2fsck" ] && [ "$(cat "$stamp" 2>/dev/null)" = "$version" ]; then
  exit 0
fi

work=$(mktemp -d "$out/mke2fs.XXXXXX")
trap 'rm -rf "$work"' EXIT

# source_of NAME URL SHA256: unpacks the source into $work/NAME.
source_of() {
  curl -fsSL -o "$work/$1.tar.xz" "$2"
  if [ "$(sha256 "$work/$1.tar.xz")" != "$3" ]; then
    echo "build-mke2fs: $2 does not have the pinned checksum" >&2
    exit 1
  fi
  mkdir "$work/$1"
  tar -xJf "$work/$1.tar.xz" -C "$work/$1" --strip-components=1
}
source_of libarchive "https://www.libarchive.org/downloads/libarchive-$LIBARCHIVE_VERSION.tar.xz" "$LIBARCHIVE_SHA256"
source_of e2fsprogs \
  "https://cdn.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v$E2FSPROGS_VERSION/e2fsprogs-$E2FSPROGS_VERSION.tar.xz" \
  "$E2FSPROGS_SHA256"

# Git would leave out the files if it found a repository around them.
(cd "$work/e2fsprogs" && GIT_CEILING_DIRECTORIES=$work git apply "$patch")

jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
build() {
  # Without the random name of this directory in the programs, so that the same source gives the same bytes.
  export CFLAGS="-O2 -ffile-prefix-map=$work=/build"
  # Only what reads an archive that is not compressed, so no other library is needed.
  cd "$work/libarchive"
  ./configure --prefix="$work/lib" --disable-shared --enable-static --disable-bsdtar --disable-bsdcat \
    --disable-bsdcpio --disable-bsdunzip --disable-acl --disable-xattr --without-zlib --without-bz2lib \
    --without-libb2 --without-iconv --without-lz4 --without-zstd --without-lzma --without-cng --without-openssl \
    --without-xml2 --without-expat --without-mbedtls --without-nettle
  make -j"$jobs"
  make install
  # Without pkg-config, which would find the system's libarchive first.
  cd "$work/e2fsprogs"
  ./configure PKG_CONFIG=false CPPFLAGS="-I$work/lib/include" LDFLAGS="-L$work/lib/lib" --with-libarchive=direct \
    --enable-libuuid --enable-libblkid --disable-nls --disable-imager --disable-resizer \
    --disable-defrag --disable-e2initrd-helper --disable-uuidd --disable-fuse2fs --disable-tdb
  make -j"$jobs" libs
  make -C misc mke2fs
  make -C debugfs debugfs
  make -C e2fsck e2fsck
  # Moat gives it an archive, so one that has ended up without libarchive must not pass.
  touch "$work/disk"
  misc/mke2fs -q -F -t ext4 -d - "$work/disk" 8M </dev/null
}
echo "build-mke2fs: building e2fsprogs $E2FSPROGS_VERSION with libarchive $LIBARCHIVE_VERSION"
# Not `if ! build`: in a condition bash goes on after a command that failed.
set +e
(set -e; build) >"$work/log" 2>&1
status=$?
set -e
if [ "$status" != 0 ]; then
  tail -n 40 "$work/log" >&2
  exit 1
fi

for program in debugfs/debugfs e2fsck/e2fsck misc/mke2fs; do
  strip "$work/e2fsprogs/$program"
  # With a rename, because another build may use the one that is there.
  mv "$work/e2fsprogs/$program" "$out/"
done
echo "$version" > "$stamp"
echo "build-mke2fs: $out/mke2fs"
