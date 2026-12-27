#!/usr/bin/env bash
# Fetches the source of the programs in a release that are under the GPL, the guest kernel and mke2fs, with the checksums
# in deploy/versions.env. Their licenses go into the bundle, and all of it into moat-VERSION-sources.tar.
#
#   deploy/release/sources.sh OUT_DIR
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../versions.env
. "$root/deploy/versions.env"
out=$1
mkdir -p "$out"

sha256() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | awk '{print $1}'; }

# fetch URL SHA256: keeps the file if it is already the right one.
wanted=" "
fetch() {
  name=${1##*/}
  wanted="$wanted$name "
  if [ ! -f "$out/$name" ] || [ "$(sha256 "$out/$name")" != "$2" ]; then
    curl -fsSL -o "$out/$name.part" "$1"
    [ "$(sha256 "$out/$name.part")" = "$2" ] || { echo "sources: $1 does not have the pinned checksum" >&2; exit 1; }
    mv "$out/$name.part" "$out/$name"
  fi
}
kernel_org=https://cdn.kernel.org/pub/linux/kernel
configs=https://raw.githubusercontent.com/firecracker-microvm/firecracker/$FIRECRACKER_VERSION/resources/guest_configs
fetch "$kernel_org/v${KERNEL_VERSION%%.*}.x/linux-$KERNEL_VERSION.tar.xz" "$KERNEL_SOURCE_SHA256"
fetch "$configs/microvm-kernel-ci-x86_64-${KERNEL_VERSION%.*}.config" "$KERNEL_CONFIG_SHA256_X86_64"
fetch "$configs/microvm-kernel-ci-aarch64-${KERNEL_VERSION%.*}.config" "$KERNEL_CONFIG_SHA256_AARCH64"
fetch "$kernel_org/people/tytso/e2fsprogs/v$E2FSPROGS_VERSION/e2fsprogs-$E2FSPROGS_VERSION.tar.xz" "$E2FSPROGS_SHA256"
fetch "https://www.libarchive.org/downloads/libarchive-$LIBARCHIVE_VERSION.tar.xz" "$LIBARCHIVE_SHA256"

# Older versions from an earlier release do not belong to this one.
for file in "$out"/*; do
  case $wanted in *" ${file##*/} "*) ;; *) rm -rf "$file" ;; esac
done
