#!/usr/bin/env bash
# Builds the pinned guest kernel in a pinned container, for the processor of this machine or for KERNEL_ARCH (x86_64,
# aarch64). The same deploy/versions.env and moat.config give the same bytes. Needs docker or podman, about 2 GB of disk
# and some minutes.
#
#   deploy/kernel/build.sh [OUT_DIR]      default OUT_DIR: ${XDG_CACHE_HOME:-~/.cache}/moat/artifacts
#
# Writes vmlinux-$KERNEL_VERSION-$KERNEL_BUILD and its configuration (.config) to OUT_DIR, with -aarch64 at the end for
# that one, and compares the kernel with KERNEL_SHA256_*. Does nothing when the pinned kernel is already there.
# DOCKER=podman picks the engine, DOCKER_RUN_ARGS adds arguments to its run command.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
set -a
# shellcheck source=../versions.env
. "$root/deploy/versions.env"
set +a
out=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/moat/artifacts}
mkdir -p "$out"
out=$(cd "$out" && pwd)
docker=${DOCKER:-$(command -v docker >/dev/null && echo docker || echo podman)}
KERNEL_ARCH=${KERNEL_ARCH:-$(uname -m)}
name=vmlinux-$KERNEL_VERSION-$KERNEL_BUILD
case $KERNEL_ARCH in
  x86_64) platform=linux/amd64 config_sha256=$KERNEL_CONFIG_SHA256_X86_64 kernel_sha256=$KERNEL_SHA256_X86_64 ;;
  aarch64 | arm64) # Linux and macOS have different names for it.
    KERNEL_ARCH=aarch64 name=$name-aarch64
    platform=linux/arm64 config_sha256=$KERNEL_CONFIG_SHA256_AARCH64 kernel_sha256=$KERNEL_SHA256_AARCH64
    ;;
  *) echo "kernel: no guest kernel for $KERNEL_ARCH" >&2; exit 1 ;;
esac
export KERNEL_ARCH
source=linux-$KERNEL_VERSION.tar.xz
config=microvm-kernel-ci-$KERNEL_ARCH-${KERNEL_VERSION%.*}.config

sha256() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | awk '{print $1}'; }

if [ -f "$out/$name" ] && [ "$(sha256 "$out/$name")" = "$kernel_sha256" ]; then
  exit 0
fi

# download URL FILE SHA256: keeps FILE if it is already the right one.
download() {
  if [ ! -f "$2" ] || [ "$(sha256 "$2")" != "$3" ]; then
    curl -fsSL -o "$2.part" "$1"
    [ "$(sha256 "$2.part")" = "$3" ] || { echo "kernel: $1 does not have the pinned checksum" >&2; exit 1; }
    mv "$2.part" "$2"
  fi
}
download "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_VERSION%%.*}.x/$source" "$out/$source" "$KERNEL_SOURCE_SHA256"
download "https://raw.githubusercontent.com/firecracker-microvm/firecracker/$FIRECRACKER_VERSION/resources/guest_configs/$config" \
  "$out/$config" "$config_sha256"

# The output goes through a pipe, so the container needs no writable mount and the files belong to the caller.
work=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
# shellcheck disable=SC2086 # DOCKER_RUN_ARGS is a list
"$docker" run --rm --platform "$platform" ${DOCKER_RUN_ARGS:-} \
  -v "$out/$source:/in/linux.tar.xz:ro" -v "$out/$config:/in/base.config:ro" \
  -v "$root/deploy/kernel/moat.config:/in/moat.config:ro" -v "$root/deploy/kernel/container-build.sh:/in/build.sh:ro" \
  -e KERNEL_ARCH -e KERNEL_BUILD -e KERNEL_DEBIAN_SNAPSHOT \
  "$KERNEL_BUILD_IMAGE" bash /in/build.sh | tar -xf - -C "$work"

mv "$work/config" "$out/$name.config"
mv "$work/vmlinux" "$out/$name"
got=$(sha256 "$out/$name")
echo "kernel: $out/$name"
echo "kernel: sha256 $got"
if [ "$got" != "$kernel_sha256" ]; then
  echo "kernel: this is not the checksum in deploy/versions.env (${kernel_sha256:-empty})" >&2
  exit 1
fi
