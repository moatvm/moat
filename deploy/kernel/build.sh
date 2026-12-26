#!/usr/bin/env bash
# Builds the pinned guest kernel (vmlinux, x86_64) in a pinned container. The same deploy/versions.env and moat.config
# give the same bytes. Needs docker or podman, about 2 GB of disk and some minutes.
#
#   deploy/kernel/build.sh [OUT_DIR]      default OUT_DIR: ${XDG_CACHE_HOME:-~/.cache}/moat/artifacts
#
# Writes vmlinux-$KERNEL_VERSION-$KERNEL_BUILD and its configuration (.config) to OUT_DIR and compares the kernel with
# KERNEL_VMLINUX_SHA256. Does nothing when the pinned kernel is already there. DOCKER=podman picks the engine,
# DOCKER_RUN_ARGS adds arguments to its run command.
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
name=vmlinux-$KERNEL_VERSION-$KERNEL_BUILD
source=linux-$KERNEL_VERSION.tar.xz
config=microvm-kernel-ci-x86_64-${KERNEL_VERSION%.*}.config

sha256() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | awk '{print $1}'; }

if [ -f "$out/$name" ] && [ "$(sha256 "$out/$name")" = "$KERNEL_VMLINUX_SHA256" ]; then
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
  "$out/$config" "$KERNEL_CONFIG_SHA256"

# The output goes through a pipe, so the container needs no writable mount and the files belong to the caller.
work=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
# shellcheck disable=SC2086 # DOCKER_RUN_ARGS is a list
"$docker" run --rm --platform linux/amd64 ${DOCKER_RUN_ARGS:-} \
  -v "$out/$source:/in/linux.tar.xz:ro" -v "$out/$config:/in/base.config:ro" \
  -v "$root/deploy/kernel/moat.config:/in/moat.config:ro" -v "$root/deploy/kernel/container-build.sh:/in/build.sh:ro" \
  -e KERNEL_BUILD -e KERNEL_DEBIAN_SNAPSHOT \
  "$KERNEL_BUILD_IMAGE" bash /in/build.sh | tar -xf - -C "$work"

mv "$work/config" "$out/$name.config"
mv "$work/vmlinux" "$out/$name"
got=$(sha256 "$out/$name")
echo "kernel: $out/$name"
echo "kernel: sha256 $got"
if [ "$got" != "$KERNEL_VMLINUX_SHA256" ]; then
  echo "kernel: this is not KERNEL_VMLINUX_SHA256 in deploy/versions.env (${KERNEL_VMLINUX_SHA256:-empty})" >&2
  exit 1
fi
