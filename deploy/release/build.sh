#!/usr/bin/env bash
# Builds the bundle of a release for this system, from the commit that is checked out (docs/release.md).
#
#   deploy/release/build.sh OUT_DIR      make release
#
# Writes moat-VERSION-linux-x86_64.tar.gz or moat-VERSION-macos-aarch64.tar.gz to OUT_DIR, the same for moat-web, and on
# Linux also moat-VERSION-sources.tar. On Linux everything is compiled in a pinned container, with a C library that is old enough
# for the distributions a release is for. Needs docker or podman on both systems, for the guest kernel.
#
# DOCKER=podman picks the engine, DOCKER_RUN_ARGS adds arguments to its run command. ARTIFACTS is where the guest kernel
# is built and kept, as in the Makefile.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
artifacts=${ARTIFACTS:-${XDG_CACHE_HOME:-$HOME/.cache}/moat/artifacts}
mkdir -p "$artifacts"
artifacts=$(cd "$artifacts" && pwd)

if [ -n "$(git -C "$root" status --porcelain)" ]; then
  echo "release: there are changes that are not committed" >&2
  exit 1
fi
case $(uname -s)-$(uname -m) in
  Linux-x86_64 | Darwin-arm64) ;;
  *) echo "release: there are no releases for $(uname -s) on $(uname -m)" >&2; exit 1 ;;
esac

work=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
# The commit, not the directory: nothing that lies around gets into a release.
mkdir "$work/src" "$work/out"
git -C "$root" archive --format=tar HEAD | tar -xf - -C "$work/src"
SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct)
export SOURCE_DATE_EPOCH

"$work/src/deploy/kernel/build.sh" "$artifacts"
"$work/src/deploy/release/sources.sh" "$artifacts/sources"

# shellcheck source=../versions.env
. "$root/deploy/versions.env"
# Only the kernel comes from the cache, because its checksum says what it is. What else is in there may have been built
# for this machine alone.
mkdir "$work/artifacts"
kernel=vmlinux-$KERNEL_VERSION-$KERNEL_BUILD
[ "$(uname -s)" = Linux ] || kernel=$kernel-aarch64
cp "$artifacts/$kernel" "$work/artifacts/"

if [ "$(uname -s)" = Darwin ]; then
  # mise reads the mise.toml of the source, which is that of the commit, and the ones above it, and wants to know that
  # they are trusted.
  export MISE_TRUSTED_CONFIG_PATHS=$root:$work/src
  # The oldest macOS that docs/vm-macos.md names.
  export MACOSX_DEPLOYMENT_TARGET=26.0
  # The messages of a panic have the path of the source, which is nobody's business.
  export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=$work=/moat"
  make -C "$work/src" parts web ARTIFACTS="$work/artifacts" DIST="$work/dist"
  "$work/src/deploy/release/bundle.sh" "$work/dist" "$artifacts/sources" "$work/out"
else
  docker=${DOCKER:-$(command -v docker >/dev/null && echo docker || echo podman)}
  # The kernel is in its place already, so no container has to be started from inside of this one. The source goes in as
  # an archive and the bundle comes out as one, so there are no files of another user here.
  # shellcheck disable=SC2086 # DOCKER_RUN_ARGS is a list
  tar -cf - -C "$work" src artifacts -C "$artifacts" sources |
    "$docker" run --rm -i --platform linux/amd64 ${DOCKER_RUN_ARGS:-} -e SOURCE_DATE_EPOCH \
      -e RELEASE_DEBIAN_SNAPSHOT="$RELEASE_DEBIAN_SNAPSHOT" -e RUSTUP_VERSION="$RUSTUP_VERSION" \
      -e RUSTUP_SHA256="$RUSTUP_SHA256" "$RELEASE_BUILD_IMAGE" \
      bash -c 'mkdir /moat && tar -xf - --no-same-owner -C /moat && exec bash /moat/src/deploy/release/container-build.sh' |
    tar -xf - -C "$work/out"
fi
for file in "$work"/out/*; do
  mv -f "$file" "$out/"
  echo "release: $out/$(basename "$file")"
done
