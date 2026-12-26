#!/usr/bin/env bash
# Builds one of the images in images/Dockerfile as an OCI layout, a directory that `moat run --image DIR` takes. It is
# also left in the engine as localhost/moat-NAME, for images that are based on it. Needs docker (with buildx) or podman.
#
#   deploy/build-image.sh NAME OUT_DIR
#
# The image is for the processor of this machine. DOCKER=podman picks the engine. OUT_DIR is replaced if it is an OCI
# layout already.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
name=$1
out=$2
docker=${DOCKER:-$(command -v docker >/dev/null && echo docker || echo podman)}

if [ -e "$out" ] && [ ! -f "$out/oci-layout" ]; then
  echo "build-image: $out exists and is not an OCI layout" >&2
  exit 1
fi
mkdir -p "$(dirname "$out")"
work=$(mktemp -d "$(dirname "$out")/image.XXXXXX")
trap 'rm -rf "$work"' EXIT

case $(uname -m) in
  aarch64 | arm64) platform=linux/arm64 ;;
  *) platform=linux/amd64 ;;
esac
build=(--platform "$platform" --target "$name" -t "localhost/moat-$name" "$root/images")
case $(basename "$docker") in
  podman*)
    "$docker" build "${build[@]}"
    "$docker" save --format oci-dir -o "$work/layout" "localhost/moat-$name"
    ;;
  *)
    # The second one finds everything in the cache of the first.
    "$docker" buildx build --provenance=false --output "type=oci,tar=false,dest=$work/layout" "${build[@]}"
    "$docker" buildx build --provenance=false --load "${build[@]}"
    ;;
esac
rm -rf "$out"
mv "$work/layout" "$out"
echo "build-image: $out"
