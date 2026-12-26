#!/usr/bin/env bash
# Builds one of the images in images/ as an OCI layout, a directory that `moat run --image oci:DIR` takes. Needs docker
# (with buildx) or podman.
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
case $(basename "$docker") in
  podman*)
    "$docker" build --platform "$platform" -t "localhost/moat-$name" "$root/images/$name"
    "$docker" save --format oci-dir -o "$work/layout" "localhost/moat-$name"
    ;;
  *)
    "$docker" buildx build --platform "$platform" --provenance=false \
      --output "type=oci,tar=false,dest=$work/layout" "$root/images/$name"
    ;;
esac
rm -rf "$out"
mv "$work/layout" "$out"
echo "build-image: $out"
