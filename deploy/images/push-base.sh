#!/usr/bin/env bash
# Builds the image `base` of images/Dockerfile for all processors that Moat runs on. With --push it goes to GitHub's
# registry. Only the maintainer does that (docs/release.md).
#
#   deploy/images/push-base.sh TAG [--push]        TAG is a date such as 20261227, or 20261227-2
#
# Says at the end which digest it has. That is what `moat` has compiled in, and it must never be deleted. Needs docker with
# the image store of containerd, which can hold an image for more than one processor, and a login to ghcr.io for --push.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tag=$1
push=${2:-}
docker=${DOCKER:-docker}
image=${REGISTRY:-ghcr.io/moatvm}/base:$tag

fail() {
  echo "push-base: $1" >&2
  exit 1
}
[[ $tag =~ ^[0-9]{8}(-[0-9]+)?$ ]] || fail "$tag is not a date such as 20261227"
[ -z "$push" ] || [ "$push" = --push ] || fail "what is $push?"
[[ $("$docker" info --format '{{.DriverStatus}}') == *io.containerd.snapshotter* ]] ||
  fail "this Docker cannot hold images for several processors: turn on the image store of containerd in its settings"
if [ -n "$push" ]; then
  [ -z "$(git -C "$root" status --porcelain -- images deploy/images)" ] || fail "there are changes that are not committed"
  # What was published stays as it is, also if the registry does not say now whether it is there.
  if said=$("$docker" buildx imagetools inspect "$image" 2>&1); then
    fail "$image is there already: take another tag, such as $tag-2"
  elif [[ $said != *"/base:$tag: not found" ]]; then
    fail "cannot find out whether $image is there already: $said"
  fi
fi

# Without the attestations of buildx, which would only make the digest another one each time.
"$docker" buildx build --provenance=false --sbom=false --load --platform linux/amd64,linux/arm64 --target base \
  --build-arg "PACKAGES_OF=$tag" -t "$image" "$root/images"
if [ -n "$push" ]; then
  "$docker" push "$image"
fi
echo "push-base: $image@$("$docker" image inspect --format '{{.Id}}' "$image")"
[ -n "$push" ] || echo "push-base: nothing was pushed. That takes --push"
