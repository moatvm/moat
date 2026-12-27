#!/usr/bin/env bash
# Builds the image `base` of images/Dockerfile for all processors that Moat runs on, and the image with its sources. With
# --push both go to GitHub's registry, the sources first. Only the maintainer does that (docs/release.md).
#
#   deploy/images/push-base.sh TAG [--push]        TAG is a date such as 20261227
#
# Says at the end which digest `base` has. That is what `moat` has compiled in, and it must never be deleted. OUT_DIR
# (default target/base-sources) keeps the sources for the next time. Needs docker with the image store of containerd,
# which can hold an image for more than one processor, and login to ghcr.io for --push.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tag=$1
push=${2:-}
docker=${DOCKER:-docker}
registry=${REGISTRY:-ghcr.io/moatvm}
platforms="linux/amd64 linux/arm64"
sources=${OUT_DIR:-$root/target/base-sources}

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
  for name in base base-sources; do
    # What was published stays as it is, also if the registry does not say now whether it is there.
    if said=$("$docker" buildx imagetools inspect "$registry/$name:$tag" 2>&1); then
      fail "$registry/$name:$tag is there already: take another tag, such as $tag-2"
    elif [[ $said != *"$name:$tag: not found" ]]; then
      fail "cannot find out whether $registry/$name:$tag is there already: $said"
    fi
  done
fi

# Without the attestations of buildx, which would only make the digest another one each time.
build=("$docker" buildx build --provenance=false --sbom=false --load)
"${build[@]}" --build-arg "PACKAGES_OF=$tag" --platform "${platforms// /,}" --target base -t "$registry/base:$tag" "$root/images"
PLATFORMS=$platforms "$root/deploy/images/base-sources.sh" "$registry/base:$tag" "$sources"
"${build[@]}" -t "$registry/base-sources:$tag" -f "$root/images/sources.Dockerfile" "$sources"

if [ -n "$push" ]; then
  # Nobody shall get the one without the other.
  "$docker" push "$registry/base-sources:$tag"
  "$docker" push "$registry/base:$tag"
fi
digest=$("$docker" image inspect --format '{{.Id}}' "$registry/base:$tag")
echo "push-base: $registry/base:$tag@$digest"
[ -n "$push" ] || echo "push-base: nothing was pushed. That takes --push"
