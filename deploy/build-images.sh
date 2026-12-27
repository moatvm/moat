#!/usr/bin/env bash
# Builds the images of `moat run` into the directory of Moat's parts, each with deploy/build-image.sh. Needs docker (with
# buildx) or podman.
#
#   deploy/build-images.sh [LIB_DIR [NAME...]]      default: lib/moat in a release, else target/dist/lib/moat; all images
#
# A release does not have the images, because Claude Code may not be passed on (docs/release.md).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
default=$root/target/dist/lib/moat
[ ! -d "$root/lib/moat" ] || default=$root/lib/moat
lib=${1:-$default}
[ $# = 0 ] || shift
[ $# != 0 ] || set -- base claude codex
for name in "$@"; do
  "$root/deploy/build-image.sh" "$name" "$lib/images/$name"
done
