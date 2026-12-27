#!/usr/bin/env bash
# Publishes the crates of this version on crates.io, those that others need first. THIS CANNOT BE TAKEN BACK: a version can
# be yanked, but it is never deleted, and neither is a name (docs/release.md).
#
#   deploy/release/publish-crates.sh VERSION
#
# Needs `cargo login`. Leaves out what is published already, so it can be run again after it was stopped. crates.io takes
# five new names at once and then one every ten minutes, so the first release takes more than an hour.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
if [ "${1-}" != "$version" ]; then
  echo "publish-crates: say which version, it is $version: deploy/release/publish-crates.sh $version" >&2
  exit 1
fi
if [ -n "$(git status --porcelain)" ] || [ "$(git describe --tags --exact-match 2>/dev/null)" != "v$version" ]; then
  echo "publish-crates: this is not the commit of the tag v$version without changes" >&2
  exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
for crate in log policy proto rootfs net dns proxy stack vm vmd session web ""; do
  crate=moatvm${crate:+-$crate}
  # The index: one JSON object per version.
  index=$(curl -fsS "https://index.crates.io/mo/at/$crate" 2>/dev/null || true)
  if [[ $index == *"\"vers\":\"$version\""* ]]; then
    echo "publish-crates: $crate $version is published already"
    continue
  fi
  until cargo publish --locked -p "$crate" 2>&1 | tee "$log"; do
    # Only for this it helps to wait.
    grep -q 429 "$log" || exit 1
    echo "publish-crates: too many new crates at once, going on in ten minutes"
    sleep 610
  done
done
