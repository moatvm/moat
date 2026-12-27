#!/usr/bin/env bash
# Downloads the pinned Firecracker and jailer (deploy/versions.env) and checks their checksum.
#
#   deploy/fetch-firecracker.sh [OUT_DIR]      default OUT_DIR: ${XDG_CACHE_HOME:-~/.cache}/moat/artifacts
#
# Writes firecracker and jailer to OUT_DIR, and their licenses to OUT_DIR/firecracker-licenses. Does nothing when they are there in the pinned version.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=versions.env
. "$root/deploy/versions.env"
out=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/moat/artifacts}
mkdir -p "$out"

stamp=$out/firecracker.sha256
licenses=$out/firecracker-licenses
if [ -x "$out/firecracker" ] && [ -x "$out/jailer" ] && [ -f "$licenses/THIRD-PARTY" ] &&
  [ "$(cat "$stamp" 2>/dev/null)" = "$FIRECRACKER_SHA256" ]; then
  exit 0
fi

work=$(mktemp -d "$out/fetch.XXXXXX")
trap 'rm -rf "$work"' EXIT
name=firecracker-$FIRECRACKER_VERSION-x86_64.tgz
curl -fsSL -o "$work/$name" \
  "https://github.com/firecracker-microvm/firecracker/releases/download/$FIRECRACKER_VERSION/$name"
got=$( (sha256sum "$work/$name" 2>/dev/null || shasum -a 256 "$work/$name") | awk '{print $1}')
if [ "$got" != "$FIRECRACKER_SHA256" ]; then
  echo "fetch-firecracker: $name does not have the pinned checksum" >&2
  exit 1
fi
# Root in a container of rootless Podman cannot give files to the users that the archive names.
tar -xzf "$work/$name" --no-same-owner -C "$work"
for binary in firecracker jailer; do
  install -m 0755 "$work/release-$FIRECRACKER_VERSION-x86_64/$binary-$FIRECRACKER_VERSION-x86_64" "$out/$binary"
done
mkdir -p "$licenses"
for file in LICENSE NOTICE THIRD-PARTY; do
  install -m 0644 "$work/release-$FIRECRACKER_VERSION-x86_64/$file" "$licenses/$file"
done
echo "$FIRECRACKER_SHA256" > "$stamp"
echo "fetch-firecracker: $out/firecracker and $out/jailer, $FIRECRACKER_VERSION"
