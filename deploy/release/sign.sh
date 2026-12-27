#!/usr/bin/env bash
# Writes SHA256SUMS for the files of a release and signs it (docs/release.md). Runs on the maintainer's machine: the key is
# never on a machine that builds.
#
#   deploy/release/sign.sh DIR      make release-sign
#
# DIR has the files of all systems, from release.yml: it signs only what that has attested for the tag of this version.
# Needs gh, signed in. MOAT_RELEASE_KEY is the key, default ~/.config/moat/release-key.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
key=${MOAT_RELEASE_KEY:-$HOME/.config/moat/release-key}
signers=$root/deploy/release/allowed_signers
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
[ -f "$key" ] || { echo "sign: there is no key $key (docs/release.md)" >&2; exit 1; }
[ -f "$signers" ] || { echo "sign: $signers with the public key is missing (docs/release.md)" >&2; exit 1; }

cd "$1"
rm -f SHA256SUMS SHA256SUMS.sig
files="moat-$version-linux-x86_64.tar.gz moat-$version-macos-aarch64.tar.gz moat-$version-sources.tar
  moat-web-$version-linux-x86_64.tar.gz moat-web-$version-macos-aarch64.tar.gz"
for file in $files; do
  gh attestation verify "$file" --repo moatvm/moat --signer-workflow moatvm/moat/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version" >/dev/null || { echo "sign: $file is not attested for v$version" >&2; exit 1; }
done
# shellcheck disable=SC2086 # a list
(sha256sum $files 2>/dev/null || shasum -a 256 $files) > SHA256SUMS
ssh-keygen -Y sign -n moat-release -f "$key" SHA256SUMS
ssh-keygen -Y verify -n moat-release -I releases@moatvm.dev -f "$signers" -s SHA256SUMS.sig < SHA256SUMS
cat SHA256SUMS
