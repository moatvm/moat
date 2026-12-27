#!/usr/bin/env bash
# The part of build.sh that runs inside of RELEASE_BUILD_IMAGE, with the source in /moat/src, the guest kernel in
# /moat/artifacts and what sources.sh has fetched in /moat/sources. Writes a tar with the files of the release to stdout.
set -euo pipefail
exec 3>&1 1>&2

rm -f /etc/apt/sources.list.d/debian.sources
cat > /etc/apt/sources.list <<EOF
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$RELEASE_DEBIAN_SNAPSHOT/ bookworm main
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/$RELEASE_DEBIAN_SNAPSHOT/ bookworm-security main
EOF
apt-get -o Acquire::Retries=5 update -qq
DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends \
  ca-certificates cmake curl gcc g++ git libc6-dev make xz-utils >/dev/null

curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init"
echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c --quiet
chmod +x /tmp/rustup-init
/tmp/rustup-init -y -q --no-modify-path --profile minimal --default-toolchain none
export PATH=$HOME/.cargo/bin:$PATH

cd /moat/src
make dist web ARTIFACTS=/moat/artifacts DIST=/moat/dist
mkdir /moat/out
deploy/release/bundle.sh /moat/dist /moat/sources /moat/out
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
# What the GPL asks for: the source of the kernel and of mke2fs, and how they were built.
cp -R deploy /moat/sources/
# As bundle.sh does it: the files have the permissions that the umask outside of the container gave them.
chmod -R u=rwX,go=rX /moat/sources
tar -cf "/moat/out/moat-$version-sources.tar" --sort=name --owner=0 --group=0 --numeric-owner \
  --mtime="@$SOURCE_DATE_EPOCH" --transform "s|^\./|moat-$version-sources/|;s|^\.\$|moat-$version-sources|" -C /moat/sources .
tar -cf - -C /moat/out . >&3
