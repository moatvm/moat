#!/usr/bin/env bash
# The part of build.sh that runs inside KERNEL_BUILD_IMAGE. Writes a tar with vmlinux and config to stdout.
set -euo pipefail
exec 3>&1 1>&2

rm -f /etc/apt/sources.list.d/debian.sources
cat > /etc/apt/sources.list <<EOF
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$KERNEL_DEBIAN_SNAPSHOT/ trixie main
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/$KERNEL_DEBIAN_SNAPSHOT/ trixie-security main
EOF
apt-get -o Acquire::Retries=5 update -qq
DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends \
  bc bison flex gcc libc6-dev libelf-dev libssl-dev make xz-utils >/dev/null

mkdir /build /out
tar -xJf /in/linux.tar.xz -C /build --strip-components=1
cd /build

# What would otherwise differ from build to build.
export KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00 UTC" KBUILD_BUILD_USER=moat KBUILD_BUILD_HOST=moat
export KBUILD_BUILD_VERSION=$KERNEL_BUILD SOURCE_DATE_EPOCH=0

scripts/kconfig/merge_config.sh -m /in/base.config /in/moat.config >/dev/null
make -s olddefconfig
# olddefconfig drops what it cannot satisfy without a word, so look whether every line of moat.config held.
while read -r line; do
  case $line in
    CONFIG_*) grep -qxF "$line" .config ;;
    "# CONFIG_"*" is not set") option=${line#"# "}; ! grep -q "^${option%% *}=" .config ;;
  esac || { echo "kernel: .config does not have: $line"; exit 1; }
done < /in/moat.config
case $KERNEL_ARCH in
  x86_64) kernel=vmlinux ;;
  aarch64) kernel=arch/arm64/boot/Image ;; # what boot loaders take there: not compressed, and not an ELF file
esac
# On macOS the container is in a VM that has all the processors but little memory: at most one compiler for every
# 400 MB that are free.
jobs=$(awk -v cpus="$(nproc)" '/^MemAvailable/ { n = int($2 / 400000); print n < 1 ? 1 : n < cpus ? n : cpus }' /proc/meminfo)
make -s -j"$jobs" "$(basename "$kernel")"

cp "$kernel" /out/vmlinux
cp .config /out/config
tar -cf - -C /out vmlinux config >&3
