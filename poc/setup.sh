#!/bin/sh
# As root, in a test VM: poc/setup.sh <target/dist> <moat-vmd>. Installs the privileged part.
set -eu
dist=$1 vmd=$2 here=$(dirname "$0")
getent group moat >/dev/null || groupadd --system moat
mkdir -p /opt/moat-poc
install -m 755 "$vmd" "$dist/lib/moat/firecracker" "$dist/lib/moat/jailer" /opt/moat-poc/
install -m 644 "$dist/lib/moat/vmlinux" /opt/moat-poc/
install -m 644 "$here/moat-vmd.socket" "$here/moat-vmd@.service" /etc/systemd/system/
echo 'd /run/netns 0755 root root -' >/etc/tmpfiles.d/moat-vmd.conf
systemd-tmpfiles --create moat-vmd.conf
systemctl daemon-reload
systemctl restart moat-vmd.socket
