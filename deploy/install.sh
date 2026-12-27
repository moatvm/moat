#!/bin/sh
# Installs what `make dist` has made, or a release, with the service that makes the VMs (docs/vmd.md). As root:
#   deploy/install.sh install <target/dist> <prefix>
#   deploy/install.sh uninstall <prefix>
set -eu

here=$(cd "$(dirname "$0")" && pwd)
units=/etc/systemd/system
tmpfiles=/etc/tmpfiles.d/moat-vmd.conf

fail() {
	echo "install.sh: $*" >&2
	exit 1
}

# Only root may change what the service runs, up to /. It checks that itself, but here somebody can read it.
check_owner() {
	dir=$1
	while :; do
		case $(stat -c '%u %A' "$dir") in
		"0 d"????-??-?*) ;;
		*) fail "$dir can be changed by others than root. Choose another place: make install PREFIX=/opt/moat" ;;
		esac
		[ "$dir" != / ] || return 0
		dir=$(dirname "$dir")
	done
}

[ "$(uname -s)" = Linux ] || fail "the service exists only on Linux"
[ "$(id -u)" = 0 ] || fail "this needs root: sudo make install"

case ${1-} in
install)
	[ $# = 3 ] || fail "usage: install.sh install <target/dist> <prefix>"
	dist=$2 prefix=$3
	case $prefix in /*) ;; *) fail "the prefix has to be an absolute path" ;; esac
	for file in bin/moat lib/moat/moat-vmd lib/moat/firecracker lib/moat/jailer lib/moat/vmlinux lib/moat/mke2fs; do
		[ -f "$dist/$file" ] || fail "$dist/$file does not exist: run make dist first, without root"
	done
	for image in base claude codex; do
		[ -f "$dist/lib/moat/images/$image/oci-layout" ] ||
			fail "there is no image $image: run deploy/build-images.sh first, without root"
	done
	umask 022
	lib=$prefix/lib/moat
	mkdir -p "$prefix/bin" "$lib"
	check_owner "$lib"

	getent group moat >/dev/null || groupadd --system moat

	# New files, not new content for old ones: running VMs still use those.
	for file in moat-vmd firecracker jailer mke2fs moat-init vmlinux; do
		mode=755
		[ "$file" != vmlinux ] || mode=644
		install -m "$mode" "$dist/lib/moat/$file" "$lib/$file.new"
		mv -f "$lib/$file.new" "$lib/$file"
	done
	install -m 755 "$dist/bin/moat" "$prefix/bin/moat.new"
	mv -f "$prefix/bin/moat.new" "$prefix/bin/moat"
	rm -rf "$lib/images.new"
	cp -R "$dist/lib/moat/images" "$lib/images.new"
	chown -R 0:0 "$lib/images.new"
	chmod -R u=rwX,go=rX "$lib/images.new"
	rm -rf "$lib/images"
	mv "$lib/images.new" "$lib/images"

	echo 'd /run/netns 0755 root root -' >"$tmpfiles"
	systemd-tmpfiles --create "$tmpfiles"
	install -m 644 "$here/systemd/moat-vmd.socket" "$units/moat-vmd.socket"
	sed "s|@LIBDIR@|$lib|" "$here/systemd/moat-vmd@.service" >"$units/moat-vmd@.service"
	systemctl daemon-reload
	systemctl enable --quiet moat-vmd.socket
	# Does not touch the VMs that run.
	systemctl restart moat-vmd.socket

	echo "Moat is installed in $prefix. Members of the group moat can use it:"
	echo "  sudo usermod -aG moat ${SUDO_USER:-<user>}    # then sign in again"
	;;
uninstall)
	[ $# = 2 ] || fail "usage: install.sh uninstall <prefix>"
	prefix=$2
	[ -f "$prefix/lib/moat/moat-vmd" ] || fail "Moat is not installed in $prefix"
	systemctl disable --now --quiet moat-vmd.socket
	# The sessions fetch the work of their agents first.
	systemctl stop 'moat-vmd@*.service'
	rm -f "$units/moat-vmd.socket" "$units/moat-vmd@.service" "$tmpfiles" "$prefix/bin/moat"
	systemctl daemon-reload
	rm -rf "$prefix/lib/moat" /var/lib/moat-vmd /run/moat
	echo "Moat is removed. Images and logs of the users are still in ~/.local/state/moat, and there is still a group moat."
	;;
*) fail "usage: install.sh install <target/dist> <prefix>, or install.sh uninstall <prefix>" ;;
esac
