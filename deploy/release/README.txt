Moat runs coding agents in a microVM with egress and ingress you control: https://github.com/moatvm/moat

Linux on x86_64, with systemd, KVM, nftables, iproute2, Git, and Docker or Podman to build the images:

    deploy/build-images.sh                      # as you: the images with the agents, some minutes
    sudo deploy/install.sh install . /usr/local
    sudo usermod -aG moat "$USER"               # then sign in again

macOS 26 or newer on Apple silicon, with Git, and Docker or Podman. Nothing is installed, bin/moat needs lib/ next to
bin/:

    deploy/build-images.sh
    bin/moat run claude

Then, in a Git repository:

    moat run claude --policy npm,github-read

How to check that this is what we have released, and how to remove it again:
https://github.com/moatvm/moat/blob/main/docs/release.md

Moat is licensed under Apache-2.0 (LICENSE). The licenses of the programs and crates in lib/ and bin/ are in licenses/.
The guest kernel (vmlinux) and mke2fs are under the GPL, version 2. Their source and how they were built is in
moat-VERSION-sources.tar, next to the file this came in.
