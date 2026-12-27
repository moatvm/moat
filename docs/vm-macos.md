# The microVM on macOS

**Status:** implemented. `moat run` works on macOS, and the tests of whole sessions and the
[red-team suite](red-team.md#on-macos) pass.

The macOS backend of `moatvm-vm` runs a session's VM with Apple's
[Virtualization.framework](https://developer.apple.com/documentation/virtualization), as
[decided](concept.md#decisions). It has the interface of the [Linux backend](vm.md#using-it): `Host`, `Prepared`, `Vm`,
and what the guest can reach before the guest exists.

Apple's [`container`](https://github.com/apple/container) is not used: it needs a service in the background, and its
networks (vmnet) lead out of the VM. Images are ordinary OCI images all the same.

## The VM

| Device | What |
|---|---|
| Kernel | `VZLinuxBootLoader` with the pinned kernel as an arm64 `Image` |
| Disks | virtio-blk, [the same two](vm.md#disks) as on Linux: the image, which the guest can only read, and an empty one for what it writes. With a subscription there can be a third one, which [stays](sign-ins.md#the-disk) |
| Network | virtio-net on a datagram socket, whose other end is the [network process](stack.md#a-process-of-its-own) |
| vsock | the host connects, and registers no listener. So nothing in the VM can reach the host |
| Entropy | virtio-rng |
| Console | virtio-console, only for tests, the last 64 KiB |

**The image** is an APFS clone for each VM, which takes no space and no time, so there are no copies to share and to look
after. Virtualization.framework opens it for reading and tells the guest that the device is read-only.

No other device: no shared directories, no graphics, no audio, no USB, no memory balloon.

## Unsafe code

The bindings ([`objc2-virtualization`](https://docs.rs/objc2-virtualization)) mark nearly every call as `unsafe`. The
maintainer has agreed to an exception for them. All of it is in one module, `vz.rs`, with a safe interface: the objects
live on one serial dispatch queue, nothing else touches them, and a connection leaves it as an `OwnedFd`.

## What holds the VM

| Layer | Linux | macOS |
|---|---|---|
| Hypervisor | KVM | Hypervisor.framework |
| The VMM is taken over | chroot, a user of its own, seccomp | Apple's VM process with a sandbox that denies by default. **It runs as the user** |
| CPU, memory | cgroup | the number of processors and the size of the memory of the VM |
| Disk | a file of fixed size, a rate limit | a file of fixed size |
| Rights of the session process | the user's; the VM is made by [`moat-vmd`](vmd.md) as root | the user's, also to make the VM |
| What parses the guest's packets | the kernel | a [process without rights](stack.md#a-process-of-its-own) |

The second layer is Apple's and not ours: we can neither narrow it nor test it. The [threat model](threat-model.md) says
which attacks that is about.

## Lifetime

- **The guest powers off** or the VM fails: `wait` returns.
- **The guest reboots,** also after a kernel panic: macOS starts it again and tells nobody. It leaves the connections
  with the guest open, although nobody is at their other end any more, so the session would wait for its agent for
  ever. `moat-init` powers off, but root in the VM can call `reboot` without it. So the session asks `moat-init` every
  five seconds when it has booted, and stops the VM if the answer is another one. That is for the user and not against
  the agent: a hostile one can answer what it likes, and gains nothing, because it is in the same VM behind the same
  walls.
- **The Mac sleeps:** the VM stands still, and goes on when the Mac wakes up. Requests, a connection that was open, a
  download and the terminal all went on after 1.5 s at most, on macOS 27.2.1 and after four naps of up to five minutes.
  The guest's clock had stood still, so the host [sets it](init.md#the-clock).
- **The network process ends:** the VM is stopped.
- **The session ends:** the VM is stopped.
- **A signal ends the session process at once**, such as Ctrl-C while the VM starts: it removes the files of the VM
  before.
- **The session process dies:** macOS ends the VM. There is no watchdog. The files are removed by the next session,
  which sees by their lock that nobody has them.

## The session on macOS

- **No root.** The state is in `~/Library/Application Support/moat`. Everything in there is the user's, so other
  programs of the user can read the disk of a session. The threat model says so already for the session's socket.
- **The memory of Git.** When the result is taken over, `ulimit -v` keeps a crafted pack from filling the memory on
  Linux ([run.md](run.md#workspace)). macOS has nothing like it. So the session process looks every 100 ms how much
  memory Git and what it has started take, and ends them above 4 GiB, or if it cannot find out. It asks for the
  physical footprint, which has the memory that macOS has compressed or swapped out; the resident size does not. In
  between they can take more.
- `moat attach` and the other commands get their connection with the guest from the session process. macOS closes a
  connection that is on its way to another process and that nobody else has open, so the session process keeps its
  copy until the other side confirms ([attach.md](attach.md#the-socket)).
- Who connects to the session's socket comes from `getpeereid` instead of `SO_PEERCRED`.

## Signing

A program that starts a VM needs the entitlement `com.apple.security.virtualization`. For a build on the same machine an
ad-hoc signature is enough. `make test-vm` has Cargo start the tests through
[`run-signed.sh`](../deploy/macos/run-signed.sh), which signs them. `make dist` signs `moat` in the same way. A
release has the same signature, which is good on every Mac. But without a Developer ID and notarization macOS refuses a
program that a browser has downloaded ([release.md](release.md#installing-a-release)).

## Tests

`make test-vm` on a Mac with Apple silicon, without root. It builds the guest kernel once, for which it needs Docker or
Podman. The guests are those of the tests on Linux. They try to get to every address of the machine, to its LAN, to the
networks of macOS and Docker for other VMs, to the tailnet and the internet, with forged addresses and over vsock, and
the test listens on all addresses of the machine meanwhile. The others kill the session, the network process and the
guest, and look at what is left.

`make test-session` runs the tests of whole sessions, which are the same as on Linux: against npm, GitHub and the
Anthropic API.

`make test-red-team` attacks whole sessions from inside of the VM, with the attacks of Linux. How it does so without
network namespaces is in [red-team.md](red-team.md#on-macos).

`make test-sleep` is for somebody at the Mac: it says when to put it to sleep, and writes down what still works.

All of them run on the maintainer's Mac, by hand. GitHub's Macs cannot
[start VMs](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

## Requirements

Apple silicon and macOS 26 or newer, as decided by the maintainer: older systems and Macs with Intel processors are not
supported. Images for `linux/arm64` only: Rosetta would need a shared directory in the VM.

## Open

- **Memory** that the guest has freed does not come back to the host. Several sessions can fill a Mac.
- **Snapshots** pay off only if there is more in them than a booted VM: a VM boots in 0.3 s, and to restore one took
  0.5 s.
