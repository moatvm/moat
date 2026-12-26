# The microVM on macOS

**Status:** a proposal. The guest's parts exist for aarch64 (kernel, `moat-init`, image), the backend does not.

The macOS backend of `moatvm-vm` runs a session's VM with Apple's
[Virtualization.framework](https://developer.apple.com/documentation/virtualization), as
[decided](concept.md#decisions). It has the interface of the [Linux backend](vm.md#using-it): `Host`, `Prepared`, `Vm`,
and what the guest can reach before the guest exists.

Apple's [`container`](https://github.com/apple/container) is not used: it needs a service in the background, and its
networks (vmnet) lead out of the VM. Images are ordinary OCI images all the same.

## What the spike showed

On an M5 Max with macOS 27.2.1, as a normal user, with the pinned kernel, `moat-init`, the proxy and the resolver of
this repository, on 2026-12-26:

| Question | Result |
|---|---|
| From creating the VM to the answer of `moat-init` | 307 to 381 ms in nine boots |
| `npm install` through the proxy | works; a `PUT` to the registry is denied, other ports are refused within 3 ms |
| The session process gets SIGKILL | the VM is gone within 200 ms |
| The guest reboots | **the VM starts again**; it ends when the guest powers off |
| Saving and restoring the VM | 559 ms and 462 ms, slower than a boot |

## The VM

| Device | What |
|---|---|
| Kernel | `VZLinuxBootLoader` with the pinned kernel as an arm64 `Image` |
| Disks | virtio-blk on the session's copy of the image, an APFS clone |
| Network | virtio-net on a datagram socket, whose other end is the [network process](stack.md#a-process-of-its-own) |
| vsock | the host connects, and registers no listener. So nothing in the VM can reach the host |
| Entropy | virtio-rng |
| Console | virtio-console, only for tests, the last 64 KiB |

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
| Rights of the session process | root | the user's |
| What parses the guest's packets | the kernel | a [process without rights](stack.md#a-process-of-its-own) |

The second layer is Apple's and not ours: we can neither narrow it nor test it. The threat model gets a column for
macOS together with the backend.

## Lifetime

- **The guest powers off** or the VM fails: `wait` returns.
- **The guest reboots.** `moat-init` powers off, but root in the VM can call `reboot` without it, and the VM starts
  again with whatever is on its disk. The session holds a connection to the agent all the time, which breaks then.
  After that the VM is stopped and never talked to again.
- **The session ends:** the VM is stopped.
- **The session process dies:** macOS ends the VM. There is no watchdog. The files are removed by the next session,
  which sees by their lock that nobody has them.

## The session on macOS

- **No root.** The state is in `~/Library/Application Support/moat`. Everything in there is the user's, so other
  programs of the user can read the disk of a session. The threat model says so already for the session's socket.
- **The memory of Git.** When the result is taken over, `ulimit -v` keeps a crafted pack from filling the memory
  ([run.md](run.md#workspace)). **On macOS that command fails, and the error is hidden.** The proposal: look at the
  memory of the process every 100 ms, end it above 4 GiB, and let the import fail if the limit cannot be set or
  watched.
- `moat attach` passes connections with the guest from one process to another. macOS can lose what is in a Unix socket on
  that way ([stack.md](stack.md#a-process-of-its-own)). These are vsock connections, so they should not be affected, but
  that has to be tried.
- Who connects to the session's socket comes from `getpeereid` instead of `SO_PEERCRED`.

## Signing

A program that starts a VM needs the entitlement `com.apple.security.virtualization`. For a build on the same machine an
ad-hoc signature is enough (`codesign -s -`), so `make dist` does that, and a Cargo runner signs test binaries before
they start. Whether downloads need a Developer ID and notarization is open until there is a release.

## Tests

The tests with VMs run on the maintainer's Mac with `make test-vm`, by hand. They need no root. GitHub's Macs cannot
[start VMs](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

## Requirements

Apple silicon and macOS 26 or newer, as decided by the maintainer: older systems and Macs with Intel processors are not
supported. Images for `linux/arm64` only: Rosetta would need a shared directory in the VM.

## Open

- **The red-team suite** counts what arrives outside of the VM, in network namespaces. macOS has none. It is the gate of
  the macOS phase, so this needs an answer before the backend counts as done.
- **Sleep:** what the guest's clock and its connections do when the Mac wakes up.
- **Memory** that the guest has freed does not come back to the host. Several sessions can fill a Mac.
- **Snapshots** pay off only if there is more in them than a booted VM.
