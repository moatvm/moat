# The microVM on Linux

`moatvm-vm` starts one Firecracker microVM for a session, gives it a network that ends at the policy proxy and the
resolver, and takes everything down again. It knows nothing about policies, the proxy or the protocol of the init
process: it hands out sockets, and other crates serve them.

It answers attacks 5, 8 and 9 of the [threat model](threat-model.md) (reach internal systems, break out of the VM, use
up resources) and is what the others build on: a proxy only decides about traffic if there is no way around it.

## Using it

```rust
let host = Host::open(HostConfig { dir, firecracker, jailer, kernel, mke2fs })?;  // checks the host, cleans up after crashes
let base = host.base(user, &image)?;                                      // the image's copy, made on its first use
let NewVm { vm, sockets, denials, usage } = host.prepare(&VmSpec::default(), base)?;  // jail, network, cgroup; nothing runs yet
// start the resolver and the proxy on `sockets`, log `denials` ...
let vm = vm.boot()?;                                                      // the jailer starts Firecracker
let stream = vm.connect(1024)?;                                           // vsock, to a port in the guest
vm.wait(Some(timeout))?;                                                  // the guest rebooted, or Firecracker died
drop(vm);                                                                 // kills what still runs, removes everything
```

Only [`moat-vmd`](vmd.md) uses this crate directly, because it needs root. A session gets the same through that service.

The services listen before the guest exists, so the guest never finds a port open that is not ours. The crate is
blocking and has no async runtime; the sockets are non-blocking, so tokio takes them with `from_std`.

## Disks

A VM starts from two disks, and nothing is copied for it. With a subscription there can be a third one:

| Device | File | |
|---|---|---|
| `/dev/vda` | the image's file system, one file for all VMs of a user | read-only |
| `/dev/vdb` | a new, empty file system of 10 GiB (`VmSpec::scratch_size`), sparse | gone with the VM |
| `/dev/vdc` | 1 MiB for a [sign-in](sign-ins.md), if the user wants to keep it | stays for the next VM (`Host::kept`) |

[`moat-init`](init.md#boot) puts the second one over the first as an overlay. So the agent sees one file system and can
change everything in it, as in a container.

**The shared file.** `Host::base` makes a copy of the image that belongs to root and that nobody can write to, in
`<dir>/bases/<user>/`, and every VM's jail gets a hard link to it. The copy takes a moment (0.6 s for 1 GB on ext4) and is
made once per image. Its name is what the kernel says about the image's file: device, inode, size and the time of its
last change, which nobody can set. So a changed image is another one, and the caller has no name to say that could be wrong.

Four things keep one VM from changing what another one reads: Firecracker opens the file for reading, tells the guest that
the device is read-only and refuses its writes; and the file has mode 0444 and is not the VM's user's, for the case that
Firecracker has been taken over. Users do not share copies, because who makes the image decides what is in it.

A user has at most four copies, of which the one that was not used for the longest time goes first, and a copy that no VM
has started from for 30 days is removed when the next VM starts. A VM that runs keeps its file by the link, so together
with those there can be more than four on the disk. `Host::forget` removes all of a user's
[on request](housekeeping.md#the-copies-of-moat-vmd). One copy at a time is made for each user; VMs whose image is there
already do not wait for it.

On macOS every VM has a [clone](vm-macos.md#the-vm) of its own instead.

**The disk for what is written** is made by `mke2fs` in 13 ms and takes 4 MB until the guest writes to it. It has no
journal: after a crash nobody needs it.

**Why no snapshot.** Starting from a saved VM would be faster by 0.05 to 0.1 s
([numbers](concept.md#images)), but every VM would continue with the clock and the memory of the same moment.

## Network

Each VM has a network namespace of its own, and the only interface in it is the VM's tap device.

```
   host's namespace                    │  namespace moat-<n>
                                       │
   proxy ── own connections ──► world  │   tap0  198.18.0.1/30 ◄──── eth0 198.18.0.2/30 in the VM
     ▲                                 │     │ nftables: table inet moat
     └── file descriptors of ──────────┼─────┴─ sockets on 198.18.0.1: tcp 80, 443, 3128, tcp+udp 53
```

**There is no link between the two namespaces**: no veth pair, no bridge, no route, no masquerading. A socket belongs
to the namespace it was made in, whichever namespace its process is in. So the runtime makes the listening sockets
inside the VM's namespace and hands them to the proxy and the resolver, which run in the host's namespace. The guest
can reach the sockets, and the proxy can reach the world, but no packet can get from one side to the other.

This is stricter than the [concept](concept.md#enforcement) asks for, where the firewall is what keeps the VM in.
Here the firewall is the second layer: with all rules gone, the guest could still talk only to 198.18.0.1. It also
means that Moat never changes the host's own firewall, routes or sysctls, and does not get in the way of Docker or a
VPN.

| Address | Who |
|---|---|
| `198.18.0.1` | the host's side: gateway, name server and proxy |
| `198.18.0.2` | the guest, MAC `06:00:c6:12:00:02` |

The addresses are the same for every VM, because no VM shares a network with another. They come from the range for
benchmarks (RFC 2544), which is neither private nor used on the internet: some tools treat a name that resolves to a
private address as an attack, and the resolver answers with 198.18.0.1 for every allowed name. IPv6 is off in the
namespace and dropped by the firewall. The guest keeps `::1`.

### Firewall

The rules are in one table in the VM's namespace and go away with it.

- **raw prerouting:** a frame that does not come from the guest's MAC and IPv4 address is dropped, and so is all IPv6.
- **nat prerouting:** TCP to port 80 or 443 and DNS over UDP or TCP go to the same port on 198.18.0.1, whatever
  address the guest wanted. That is what makes the proxy transparent. The proxy can read the original address with
  `SO_ORIGINAL_DST` for the log, but must not believe it.
- **filter prerouting:** new connections to the five sockets pass, as long as the guest holds at most 4,096 to the
  proxy, 4,096 DNS queries over UDP and 512 DNS connections over TCP. Everything else is counted, logged and rejected.
  This happens before the kernel looks for a route: a packet to an address without one would otherwise disappear
  without a trace.
- **input and forward:** say it once more. Input accepts the five sockets only, forward drops everything. Forwarding
  is switched off as well, and there is no second interface.

The guest's MAC address is a permanent neighbour entry, so the host never asks the guest for it, and connections that
the guest leaves open are forgotten after shortened timeouts.

"Rejected" means a TCP reset or an ICMP error instead of silence, so a tool that tries something forbidden fails at
once and not after a two-minute timeout. The answer comes from the namespace and tells the guest nothing about the
host.

### Denials

Every rule that denies something counts, and denied packets go to the session as events through the kernel's packet log
(NFLOG): protocol, destination address and port. The guest decides how many packets it sends, so events are limited to
20 per second with a burst of 100; the counters see all of them, and the session can log the difference at its end. The
kernel holds events back for up to 0.1 seconds, so the session waits for the last ones after its end. IPv6 packets leave
no trace: the kernel discards them before the firewall, and every guest sends some by itself.

The crate returns denials and counters, and what the [session log](log.md) says about each (`event()`). Writing them
into the log is up to the caller.

## The jail

The [jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) starts Firecracker. What a
bug in Firecracker would give an attacker is bounded by:

| Layer | What |
|---|---|
| User | a uid and gid of its own per running VM, `2100000000 + slot`, without a name or a home. That is above what distributions, systemd and SSSD give to others by default; if `/etc/subuid` or `/etc/subgid` gives one of these numbers away, no VM starts |
| Files | a chroot with the kernel and the shared disk (both root's and read-only), the VM's own disks and its configuration, on a mount namespace of its own |
| Processes | a PID namespace of its own |
| Network | the namespace above: Firecracker itself cannot reach more than the guest can |
| System calls | Firecracker's default seccomp filters |
| Resources | a cgroup with limits, and no file larger than the largest disk of the VM |

Firecracker gets its configuration as a file and has no API socket (`--no-api`): nothing on the host needs to change a
running VM.

**The chroot belongs to the VM's user**, as Firecracker has to create its vsock socket there. So the host treats
everything in it as written by the attacker: it opens the socket without following links, checks that it is a socket
of the VM's user, and connects to exactly the file it checked. Otherwise a broken-out Firecracker could put a link to
`/run/docker.sock` there and have the host's root process talk to it.

## vsock

All connections go from the host to the guest: `connect(port)` does Firecracker's `CONNECT` handshake and returns a
`UnixStream`. The runtime makes no socket the guest could connect to, so code in the VM has nothing on the host to talk
to. While the guest's init is not listening yet, `connect` fails at once; a guest that does not answer gets about a
second. The same limit counts for connecting to Firecracker's socket: a Firecracker that was taken over and stops
accepting cannot hold up the session. Retrying is up to the caller.

The init process and its protocol are a crate of their own.

## Limits

| Resource | Limit |
|---|---|
| CPU | `cpu.max`: the VM's vCPUs, default 2 |
| Memory | guest memory (default 4 GiB) plus room for Firecracker and the page cache of its disks, no swap |
| Processes | 128 threads of the VMM |
| Disk space | the size of the disk for what is written, 10 GiB by default |
| Disk and network throughput | token buckets in Firecracker: 400 MB/s and 20,000 operations/s per disk, 125 MB/s per direction |
| Connections | the firewall's limits above |

The same cgroup says what the VM takes: `NewVm::usage` reads its CPU time and memory, for
[`moat ls`](housekeeping.md#cpu-and-memory-in-moat-ls).

The serial console is off (`8250.nr_uarts=0`, output to `/dev/null`), because the guest can write to it without limit.
With `VmSpec::console` it is on and the last 64 KiB stay in memory, for tests and for finding out why a guest does not
boot.

## Boot parameters

The guest's kernel command line says only what is not a secret:

`ro init=/sbin/moat-init moat.scratch=/dev/vdb moat.ip=198.18.0.2/30 moat.gw=198.18.0.1 moat.dns=198.18.0.1 moat.hostname=<name>`

Commands, environment and the session's CA go over vsock. Additional disks are `/dev/vdc`, `/dev/vdd` and so on, in
the order the caller gives them. There can be at most eight: every device takes an interrupt line, and without PCI
Firecracker has only a few.

## Lifetime and crashes

A VM lives as long as the process that made it, which is its [`moat-vmd`](vmd.md). "Session" below means that process.

- **The guest reboots** (`reboot=k` ends Firecracker) or Firecracker dies: `wait` returns once the VM's cgroup is
  empty. It does not look at process ids, so there is nothing to confuse.
- **The session ends:** dropping the VM kills the cgroup, then removes the namespace, the cgroup and the jail.
- **The session process dies**, also by `SIGKILL`: a watchdog, a small shell process that waits on a pipe from the
  session, kills the cgroup and removes it. The files that are left are removed by the next `Host::open`.

The watchdog has to outlive whatever ends the session. So it ignores the signals that go to a whole service or terminal,
and is in a cgroup of its own (`moat/watchdogs`), because systemd kills everything in a service's cgroup at once. The
jailer is put into the VM's cgroup before it runs: if the session dies while Firecracker starts, the watchdog either
reaches it there, or has removed the cgroup and nothing starts.

Every running VM holds a slot: a number `n` and a lock on `/run/moat/slots/<n>`. The number names everything the VM has,
so a later session finds what is left without being told. The lock goes away with the process that held it: a slot
that can be locked has no live session, and only those are cleaned up. The slots are the machine's, not a
directory's, because namespaces, cgroups and user ids are too. After a restart of the machine the locks are gone, but a
jail still says which number it had. Only root can enter `/run/moat`: who can open a lock
file can also hold its lock.

If what is left under a number cannot be removed, for example a process that does not end, new VMs take the next
number, and `Host::problems` says what is wrong. Ending the VM reports the error and does not wait for it to go away;
the watchdog goes on trying to empty and remove the cgroup, also after the session.

| What | Name |
|---|---|
| User and group | `2100000000 + n` |
| Network namespace | `/run/netns/moat-<n>` |
| Cgroup | `/sys/fs/cgroup/moat/moat-<n>` |
| Chroot | `<dir>/jail/firecracker/moat-<n>/root` |
| Disks with sign-ins | `<dir>/kept/<user>/`, not of one VM |

`<dir>` is `HostConfig::dir`. The disk for what is written is made in the chroot and goes away with the VM. Additional disks
are linked there and stay, so they have to be on the file system of `<dir>`. A writable
disk belongs to the VM's
user afterwards. If it is read-only for a later VM, it goes back to root first, because that VM can have the same user.

## Privileges

Making namespaces, device nodes and files of other users needs root, and so does the jailer. The proxy, which parses what
a hostile guest sends, should not have it. Everything the services need is a file descriptor, so a small privileged
process can make the VM and pass them to an unprivileged session: that is [`moat-vmd`](vmd.md).

## Requirements

Linux on x86_64 with `/dev/kvm`, cgroup v2, nftables, and the commands `ip` (iproute2) and `nft`. On other systems
`Host::open` returns an error that says so; everything that only computes something (configuration, rules, parsing)
builds and is tested everywhere.

Firecracker, the jailer and the guest kernel are pinned with checksums in
[deploy/versions.env](../deploy/versions.env). `deploy/fetch-firecracker.sh` downloads the first two,
`deploy/kernel/build.sh` builds the kernel reproducibly from kernel.org's source and Firecracker's own guest
configuration.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Configuration, rules, parsers | nothing | `make test` |
| A guest that is only a network namespace tries to get past the firewall | root | `make test-root` |
| A real microVM tries to get out, runs into its limits, and leaves nothing behind | root, `/dev/kvm` | `make test-vm` |

The last two play the adversary: each tries every way out that the rules are meant to close (other ports, other
addresses, the host's own addresses, IPv6, forged sources, other protocols) and checks what arrived.

## Not here yet

- Snapshots, if a start ever has to be faster than booting ([concept](concept.md#images)).
- A limit on the memory of all VMs together. `moat-vmd` limits those of each user.
