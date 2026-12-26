# The network of a VM on macOS

**Status:** a proposal. Nothing of it is implemented; a [spike](vm-macos.md#what-the-spike-showed) has shown that it
works.

macOS has no network namespaces and no nftables. `moatvm-stack` takes their place: it reads the Ethernet frames of the
VM, drops what is not allowed, and ends the guest's connections. It answers attacks 3, 4 and 5 of the
[threat model](threat-model.md) in the way the [firewall](vm.md#firewall) does on Linux.

**It is for macOS only.** On Linux the namespace and nftables stay: the kernel does all of this there.

```
  VM process of macOS   │  network process, locked down          │  session process, holds the API key
                        │                                        │
  eth0 198.18.0.2/30 ───┼─► filter ─► smoltcp 198.18.0.1 ────────┼─► moatvm-net ─► proxy, resolver
              frames    │     └─ denials ────────────────────────┼─► session log
                        │                        connections as  │
                        │                        descriptors     │
```

The frames come over a pair of Unix datagram sockets. One end belongs to Virtualization.framework, the other one to the
network process. **macOS itself never sees these packets:** there is no interface, no route and no firewall rule that
could be wrong or that a VPN could change.

The crate knows nothing about VMs. It takes a datagram socket and gives out what [`moatvm-net`](net.md) describes, so it
builds and is tested on Linux as well.

## The filter

It is a plain function from a frame to a verdict, and says the same as the rules on Linux:

| Frame | Verdict |
|---|---|
| Not from the guest's MAC and IPv4 address | dropped, counted as spoofed |
| IPv6 | dropped. Every guest sends some by itself, so it is not logged |
| ARP | to the stack |
| TCP to port 53, 80 or 443 of any address, or to port 3128 of `198.18.0.1` | to the stack |
| UDP to port 53 of any address | to the stack |
| Other TCP and UDP | refused with a reset or an ICMP error, counted and logged |
| Everything else: other protocols, fragments, IP options, frames that are cut | dropped, counted and logged |

At most 20 denials a second go into the log, with a burst of 100, as on Linux. The counters see all of them.

## The stack

[smoltcp](https://docs.rs/smoltcp) does ARP, IPv4, TCP and UDP. It is Rust without unsafe code in what we use, has no
dependencies that matter, and does not allocate by itself. The alternative is a stack of our own or gVisor's, which is
Go. What it does not have:

- **No backlog.** A listening socket takes one connection. So the stack makes the socket when the filter sees the first
  packet of a connection, and not in advance.
- **No limits.** Every connection has two buffers of 64 KiB. There are at most 1,024 connections, which is 128 MiB, and
  a further one is refused. A connection that does not finish its handshake loses its place after 10 seconds.
- **No selective acknowledgements.** Nothing gets lost between two processes, so they do not matter.

If the guest does not read, frames for it are dropped, and TCP sends them again. The stack never waits for the guest.

## A process of its own

The stack parses frames that the attacker wrote. The session process holds the user's API key. So the two are separate
processes, as [decided](concept.md#decisions) by the maintainer: whoever takes over the stack gets nothing that the
guest did not have already.

The session process starts `moat network-process` before the VM. It gets an empty environment and these sockets, all of
them made by the session process, and nothing else:

| Socket | What goes over it |
|---|---|
| Frames | between the VM and the stack |
| Connections | for each connection of the guest one byte that names the service, and a descriptor: one end of a new pair of Unix sockets |
| DNS | queries over UDP and their answers, each with a number in front that the answer repeats |
| Denials | records of fixed size for the log, and the counters |

**Everything that comes from there counts as written by the guest.** The session process checks every message, takes no
more connections than the proxy serves, and stops reading when it has enough. Then the stack stops accepting, too.

**The sandbox.** The process runs under `sandbox-exec` with a profile that denies by default. It allows to start this
one program, to read it and the libraries of the system, and to read `sysctl` values. Tried out on macOS 27.2.1, with
these rules:

| Tried in the process | Result |
|---|---|
| Read `/etc/passwd`, list the home directory, write to `/tmp` | denied |
| Connect to the internet or to `localhost`, listen | denied |
| Run another program | denied |
| Hand over a connection | works, 11 ms after the start of the process |
| Throughput of a connection that was handed over | 1,403 MiB/s |

Apple calls `sandbox-exec` deprecated, but has no replacement for command line programs. If it is missing or fails, the
session does not start.

**If the process ends,** the VM has no network any more. That is the safe way to fail, and the session says so and ends.
If the session process ends, its sockets close, and the network process ends as well.

## Tests

| Test | Where |
|---|---|
| The filter, frame by frame | everywhere |
| A second smoltcp plays the guest: the services, denied ports, too many connections, a guest that does not read | everywhere |
| Random and mutated frames: no panic, and nothing denied gets to a service | everywhere |
| The process under its sandbox tries everything in the table above | on macOS |
| The process sends nonsense, too much, or nothing: the session process neither fails nor waits for it | everywhere |
| A real VM | on macOS, with the backend |

## Open

- The MTU: 1500 gave 848 MiB/s in the spike, 65,000 gave 2,147 MiB/s. The proxy is slower than both, so 1500 to start
  with.
- A bandwidth limit such as Firecracker's 125 MB/s.
