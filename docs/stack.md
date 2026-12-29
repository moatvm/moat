# The network of a VM on macOS

**Status:** implemented in [`moatvm-stack`](../crates/moatvm-stack), with the process and its sandbox, and used by the
[macOS backend](vm-macos.md).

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
- **No limits.** Every connection has two buffers of 64 KiB. There are at most as many as the caller says; 1,024 are 128
  MiB. A further one is refused. A connection that does not finish its handshake loses its place after 10 seconds.
  So does one that its service has ended and the guest leaves open, once nothing has moved on it for a minute.
- **No scaled window.** From 64 KiB on the window of a connection is sent in larger units, except in the first answer.
  smoltcp 0.14 counts that one in the larger units, too, and so takes more from a guest that sends it all at once than
  it has room for, and panics. So the buffer for what comes from the guest is one byte smaller, and nothing is scaled.
- **No selective acknowledgements.** Nothing gets lost between two processes, so they do not matter.

If the VM has no room for a frame, the stack keeps this one and makes no others until there is room. smoltcp waits a
second before it sends something again, so losing frames would be slow. In the meantime it goes on with everything else.

If a service closes a connection without reading all of it, the guest still gets what the service has said. That is often
the reason for the end. What the guest goes on sending is thrown away.

## A process of its own

The stack parses frames that the attacker wrote. The session process holds the user's API key. So the two are separate
processes, as [decided](concept.md#decisions) by the maintainer: whoever takes over the stack gets nothing that the
guest did not have already.

The session process starts `moat network-process` before the VM. The process gets an empty environment and one socket as
its standard input. Over that come its addresses and these sockets, all of them made by the session process. It closes
whatever else it has inherited, [locks itself in](#the-sandbox), and says that it is ready. Only then does the VM start.

| Socket | What goes over it |
|---|---|
| Frames | between the VM and the stack |
| Connections, one socket for the proxy and one for the resolver | one byte that asks for a connection, and back a descriptor: one end of a new pair of Unix sockets |
| DNS | queries over UDP and their answers, each with a number in front that the answer repeats |
| Denials | records of fixed size for the log, and the counters |

**Everything that comes from there counts as written by the guest.** The session process checks every message, takes no
more connections than the proxy serves, and stops reading when it has enough.

**It takes bytes from there, but no descriptors.** It makes the pairs of sockets itself and gives one end away. If the
network process made them, one that has been taken over could keep a copy of the other end, switch it to blocking and so
stop the threads of the session process.

**The session process keeps its copy of the end it gives away** until the network process says, with one byte on the
new connection, that it has it. macOS throws away what is in a socket on its way to another process if nobody else has
it open: without this, one in five answers of a service that answers and closes at once was lost. A network process that
says nothing gets no further connection.

### The sandbox

The process locks itself in with `sandbox_init`, before it reads the first frame, with this profile:

```
(version 3)
(deny default)
(allow syscall*)
```

Then it tries to open a file and to use the network, and ends if it can. If `sandbox_init` fails, there is no session.
The maintainer has agreed to unsafe code for its two functions; it is all in `sandbox.rs`.

A process started with `sandbox-exec` was the first idea. **With the profile of the first trial it could read the
environment of the user's other processes**, where API keys are: version 1 of the profile language does not deny that by
default. It must also be allowed to read the system's libraries and to start itself, or it could not start at all.
Compared on macOS 27.2.1:

| Tried in the process | `sandbox-exec`, first trial | `sandbox_init`, version 3 |
|---|---|---|
| Read or write files of the user | denied | denied |
| Read `/usr/lib`, start its own program | allowed | denied |
| Connect, listen, also to Unix sockets by their path | denied | denied |
| Read the environment of another process | **allowed** | denied |
| Send a signal to another process | denied | denied |
| Look up Mach services | not tried | denied |
| Use the sockets it was given | works | works |

What Apple supports instead does not fit: the App Sandbox still lets a process start programs and read the environment
of others, XPC services and extensions need an app bundle, and Endpoint Security needs an entitlement that Apple has
to grant. `sandbox_init` has been marked as deprecated since macOS 10.8, and the profile language is not documented.
Chromium, Firefox and Nix use it all the same. A new macOS can break it, so it is tested on each, and it fails closed.
**macOS 26 has not been tried.**

**If the process ends,** the VM has no network any more. That is the safe way to fail, and the session says so and ends.
If the session process ends, its sockets close, and the network process ends as well.

## Tests

| Test | Where |
|---|---|
| The filter, frame by frame, and with 500,000 changed frames | everywhere |
| A second smoltcp plays the guest: the services, denied ports, too many connections, a guest that does not read, both ends going away | everywhere |
| Broken and odd frames with right checksums: no panic, no more connections than allowed, none but to a service | everywhere |
| Connections that go wrong later: more than the window at once, segments around its edges and in any order, all flags, odd options, services that end in between | everywhere |
| The network process sends nonsense, too much, or nothing: the session process neither fails nor waits for it | everywhere |
| The process under its sandbox tries everything in the table above and more, and the same without a sandbox, where it has to work | on macOS |
| A real VM | `make test-vm` on macOS |

With a real VM, on an M5 Max: `npm install` through the proxy works, other ports are refused within a millisecond and
reported, and one connection carries about 450 MiB/s from the session process to the VM.

## Open

- A bandwidth limit such as Firecracker's 125 MB/s.
