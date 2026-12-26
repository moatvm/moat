# The network of a VM on macOS

**Status:** a proposal. Nothing of it is implemented; a [spike](vm-macos.md#what-the-spike-showed) has shown that it
works.

macOS has no network namespaces and no nftables. `moatvm-stack` takes their place: it reads the Ethernet frames of the
VM, drops what is not allowed, and ends the guest's connections in the session process. It answers attacks 3, 4 and 5 of
the [threat model](threat-model.md) in the way the [firewall](vm.md#firewall) does on Linux.

```
  VM process of macOS          │  session process
                               │
  eth0 198.18.0.2/30 ── frames ┼─► filter ─► smoltcp 198.18.0.1 ─► moatvm-net ─► proxy, resolver
                               │     └─ denials ─► session log
```

The frames come over a pair of Unix datagram sockets. One end belongs to Virtualization.framework, the other one to the
stack. **macOS itself never sees these packets:** there is no interface, no route and no firewall rule that could be
wrong or that a VPN could change.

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

## Where it runs

In the session process, on a thread of its own. **That process also holds the user's API key**, and here it parses
frames that the attacker wrote; on Linux the kernel does. smoltcp is memory safe, so what remains are panics and endless
loops. A panic ends the thread, and with it the network of the VM: the safe way to fail.

The interface leaves room for a process of its own without rights, which passes connections on as file descriptors.
That is worth it if the stack turns out to have holes, or if it needs unsafe code.

## Tests

| Test | Where |
|---|---|
| The filter, frame by frame | everywhere |
| A second smoltcp plays the guest: the services, denied ports, too many connections, a guest that does not read | everywhere |
| Random and mutated frames: no panic, and nothing denied gets to a service | everywhere |
| A real VM | on macOS, with the backend |

## Open

- The MTU: 1500 gave 848 MiB/s in the spike, 65,000 gave 2,147 MiB/s. The proxy is slower than both, so 1500 to start
  with.
- A bandwidth limit such as Firecracker's 125 MB/s.
