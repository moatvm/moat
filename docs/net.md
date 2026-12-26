# What the guest sends, for the services

`moatvm-net` is the interface between the network of a VM and the services on it, the [proxy](proxy.md) and the
[resolver](dns.md). They do not know what kind of network that is:

| | Where connections and messages come from |
|---|---|
| Linux | sockets in the network namespace of the VM ([vm.md](vm.md#network)) |
| macOS | a network stack in the session process ([stack.md](stack.md)), not implemented yet |

The crate has two traits, and implements them for the sockets of tokio:

- `Listener::accept` waits for the next connection, which is anything that can be read and written.
- `Datagrams::receive` waits for the next message, and `answer` sends one back without ever waiting: a guest that takes
  nothing must not hold up the others.

## Only the guest may be at the other end

Whoever can connect to the proxy can send requests with the user's credentials, because the proxy puts them in. On Linux
nobody but the guest reaches the sockets, as they are in its namespace.

**So a service of a session never listens on an address of the host, `127.0.0.1` included.** Every program on the
machine could connect there, also one of another user. This is why the interface is not just a socket: on macOS there
are no namespaces, and the connections have to stay in the memory of the session process.
