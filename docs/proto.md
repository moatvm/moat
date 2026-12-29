# Guest protocol

How the session process on the host talks to [`moat-init`](init.md), PID 1 in the microVM: start commands, move
files, reach ports in the VM, shut down. It runs over vsock, not over the network, so it works however tight the
network policy is.

| Part | Code |
|---|---|
| Frames: encoding, limits | `crates/moatvm-proto/src/frame.rs` |
| Messages | `crates/moatvm-proto/src/message.rs` |
| Host side: the client `Guest` | `crates/moatvm-proto/src/host.rs` |
| Bytes between a connection and a TCP socket, for both sides | `crates/moatvm-proto/src/tunnel.rs` |
| What both sides know about [`moat-init seal`](sign-ins.md#encryption) | `crates/moatvm-proto/src/seal.rs` |
| Guest side | `crates/moatvm-init/src/serve.rs` |

The crate has no code for one platform or hypervisor. Whoever holds the VM implements `Dial`: open a stream to a vsock
port of the guest and return it as a `UnixStream`.

## Connections

**The host opens every connection.** `moat-init` listens on guest port 1024 and accepts the host (CID 2) only. The
guest never opens a connection, and the host has no listener for it. So

- code in the VM finds nothing on the host that it could connect to: there is no service to attack, only answers to
  questions the host asked;
- a snapshot can be taken as soon as `moat-init` listens. Restoring one drops the open connections, but the listener
  stays, and the host connects as if the VM had just booted. Snapshots are a [later option](concept.md#images).

**One connection carries one operation.** The host sends a `Request`, the guest answers with a `Reply`, and what
follows depends on the operation. Then the connection ends. There is no multiplexing: each stream has a
connection of its own, so a program that does not read its input holds up neither its own signals nor anybody else's
output.

| Operation | After the request | For |
|---|---|---|
| `hello` | `hello` with the guest's version | waiting until the VM is up |
| `exec` | `started` with an id, then streams until `Exit` | the agent, Git, everything that runs in the VM |
| `signal` | `ok` | a signal to a running `exec`, by its id |
| `resize` | `ok` | the new size of its terminal |
| `put_file` | `ok`, then the host sends `Data`… `Eof`, then `ok` | the workspace's bundle, the session CA |
| `get_file` | `ok`, then the guest sends `Data`… `Eof` | the result |
| `connect` | `ok`, then `Data`… `Eof` in both directions | a TCP port on the guest's loopback, for `--publish`, which `moat run` does not have yet |
| `set_clock` | `ok` | the time of day of the host, after which the guest [sets its clock](init.md#the-clock) |
| `shutdown` | `ok`, then the VM ends | stopping cleanly |

Instead of the expected reply the guest can always send `error` with a message.

Passing MCP servers of the host into the VM needs connections the other way. When that comes, each server gets a
socket of its own that exists only if the user asked for it; this protocol does not change.

## Frames

Every frame is a type byte, a big-endian `u32` length and the payload.

| Frame | Direction | Payload | At most |
|---|---|---|---|
| `Request` (1) | host to guest | JSON, the first frame of a connection | 1 MiB |
| `Reply` (2) | guest to host | JSON | 64 KiB |
| `Data` (3) | both | raw bytes, never empty: standard input or output, a file, a tunnel | 64 KiB |
| `Stderr` (4) | guest to host | raw bytes, never empty | 64 KiB |
| `Eof` (5) | both | empty: this direction is done | 0 |
| `Exit` (6) | guest to host | JSON `{"code":143,"signal":15}`; code is 128 + signal when a signal ended it | 1 KiB |
| `Credit` (7) | guest to host | big-endian `u32`, not 0: so many more bytes of input may come | 4 |

The end of a direction is a frame and not a half-closed socket, because Firecracker's vsock device closes the whole
connection when the host's side of it is closed for writing.

`hello` carries the version. Host and guest must have the same one: `moat` puts the `moat-init` it was built with into
the VM, so there is nothing to negotiate.

Arguments, environment variables and paths are JSON strings, so they have to be UTF-8.

## Exec

`exec` takes the arguments, the environment, the working directory, the user (`name`, `uid`, `name:group` or
`uid:gid`) and, optionally, the size of a terminal. Without a terminal `Data` is standard output and `Stderr` standard
error; with one, everything is `Data`. The host's `Data` is standard input and its `Eof` closes it. At a terminal,
`Eof` has no meaning and is ignored: the end of input is a character there.

**If the connection ends, the process gets SIGKILL**, together with its process group. Nobody could read its output or
learn how it ended. Reattaching ([`moat attach`](attach.md)) goes to the session process on the host, which keeps the connection.

**Input has a window.** At most 256 KiB of it may be on their way to the program; when the program has taken some, the
guest allows as much again with `Credit`. So `moat-init` can always read from the connection, however long the program
does not read its input, and that is necessary: once a connection's buffer in the guest is full, Firecracker stops
looking at the host's end of it and does not notice that the host has closed it. The program would run on.

If the host does not read, output backs up and the program blocks while writing. Nothing is dropped.

`connect` has no window. If a server in the VM does not read, it learns only when it reads again that the client is
gone.

## What the host may rely on

The guest is hostile ([threat-model.md](threat-model.md)): whoever is root in the VM can replace `moat-init` and answer
whatever they like. The host side therefore treats every byte as an attack:

- A length over the limit of its frame type, an unknown type, a frame that does not belong at this point, an empty
  `Data` and malformed JSON end the operation with an error. Nothing panics.
- Memory is bounded by one frame per connection, and the host decides how many connections there are.
- Every wait for a reply has a deadline, for the operation as a whole: a guest that sends one byte at a time, or
  stops reading, does not stretch it. `get_file` and `run` also have a limit in bytes, and `run` gives up after 30 s if
  the program does not even start. Only the streams of `exec` and `connect` are open-ended, because the program behind
  them is.
- A message in `error` is text from the attacker. `Error` shows it with control characters and gaps of
  several blanks escaped, so it cannot drive the user's terminal or look like a line of Moat's, and at most 1 KiB of it.
- `Credit` never raises the window above its size, however much the guest claims to have taken.
- An exit code says what the guest claims, not what happened.

**The output of `exec` is passed on as it is.** With a terminal it has to be: Claude Code draws with escape sequences.
Whoever shows it to the user decides what to filter; `moat run` has [a filter for terminals](run.md#terminal).

**Secrets:** the environment is never in an error message or in `Debug` output, on either side. It should hold only
placeholders, but a user can put anything into it, and the copy of a sign-in gets its [key](sign-ins.md#encryption) there.
