# moat-init

`moat-init` is PID 1 in the microVM. It sets the guest up and then does what the host asks for over vsock: run
programs, move files, reach ports, end the VM. The protocol is in [proto.md](proto.md).

It is a static binary (`make build-init`, linked with musl, about 1 MB), so it works in every image. The
rootfs converter puts it at `/sbin/moat-init`, and the kernel starts it with `init=/sbin/moat-init`.

| Part | Code in `crates/moatvm-init` |
|---|---|
| Boot, vsock listener, shutdown | `src/boot.rs` |
| Kernel parameters, `/etc/hosts`, `/etc/resolv.conf` | `src/params.rs` |
| Network interfaces (rtnetlink) | `src/net.rs` |
| One operation per connection | `src/serve.rs` |
| Users, `PATH`, environment | `src/resolve.rs` |
| A program's streams and terminal | `src/exec.rs` |
| Starting, signalling and reaping processes | `src/processes.rs` |
| Files | `src/files.rs` |
| The clock | `src/clock.rs` |
| `moat-init seal` and `unseal`: the encrypted copy of a [sign-in](sign-ins.md#encryption) that is kept, a program of its own and not PID 1 | `src/seal.rs` |
| System calls that need `unsafe` | `src/sys.rs` |

## What it does not protect

**`moat-init` is not a security boundary.** The agent may be root in the VM and can then do to PID 1 what it likes.
Everything that holds the agent back is on the host: the network, the proxy, and a host side that believes nothing the
guest says ([proto.md](proto.md#what-the-host-may-rely-on)). `moat-init` gets no secret that the agent must not have.
The [key for a sign-in](sign-ins.md#encryption) that is kept is none: it opens only what the agent gets anyway.

Two things it does keep up, because they cost nothing and make life harder for code that is not root:

- It accepts vsock connections from the host only, so no program in the VM can have it start something as another
  user.
- It runs a program as the user the host names, with that user's groups and nothing of its own environment.

## Boot

1. Read the parameters below, and make `/` writable. The root disk is [shared with other VMs](vm.md#disks) and read-only,
   so what is written goes to the disk `moat.scratch`: an overlay of both becomes the new root. The overlay is put
   together under `/run`, where nothing of it is left to be seen afterwards. A directory of the image can be renamed (`redirect_dir`), which
   containers usually cannot do.
2. Mount `/proc`, `/sys`, `/dev`, `/dev/pts` and `/dev/shm`. `/run` and `/tmp` are created if the image has none; they are
   in the overlay, which is gone with the session.
3. Raise the limits for open files (65,536 soft, 1,048,576 hard) and memory maps (1,048,576): the kernel's own are too
   low for builds and file watchers. Lower the one for processes and threads to 4,096 per user. Root is exempt, so
   `moat-init` can still end an agent that has started a fork bomb.
4. Set the hostname, bring up `lo` and `eth0`, write `/etc/hostname`, `/etc/hosts` and
   `/etc/resolv.conf`.
5. Listen on vsock port 1024. The host notices with `hello`, which also says how long this took.

If a step fails, `moat-init` says so on the console and ends the VM. A guest that is set up only in part would lead to
errors that are harder to find.

| Kernel parameter | Meaning | Default |
|---|---|---|
| `moat.ip=198.18.0.2/30` | IPv4 address of `eth0` | none: only `lo` comes up |
| `moat.gw=198.18.0.1` | default route | none |
| `moat.dns=198.18.0.1` | name server | the image's `/etc/resolv.conf` |
| `moat.hostname=fix-tests` | hostname, one label | `moat` |
| `moat.scratch=/dev/vdb` | disk with an empty ext4 for everything that is written | none: the root disk itself is made writable |

An unknown or invalid `moat.*` parameter ends the boot: host and guest come from the same build. The parameters are
the same for every VM except for the hostname, and nothing on the command line is secret. Everything else comes over
vsock.

IPv6 is not configured, apart from `::1`.

## Programs

A program runs in a session of its own, as the user the host named. `PATH`, `HOME` and `HOSTNAME` are added to its
environment when they are missing. A relative directory in `PATH` is ignored: it would mean the working directory,
which the agent fills.

There are no namespaces around it. The VM is the container, and several programs of one session, such as the agent and
a `git bundle` afterwards, should see each other's files and processes.

When the main process of a program has ended, its output is read until it is quiet for 100 ms, for at most 2 seconds.
What the program itself wrote is sent even if the host takes longer to read it: the limit is there for what it left in
the background, which may never stop writing.
What it left in the background keeps running, as after a logout, until the VM ends. When the *host* goes away, the
process group is killed.

**Reaping.** One thread collects every child, because PID 1 inherits all orphans. Programs are started, signalled and
collected under one lock. So a signal never goes to a process that got the pid of one that has ended, and a program
that ends at once is not missed.

**Out of threads.** A program needs up to four threads in `moat-init`, and a fork bomb can use up all there are. If one
cannot be started, the program is killed and the connection closed, so the host gets an error and does not wait.

## Files

`put_file` writes to a temporary name in the same directory and renames when the content is complete. Missing
directories are created and belong to the file's user. `get_file` reads regular files only: a pipe would block, and a
device may never end.

A directory goes through a program instead, for example `tar`, and the workspace as a Git bundle.

The session CA is an ordinary file: the host puts it into the VM and points the tools at it through the environment
(`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and so on). That belongs to [`moat run`](run.md#the-agents-environment), not
here.

## The clock

The guest gets the time of day once, when it boots. If the host sleeps after that, the guest's clock stands still. After a
night that is some hours: commits and files get wrong times, and once it is more than a day, certificates that the proxy
makes for hosts that are new to the session are not valid yet for the guest.

So the host sends its time with `set_clock`, together with the [question whether the guest has
restarted](vm-macos.md#lifetime), every five seconds. `moat-init` sets the clock if it is more than a second behind.
**It never sets it back,** because programs do not expect that.

The guest learns the time of day, which it could also read in any answer of a web server. Root in the VM can set the
clock to what it likes, before and after that, and harms only itself.

## Shutdown

`shutdown` sends SIGTERM to every process and, after the grace period, SIGKILL to what is left. Then it syncs and
reboots: with `reboot=k` on the kernel command line that ends Firecracker. On aarch64 it powers off instead, because
Virtualization.framework starts a guest that reboots again. If the VM does not end, the host kills it.

## Tests

`make check` runs the server against the host's client over socket pairs, without a VM and without root
(`tests/guest.rs`).

`make test-init-vm` boots it as PID 1 in Firecracker (`tests/microvm.rs`): what the guest looks like, that programs in
the VM reach neither it nor the host over vsock, that no byte is lost, and that the VM ends when it should. It needs
Linux with KVM but no root, and `KERNEL=` with a guest kernel, a `firecracker` and a static `busybox`. CI does not run
it yet.

## Not here yet

- **Disks** such as a cache per project: a `mount` operation, when there is something to mount.
- **Snapshots**, a [later option](concept.md#images): after a restore the guest's clock is wrong. `set_clock` is there
  for that.
- **A Linux host that sleeps:** the host asks and sends its time on macOS only. A laptop with Linux needs it as well, and
  nobody has tried what else happens there.
