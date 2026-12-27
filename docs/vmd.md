# moat-vmd: the part that needs root

Starting a microVM needs root: network namespaces, device nodes, files of other users, the jailer. The rest of Moat does
not. So the VM is made by a small program of its own, `moat-vmd`, and `moat run` is an ordinary program of the user.

```
moat run ──starts──▶ session process ──/run/moat-vmd.sock──▶ moat-vmd ──jailer──▶ Firecracker
 the user             the user                                root                a user of its own
                      proxy, resolver, credentials, Git       numbers and an image in, open sockets back
```

The session process parses what a hostile guest sends: packets for the proxy and the resolver, messages over vsock, Git
bundles, output for the terminal. If one of these parsers has a bug, the attacker now gets the rights of the user and not
those of root. `moat-vmd` reads nothing that comes from a guest.

## One process per VM

systemd listens at `/run/moat-vmd.sock` and starts a `moat-vmd` for every connection (`Accept=yes`). It makes **one VM,
and the connection is that VM's lifetime**: when it closes, for whatever reason, the VM ends and everything it had is
removed. There is no daemon that knows all VMs, so none that can lose track of them, and an update does not touch the VMs
that run.

`moat-vmd` takes the connection from standard input. Whatever can pass it a socket there can start it, so systemd is
not the only way. Its environment has to be clean, and it says so if SIGCHLD is ignored, because then it could not wait
for `ip` and `nft`.

It has no arguments and no configuration. Firecracker, the jailer, the kernel and `mke2fs`, which makes the VM's own disk,
are next to the program itself, and it refuses to run them if anybody but root could have changed them or a directory
above them.

## Who may use it

The socket belongs to the group **`moat`**, mode 0660. Members can start VMs without a password. **They do not become
root by it**, unlike the members of the group `docker`: there is no request with a path, a command, a mount or a network
in it.

What members do get:

| Limit | |
|---|---|
| VMs of one user at a time | 8 |
| vCPUs of a VM | 8 |
| Memory of a VM | 16 GiB |
| Image of a VM | 80 GiB |
| What a VM writes | 10 GiB |
| Images that are kept for the next VM | 4, and those of VMs that run |
| [Disks with a sign-in](sign-ins.md#the-disk) | 64 of 1 MiB |

VMs do not count towards limits the administrator has set for the user's own processes and files (cgroups, quotas). A
member can use up a machine's memory and the disk under `/var/lib/moat-vmd`, as with any program of theirs, and can keep
others from getting a VM with an endless stream of connections, as long as it goes on (the queue holds only 16). So the group is for people who may work on the machine,
not for strangers.

## Messages

The socket keeps messages apart (`SOCK_SEQPACKET`). A request is six numbers of 64 bits: the version of the protocol,
the operation and up to four values. An answer is three numbers, a text if something failed, and open files.

| Request | Values | Open files | Answer |
|---|---|---|---|
| `prepare` | vCPUs, memory in MiB, the session's number for the host name, the number of the [disk with the sign-in](sign-ins.md#the-disk) or 0 | the image, for reading | the five sockets of the VM's network, the firewall's log, [what the kernel counts for the VM](housekeeping.md#cpu-and-memory-in-moat-ls) (two files, for reading), the [notice](#when-moat-vmd-has-to-stop); and whether the VM has that disk, because another one can have it |
| `boot` | | | |
| `connect` | | | a new connection to Firecracker's vsock device |
| `counters` | | | how many packets the firewall has stopped |
| `end` | | | after everything is removed |
| `forget` | | | how many copies of images it has removed, and how many bytes that has freed |
| `forget-kept` | the number of a disk with a sign-in | | whether there was one, which is removed now |

They come in this order: one `prepare`, one `boot`, then the others. Only these two come instead of all of them: `forget`,
for [`moat images prune`](housekeeping.md#the-copies-of-moat-vmd), removes the copies of whoever asks, and `forget-kept`, for
[`moat sign-ins forget`](sign-ins.md#the-disk), a disk of theirs. Anything else ends the connection, and so does the first request if it takes longer than 10 s.

**Why numbers:** there is nothing in them to parse and nothing that could mean something else to a program they are passed
on to. The host name is `moat-` and the number as six hexadecimal digits.

**The image** comes as an open file, so `moat-vmd` reads only what the user can read, and it needs no access to the user's
home. The first VM of a user with an image makes a [copy](vm.md#disks) that belongs to root and that all further ones
read. The user never gets a file with which a VM's disk can be written: with one they could change the disk of a VM that
runs, or make it larger than any limit. On Btrfs and XFS the copy shares its blocks with the image if both are on the
same file system; otherwise it takes a moment (1 GB: 0.6 s).

**The disk with the sign-in** is the only thing that a VM writes and the next one reads. `moat-vmd` makes it, empty, in a
directory of whoever asks, hands it to the VM and never reads it. The user does not get it either. What is on it is
[encrypted](sign-ins.md#encryption), and `moat-vmd` does not learn the key.

**The sockets** are in the VM's network namespace, where there is nothing but the VM ([vm.md](vm.md#network)). Having them
does not let a user into the namespace, and they cannot be used to reach anything else.

**vsock:** the answer to `connect` is the connection before the line that says which port is meant. That line and everything
after it is between the session process and the guest. `moat-vmd` checks only that the socket is the one Firecracker has
made ([why](vm.md#the-jail)).

## When moat-vmd has to stop

With SIGTERM, as when the machine shuts down, the agent's work must not be lost. So one of the files from `prepare` is a
pipe on which nothing ever comes: when `moat-vmd` closes its end, the session has 75 s to finish. It ends the agent as
[SIGTERM](run.md#signals-and-crashes) does, fetches its work and says `end`. `moat-vmd` serves it meanwhile, and ends the
VM if it takes longer.

| What dies | What happens |
|---|---|
| The session process | the connection closes, `moat-vmd` ends the VM and removes everything |
| `moat-vmd`, by SIGKILL | its [watchdog](vm.md#lifetime-and-crashes) ends the VM; the next `moat-vmd` removes the files. The session notices by the pipe |
| The machine | the first `moat-vmd` after the start removes the files |

## The unit's sandbox

[`moat-vmd@.service`](../deploy/systemd/moat-vmd@.service) takes away what the program does not need, for the case that
it has a bug nevertheless: it sees no home directories, cannot write outside of its own directories, `/run/netns` and
the cgroups, has no network of the host (`PrivateNetwork=yes`), no devices but `/dev/kvm`, `/dev/net/tun` and the harmless ones,
cannot load kernel modules, has only the capabilities
that the jailer and the network need, and only the system calls for these. Firecracker inherits that and restricts itself
further.

`CAP_SYS_ADMIN` has to stay, because namespaces and mounts need it. So the sandbox makes an attack harder, but `moat-vmd`
stays a program with the power of root, and that is why it is small.

## Installing it

```bash
make dist                       # as you
sudo make install               # to /usr/local; PREFIX=/opt/moat for another place
sudo usermod -aG moat "$USER"   # then sign in again
```

| Path | What |
|---|---|
| `$PREFIX/bin/moat` | the program |
| `$PREFIX/lib/moat/` | `moat-vmd`, Firecracker, the jailer, the kernel, `mke2fs`, `moat-init` |
| `/etc/systemd/system/moat-vmd.socket`, `moat-vmd@.service` | the units |
| `/etc/tmpfiles.d/moat-vmd.conf` | makes `/run/netns`, which `ip` otherwise makes only when it needs it |
| `/var/lib/moat-vmd/` | the jails of running VMs and the [copies of images](vm.md#disks), and the [disks with sign-ins](sign-ins.md#the-disk), only for root |
| `/run/moat/` | locks, only for root |

`sudo make uninstall` ends the VMs and removes all of it, but not the group.

`journalctl -u 'moat-vmd@*'` shows who has started which VM and what went wrong.

## Attacks

The adversary here is not the guest but a program with the user's rights, for example an attacker who has taken over the
session process from inside of a VM.

| Attack | Countermeasure |
|---|---|
| Become root with odd requests | only numbers, each checked against its limits; seven operations in a fixed order; a message that is cut off or has too many files ends the connection |
| Have root read a file the user cannot | no paths; the file is opened by the user, has to be a regular file and at least 1 MiB (what the kernel shows in `/proc` says 0) |
| Get at the VM of somebody else | a connection can only name its own VM; jails and locks are in directories of root's; the VM's user is new for each |
| Exchange the image after it was checked | the size is read once, a file that has another one afterwards is refused, and nobody can write to the copy |
| Have the VM of somebody else start from an image of the attacker's | each user has copies of their own, and `SO_PEERCRED` says who the user is |
| Pass off a changed image as one that is there already | the copy is found by the time of the file's last change, which users cannot set, and an image that changes while it is copied is refused |
| Remove the copies of somebody else, or one that a VM needs | `forget` names nothing, and `SO_PEERCRED` says who asks; a VM that runs has a link to its copy, and one that starts holds a lock until it has |
| Get at the sign-in of somebody else | the disks of each user are in a directory of their own, `SO_PEERCRED` says who the user is, and a number says nothing about whose it is |
| Have two VMs write to one disk, or keep one from the next VM | a lock that `moat-vmd` holds until the VM has ended, and that goes with it |
| Fill the disk with copies | four for each user, one more for each VM that still runs from an older one, and none that was not used for 30 days |
| Get out through a socket of the VM's network | there is no interface to anywhere, and a socket cannot change its namespace |
| Hold things up: say nothing, take no answers, give a file that never ends reading | 10 s for the first request and for taking an answer; the rest costs only the user's own 8 places. An image that takes forever to read holds up only VMs of the same user that need a new copy, as long as reading it hangs |
| Put another program in place of Firecracker | everything that runs is root's, checked up to `/` |

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Messages, limits, order, files that are no images | Linux | `make test` |
| The installed service, by a user who wants more than a VM | `sudo make install`, KVM | `make test-vmd` |
| Whole sessions as a user without root, and an orderly stop in the middle of one | the same, the internet | `make test-session` |

## Not here yet

- **Limits the administrator can change**, and one for all users together.
- **Without any root:** user namespaces instead of the jailer would need no service, but would give up the VM's own user.
- **Other systems with systemd** than Debian 13 are not tested. SELinux may need a policy.
- macOS needs no such service: Virtualization.framework works without root.
