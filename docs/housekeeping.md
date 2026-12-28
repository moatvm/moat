# Images, their clean-up, and what sessions take

Moat keeps every image it has [converted](rootfs.md), because the next session with it starts at once then. They take
gigabytes, so they can be looked at and removed, and those that nobody uses any more go by themselves.

```bash
moat images          # the converted images, their size and when they were last used
moat images prune    # remove those that no session uses
moat ls              # the running sessions, with what each takes of the CPUs and the memory
```

| What | Where | How it goes |
|---|---|---|
| Converted images | `images/` in the [state directory](run.md#files-on-the-host) | `prune`, and [by themselves](#by-themselves) |
| Copies of images for the VMs, only on Linux | [`moat-vmd`](vm.md#disks), only for root | at most 4 per user, after 30 days, and `prune` |
| What a VM has written | `moat-vmd`, on macOS `vms/` | with the VM |
| Session logs | `sessions/` in the state directory | they stay, until [`moat log prune`](log.md#moat-log-prune) |
| Files that came back [besides the commits](output.md) | `outputs/` in the state directory | they stay, until [`moat outputs prune`](output.md#moat-outputs) |
| Which policies the user [has agreed to](policy.md#whose-policy-it-is) | `policies/` in the state directory | the last 16 of each repository stay. Without the directory Moat asks again |
| Disks with [sign-ins](sign-ins.md) the user wants to be kept | `moat-vmd`, on macOS `sign-ins/disks/` in the state directory | at most 64 per user, after 30 days without use, and `moat sign-ins forget` |
| Images in Docker or Podman, and directories for `--image` | the user's | not Moat's |

## `moat images`

```
IMAGE                                   DIGEST        SIZE     LAST USED
ghcr.io/moatvm/base@sha256:3f0c…        3f0c1d9a77b2  650 MiB  in use
oci:/home/jane/app/my-image             b81e60c2f4d5  1.9 GiB  2h10m ago
oci:/home/jane/app/my-image             07aa9be13c68  1.9 GiB  3d ago
docker.io/library/node:24               c2d4417e0f9b  1.1 GiB  12d ago
```

- **The name** is the reference that was last used for the image. An image that was built again has the same name and
  another digest, so both are shown. `?` stands for what is not known, for example because an older version of Moat has
  converted the image and nobody has used it since.
- **The size** is what the file takes on the disk. The file is sparse, so its length says too much. Where the copy for
  the VMs shares its blocks with the image (Btrfs, XFS, APFS), removing the image frees less than that.
- It works without `mke2fs` and without `moat-vmd`, and makes no request to a registry.

`moat images prune` removes every image that is not in use, and says which ones and how much that was. It does not ask:
the images are a cache, and the next session that needs one makes it again. That takes some minutes and, for an image
from a registry, the network.

### The copies of `moat-vmd`

On Linux `prune` also removes the copies that `moat-vmd` keeps for the user. Otherwise up to four images would stay on the
disk for up to 30 days, where only root can see them, and somebody who frees space expects that it is free afterwards.
The [request](vmd.md#messages) for that is `forget`. It names nothing: `moat-vmd` removes all copies of whoever asks,
which the kernel tells it (`SO_PEERCRED`), and answers how many there were and how much space that has freed.

- **VMs that run are not disturbed.** Each has a hard link to its copy, so the space is free when the last of them ends.
  `prune` says so if there are any.
- **A session that is just starting is not disturbed either.** Whoever has found a copy holds the lock on the user's
  directory until the VM has its link, and `forget` waits for that lock. A copy that is still being made stays.
- **All copies go, also those of images in use.** The next session with such an image makes the copy again, which takes
  0.6 s for 1 GB.
- **If `moat-vmd` cannot be reached** or refuses, because the user has 8 VMs already, `prune` still removes the images,
  says that the copies are still there, and exits with 125.

## Which images are in use

**A session holds a shared lock (`flock`) on the file `lock` next to the image, from the moment it has found the image
until it ends.** Whoever removes an image needs the exclusive lock and does not wait for it: an image that is locked is in use.
The kernel gives the lock back when a session process dies, so nothing can be left locked, and there is no list of users
that could be wrong.

The VM would not need the image that long, because it reads a [copy](vm.md#disks). But two things do:

- **While `moat-vmd` makes the copy, the file must not be removed.** Removing it changes the time of its last change, by
  which `moat-vmd` notices that an image was changed while it was copied. The session would fail to start.
- **An image of a running session is likely to be needed again**, so `prune` leaves it alone.

The lock is not on `rootfs.ext4` itself, because nobody can write to that file: where the home directory is on NFS, an
exclusive lock needs a file that is open for writing.

Between finding an image and locking it, somebody can remove it. So after locking, the session looks whether the path
still leads to the same lock, and starts over if not. A new image is locked before it is put into the store.

**Whoever changes which images there are, or looks which ones are in use, holds the lock on the file `lock` in the store**,
for a moment. Otherwise two of them could take each other for sessions, because whether an image is in use shows only by
trying to lock it.

An image is removed by moving its directory to `tmp/` first. So the store never holds half an image, and what a crash
leaves in `tmp/` goes a day later, as with conversions.

## When an image was last used

Each image has a small file `used.json` next to it, with the reference and the time of the last start. It is written to a
new file and renamed. If two sessions start at once, one of them wins, and both are right. If it cannot be written or
read, the session starts anyway, and the time of the conversion counts.

**The time must not be kept as the modification time of `rootfs.ext4`.** Setting that changes the time of the last change
too, and `moat-vmd` would take the file for a new image and copy it at every start.

## By themselves

After a session has found or made its image, it removes others that are not in use:

- those that were not used for 30 days, as with the copies of `moat-vmd`,
- the ones not used for the longest time, as long as there are more than 8.

The second rule is for people who work on an image of their own: every build makes a new one of a gigabyte or more. Eight
is also how many VMs a user can have at a time. Images in use do not go, so there can be more for a while. Both numbers are
constants, like the limits of `moat-vmd`.

Images from an older Moat need no rule. The [cache key](rootfs.md#from-image-to-file-system) has the init binary in it, so
after an update they are never used again and go after 30 days.

If something cannot be removed, the session says so and goes on.

## CPU and memory in `moat ls`

```
SESSION  AGENT   STATE                 SINCE  CPU   MEMORY          REPOSITORY
4be1c0   claude  attached              1h12m  135%  2.6 of 4.0 GiB  /home/jane/app
a07f3e   codex   detached, 1 question  8m     0%    0.9 of 4.0 GiB  /home/jane/lib
```

**The numbers come from the host's kernel, never from the guest**, which could say anything. Every VM has a
[cgroup](vm.md#limits) that counts them.

| Column | From | Meaning |
|---|---|---|
| CPU | `usage_usec` in `cpu.stat`, read twice, 250 ms apart | as in `top`: 100% is one CPU, so a VM with two has at most about 200% |
| MEMORY | `anon` in `memory.stat` | what the VM takes from the host, of what the guest has |

- **Not `memory.current`:** that includes the page cache of the VM's disks, which the kernel takes back when it needs the
  room. After a build it would nearly always look full.
- **Memory only goes up.** What the guest has touched once stays with the VM until it ends, because the VM has no balloon
  device. So the column says what the session costs the host, not what the programs in the VM need right now.

**How the numbers get there.** `moat-vmd` puts two open files into the answer to [`prepare`](vmd.md#messages): `cpu.stat`
and `memory.stat` of the VM's cgroup, for reading. The session process reads them when somebody asks for `info`
([the socket](attach.md#the-socket)), and adds the CPU time, the time of the reading and the memory to its answer.
`moat ls` asks all sessions, waits 250 ms and asks them again.

- `moat-vmd` still passes on only numbers and open files, and no name of a cgroup is needed. The files belong to this
  cgroup for good: once it is gone, reading them fails, even if another VM gets its name.
- This needs no request to `moat-vmd`, and it has nothing to do while the session runs.

If there is no number, because the VM is just starting or the system has none, the column shows `-`.

## Security

- **Nothing here can be reached from the VM.** The image names are what the user has typed, the times and sizes come from
  the host's file system. Names are still printed without control characters, as repositories in `moat ls` are.
- **The new files let nobody do anything.** They can only be read, and say how much CPU and memory the user's own VM
  takes.
- **`prune` deletes only in Moat's own directory:** directories in `images/` that have the form of a cache key. It follows
  no links, and refuses a state directory that others can write to, as sessions do.
- **`forget` gives users nothing new.** It names nothing, so it cannot be pointed at something else, and it reaches only
  the copies of whoever asks. Those they can already push out by starting VMs from four other images.
- **`reference` in `used.json` has no credentials in it**, because references cannot have any. If
  [private registries](rootfs.md#where-images-come-from) come, that has to stay so.

## macOS

Images, their locks and `prune` are the same. There is no `moat-vmd`: each VM has a [clone](vm-macos.md#the-vm) of the
image, which goes with the VM and is not disturbed when the image is removed. There is no cgroup either, so CPU and memory
show `-` until somebody has found out where to get them: the VM runs in a process of Apple's, not in the session process.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| What goes and what stays: in use, age, number, a broken `used.json`, links and other files in `images/` | nothing | `make test` |
| Sessions that find and convert an image while others remove all they can | nothing | `make test` |
| Marking an image as used changes nothing by which `moat-vmd` knows it | nothing | `make test` |
| The tables and their units, a session without numbers | nothing | `make test` |
| `forget`: whose copies, those of VMs that run, one that is still being made | Linux | `make test` |
| A VM that computes and one that sleeps, a guest that fills its memory and one that fills the page cache | KVM, root | `make test-vm` |
| The files from `prepare` cannot be written to, and say nothing any more after the VM has ended | [`moat-vmd`](vmd.md#installing-it), KVM | `make test-vmd` |
| `forget` while VMs run and start; with values or files, or after `prepare`, it is refused | the same | `make test-vmd` |
| `moat images`, `prune` next to a running session, and `ls` | the same, the internet, Docker or Podman | `make test-session` |

## Not here yet

- Limits the user can change.
- CPU and memory on macOS.
