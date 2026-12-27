# Staying signed in

With a Claude or ChatGPT subscription the user signs in inside the VM. The VM is gone when the session ends, so without
more they would sign in again in every session. Moat can keep the sign-in for the next session of the same repository,
once the user has said yes to that.

```bash
moat run claude --subscription    # asks once whether to keep the sign-in for this repository
moat sign-ins                     # for which repositories one is kept
moat sign-ins forget              # removes all of them
```

**Moat never handles the sign-in itself.** The user signs in with the agent's own, unmodified program, at Anthropic's or
OpenAI's own page. What the program has written down then stays on a small [encrypted](#encryption) disk that only VMs
read and write. No code of Moat on the host reads that disk, and the proxy knows none of the tokens. It is the virtual
machine that is kept, or rather one file of it, as with a container whose configuration directory is on a volume, which
is how [Anthropic](https://code.claude.com/docs/en/devcontainer) describes it for dev containers. Its
[terms](https://code.claude.com/docs/en/legal-and-compliance) say that the sign-in has to go through Anthropic's own
flow, and it does. They do not mention a tool that keeps the disk of a VM, so this is Moat's reading of them.

## Why not the sign-in of the host

The user is often signed in on their own machine already, and Moat could copy that into the VM. It does not:

- **Moat would read the tokens** from the keychain or a file and pass them on. Anthropic's
  terms do not let a tool collect, store or pass on credentials of Claude.ai, and neither do the rules of this project.
- **It would put the user's own sign-in at risk.** The token to renew one is good for one use. If the VM renews it, the
  copy on the host is out of date, and a provider can take the second use for theft and end the whole sign-in.
- **A hostile agent would have the sign-in the user works with**, and not one that was made for this repository and can
  be ended by itself.

## What is kept

One file, as it is, and at most 64 KiB of it:

| Agent | File |
|---|---|
| Claude Code | `.credentials.json` in `$CLAUDE_CONFIG_DIR`, default `~/.claude` |
| Codex | `auth.json` in `$CODEX_HOME`, default `~/.codex` |

Settings, hooks, skills, the history and the list of projects next to it are not kept. They can run something at the
start of the next session, and are what a hostile agent would like to leave there (attack 15 in the
[threat model](threat-model.md)).

**It is copied, not linked.** Claude Code writes a new file when it renews its tokens and moves it over the old one. A
symbolic link to the disk is gone after that, and the disk keeps tokens that do not work any more (tried with version
2.1.358). So `moat-init seal` and `moat-init unseal` in the VM copy the file:

| When | Who runs it | What |
|---|---|---|
| Right before the agent starts, after the [setup](setup.md) | the agent's user | decrypts it and writes the file with mode 0600, unless the disk is empty |
| When the agent has ended and everything else in the VM was killed | the same | encrypts the file and writes it to the disk. If there is no file, because the user has signed out, the disk gets zeros |

- The setup finds no such file, because it has no use for it. That is no protection: what a setup script leaves running
  as root finds the file and the key as soon as the agent has them.
- If the image or the setup has brought a file, the agent uses that one, and the disk stays as it is.
- Claude Code still asks for the colors and shows its notes at the start, as in every VM that is new to it, but not for
  a sign-in (tried with version 2.1.358 and one that was made up).
- If the first copy fails, there is no second one, so a sign-in is not lost because of that.
- If the file has more than 64 KiB or the copy fails, Moat says so, and what was on the disk before stays.
- **If the VM dies in between**, the disk has the tokens from the start of the session. If the agent has renewed them
  since, they do not work any more, and the user signs in again.

The disk has no file system. A file system from a hostile guest would be one more thing for the kernel of the next VM to
parse.

## Encryption

**It is encrypted and decrypted only in the VM.** The host has the key and hands it to the VM for each copy, over vsock,
as an environment variable of that one program. No code on the host decrypts anything.

- **The secret** has 32 random bytes and is for all sign-ins of a user (of a state directory, to be exact). The key for
  one disk is SHA-256 of the secret and the number of the disk, so a VM does not learn the keys of others.
- **On macOS the secret is in the user's login keychain**, as "Moat sign-ins". macOS gives it to the program that made
  it, and asks the user before another one gets it. `moat` has only an ad-hoc signature, so for macOS **every new
  version is another program, and it asks once after an update**: "Always Allow" ends that. The question is on the
  screen of the Mac, so `moat run` says at the terminal that it waits for it. Without a terminal, macOS is not allowed
  to ask, because that would hold up a script. The session then goes on without the sign-in, and says why.
- **A new version cannot remove what an old one has put into the keychain** (measured on macOS 27.2). So each secret has a
  random name, which is in `sign-ins/key-name` in the state directory. `moat sign-ins forget` removes the name first. If
  the secret has to stay, it is good only for copies of the disks that are gone, the next one has another name, and the
  user is told what to remove in Keychain Access.
- **On Linux it is a file**, `sign-ins/key` in the state directory, with mode 0600. The disks are with `moat-vmd`, in a
  directory that only root can read. So whoever gets only one of the two, for example in a backup of `/var`, has
  nothing.
- **On the disk** are a random nonce of 24 bytes and what XChaCha20-Poly1305 makes of the length of the file, the file,
  and zeros up to 64 KiB. Its size says nothing about the file. A disk that starts with zeros is empty.
- **If the key does not fit**, because the secret is lost or somebody has written to the disk, the user is told, signs
  in again, and that is kept with the key of today.
- **It is in `moat-init`**, because an image of the user's own may have no program for it. The crate is
  `chacha20poly1305`, which is written in Rust only, so the static binary needs no C compiler for the guest.

What it is good for: a copy of the disk, in a backup or taken by a program that collects files with tokens, is worth
nothing by itself. **What it does not stop:** a program of the user that starts `moat` with a script of its own, and
lets that VM read the file; and the agent in the VM, which needs the tokens as they are.

## The question

```
moat: you sign in to Anthropic inside the VM. Moat can keep that for the later sessions of this repository, on an
encrypted disk that it does not read. A hostile agent in one of them could use it too, or leave you signed in to an account of somebody else.
moat sign-ins forget removes it
moat: Keep the sign-in for this repository? y yes, Enter no
```

- **It is asked at a terminal**, when an agent runs with a subscription and nothing is kept for this repository and this
  provider yet. A yes is remembered, a no is not. What was typed before the question does not count as an answer.
- **Without a terminal nobody is asked**, and nothing is kept, unless the user has said yes before.
- **`moat.toml` cannot answer it.** The repository could be somebody else's, and the sign-in is the user's.
- With an API key there is nothing to keep, and the VM does not get the disk.

The yes is for the repository, by the path of its Git directory. So all its worktrees share a sign-in, and so does
another repository that is put in the same place later.

It is a file in `sign-ins/` in the [state directory](run.md#files-on-the-host), with the repository, the provider and
the number of the disk. The number is random and has 64 bits.

## The disk

It has 1 MiB and is `/dev/vdc` in the VM. **One VM at a time has it**, by a lock (`flock`) that goes with the
process that holds it. It is on a file next to the disk, because Virtualization.framework refuses a disk that somebody
else has locked. Two VMs would write over each other. If another session of the repository has it, the user is told
that this one needs a sign-in of its own, which is not kept.

| | Where | Who can read it |
|---|---|---|
| Linux | `/var/lib/moat-vmd/kept/<uid>/<number>` | root, and the user of the VM that has it |
| macOS | `sign-ins/disks/<number>` in the state directory | programs of the user, but only [encrypted](#encryption) |

- **On Linux [`moat-vmd`](vmd.md) makes it.** The session process asks for a number and learns whether the VM has got
  the disk. It never gets the file.
- **On macOS there is no part with rights of its own**, so the session process makes the file, but
  does not read it.
- **A user has at most 64.** The one that was not used for the longest time and that no VM has makes room. After 30 days
  without use a disk goes, which is about as long as a sign-in lasts without being renewed.
- A file that does not have 1 MiB any more is replaced with an empty one: a guest cannot do that, but somebody who has
  taken over Firecracker can.

`moat sign-ins forget` first removes the files that say which disks there are, so no session finds one any more, then
the secret, so nothing opens a copy of a disk either, and then these disks. A VM that runs keeps its own until it ends,
and one that is just starting goes on without. If somebody has removed the state directory, `moat-vmd` still has the
disks for up to 30 days, but nobody knows their numbers. **It does not sign out at the provider.** If something may have
stolen a sign-in, it has to be ended in the settings of the account.

## What this gives a hostile agent

| It can | Because |
|---|---|
| read the tokens and use them as long as its VM is there, as in every session with a subscription | the agent needs them. It can send them nowhere but to the provider |
| leave a sign-in of its own account for the next session, which then sends the user's prompts and code to that account | the content of the file is its own. That is why the question says so, and why this is for one repository only |
| leave up to 1 MiB of anything for a later session that is hostile as well | nothing else reads the rest of the disk |

| It cannot | Because |
|---|---|
| leave something that runs in the next session | one file is copied, to a fixed place, as data |
| get at the sign-in of another repository, or leave something there | the VM has one disk, and the host has chosen it |
| get the disk by itself, for example with a `moat.toml` | only the user's answer at the terminal makes one |
| do anything to the host with what is on the disk | nobody there reads it |
| keep the disk from the next session, or make it larger | it goes back with the VM, however that ends; its size is fixed |

**Somebody who has taken over the session process** has the user's rights. On Linux they can start a VM of their own
with the number and the key and read the disk there, so for them it is as safe as a file of the user's. The same holds
for any program of the user that knows Moat.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Which disks there are: one VM at a time, number, age, size | nothing | `make test` |
| Encryption: another key, something changed, the size | nothing | `make test` |
| The key: one for each disk, gone after `forget` (on Linux; on macOS the sessions below use the real keychain) | nothing | `make test` |
| The copies, against the real `moat-init` server without a VM: what is copied and what is not, signing out, files that are too large or none at all | Linux | `make test` |
| The question: only at a terminal, only with a subscription, not answered by `moat.toml` | Git | `make test` |
| The disks of `moat-vmd`, asked for by a user who wants more | [`moat-vmd`](vmd.md#installing-it), KVM | `make test-vmd` |
| Sessions one after the other and at the same time, with a sign-in that is made up | the same, or a Mac with Apple silicon; the internet | `make test-session` |
| An attacker who leaves hooks, settings and a disk full of something | the same, without the internet | `make test-red-team` |

No test signs in anywhere.

## Not here yet

- Removing the sign-in of one repository only.
- A signature with a Developer ID, with which macOS would know a new version of `moat` as the same program.
