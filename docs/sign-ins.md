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
OpenAI's own page. What the program has written down then stays on a small disk that only VMs read and write. No code of
Moat on the host reads that disk, and the proxy knows none of the tokens. It is the virtual machine that is kept, or
rather one file of it, as with a container whose configuration directory is on a volume, which is how
[Anthropic](https://code.claude.com/docs/en/devcontainer) describes it for dev containers. Its
[terms](https://code.claude.com/docs/en/legal-and-compliance) say that the sign-in has to go through Anthropic's own flow,
and it does. They do not mention a tool that keeps the disk of a VM, so this is Moat's reading of them.

## Why not the sign-in of the host

The user is often signed in on their own machine already, and Moat could copy that into the VM. It does not:

- **Moat would read the tokens** from the keychain or a file and pass them on. Anthropic's
  terms do not let a tool collect, store or pass on credentials of Claude.ai, and neither do the rules of this project.
- **It would put the user's own sign-in at risk.** The token to renew one is good for one use. If the VM renews it, the
  copy on the host is out of date, and a provider can take the second use for theft and end the whole sign-in.
- **A hostile agent would have the sign-in the user works with**, and not one that was made for this repository and can be
  ended by itself.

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
2.1.358). So scripts in the VM copy the file:

| When | Who runs it | What |
|---|---|---|
| Right before the agent starts, after the [setup](setup.md) | the agent's user | writes the file with mode 0600, unless the disk is empty |
| When the agent has ended and everything else in the VM was killed | the same | writes the file to the disk, and zeros after it. If there is no file, because the user has signed out, only zeros |

- The setup finds no such file, because it has no use for it. That keeps nobody out: a script that runs as root can read
  and write the disk, as the agent can.
- If the image or the setup has brought a file, the agent uses that one, and the disk stays as it is.
- Claude Code still asks for the colors and shows its notes at the start, as in every VM that is new to it, but not for
  a sign-in (tried with version 2.1.358 and one that was made up).
- If the first copy fails, there is no second one, so a sign-in is not lost because of that.
- If the file has more than 64 KiB or the copy fails, Moat says so, and what was on the disk before stays.
- **If the VM dies in between**, the disk has the tokens from the start of the session. If the agent has renewed them
  since, they do not work any more, and the user signs in again.

The disk has no file system. It is the content of the file, filled up with zeros. A file system from a hostile guest would
be one more thing for the kernel of the next VM to parse.

## The question

```
moat: you sign in to Anthropic inside the VM. Moat can keep that for the later sessions of this repository, on a disk that
it does not read. A hostile agent in one of them could use it too, or leave you signed in to an account of somebody else.
moat sign-ins forget removes it
moat: Keep the sign-in for this repository? y yes, Enter no
```

- **It is asked at a terminal**, when an agent runs with a subscription and nothing is kept for this repository and this
  provider yet. A yes is remembered, a no is not. What was typed before the question does not count as an answer.
- **Without a terminal nobody is asked**, and nothing is kept, unless the user has said yes before.
- **`moat.toml` cannot answer it.** The repository could be somebody else's, and the sign-in is the user's.
- With an API key there is nothing to keep, and the VM does not get the disk.

The yes is for the repository, by the path of its Git directory. So all its worktrees share a sign-in, and so does another
repository that is put in the same place later.

It is a file in `sign-ins/` in the [state directory](run.md#files-on-the-host), with the repository, the provider and the
number of the disk. The number is random and has 64 bits.

## The disk

It has 1 MiB and is `/dev/vdc` in the VM. **One VM at a time has it**, by a lock (`flock`) that goes with the
process that holds it. It is on a file next to the disk, because Virtualization.framework refuses a disk that somebody
else has locked. Two VMs would write over each other. If another session of the repository has it, the user is told
that this one needs a sign-in of its own, which is not kept.

| | Where | Who can read it |
|---|---|---|
| Linux | `/var/lib/moat-vmd/kept/<uid>/<number>` | root, and the user of the VM that has it |
| macOS | `sign-ins/disks/<number>` in the state directory | programs of the user |

- **On Linux [`moat-vmd`](vmd.md) makes it.** The session process asks for a number and learns whether the VM has got the
  disk. It never gets the file.
- **On macOS there is no part with rights of its own**, so the session process makes the file, but
  does not read it. It is not encrypted, as the credentials of Claude Code on Linux are not.
- **A user has at most 64.** The one that was not used for the longest time and that no VM has makes room. After 30 days without use a disk
  goes, which is about as long as a sign-in lasts without being renewed.
- A file that does not have 1 MiB any more is replaced with an empty one: a guest cannot do that, but somebody who has
  taken over Firecracker can.

`moat sign-ins forget` first removes the files that say which disks there are, so no session finds one any more, and then
these disks. A VM that runs keeps its own until it ends, and one that is just starting goes on without. If somebody has
removed the state directory, `moat-vmd` still has the disks for up to 30 days, but nobody knows their numbers. **It does not sign out at the provider.** If
something may have stolen a sign-in, it has to be ended in the settings of the account.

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

**Somebody who has taken over the session process** has the user's rights. On Linux they can start a VM of their own with
the number from the state directory and read the disk there, so for them it is as safe as a file of the user's. The same
holds for any program of the user.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Which disks there are: one VM at a time, number, age, size | nothing | `make test` |
| The scripts, against the real `moat-init` server without a VM: what is copied and what is not, signing out, files that are too large or none at all | Linux | `make test` |
| The question: only at a terminal, only with a subscription, not answered by `moat.toml` | Git | `make test` |
| The disks of `moat-vmd`, asked for by a user who wants more | [`moat-vmd`](vmd.md#installing-it), KVM | `make test-vmd` |
| Sessions one after the other and at the same time, with a sign-in that is made up | the same, or a Mac with Apple silicon; the internet | `make test-session` |
| An attacker who leaves hooks, settings and a disk full of something | the same, without the internet | `make test-red-team` |

No test signs in anywhere.

## Not here yet

- Removing the sign-in of one repository only.
- Encryption of the disks on macOS with a key in the keychain.
