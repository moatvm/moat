# Sessions and `moat run`

`moat run claude` starts Claude Code in a microVM of its own, on a clone of the current repository, and brings its
commits back as a branch. Codex, a shell or any other program run the same way ([agents.md](agents.md)); where this
document says "the agent", it is whatever runs. The crate [`moatvm-session`](../crates/moatvm-session) joins the parts:
[VM](vm.md), [init](init.md), [resolver](dns.md), [proxy](proxy.md) and [log](log.md). The command in
[`moatvm`](../crates/moatvm) only reads arguments, policy and credentials. A host agent can later use the same crate.

```bash
make dist && sudo make install                                  # once, see vmd.md
export ANTHROPIC_API_KEY=…
moat run claude
moat run claude --policy npm,github-read -- --dangerously-skip-permissions -p "Fix the failing tests"
```

**None of this runs as root.** On Linux the VM comes from the service [`moat-vmd`](vmd.md), which members of the group
`moat` can use. Everything else is done by processes of the user. With `sudo`, `moat` gives root up before it does
anything.

**On macOS there is nothing to install:** `make dist` is enough, and `target/dist/bin/moat` makes the VM itself, with the
rights of the user ([vm-macos.md](vm-macos.md)). It refuses to run with `sudo`.

## A session from start to end

1. **Before anything runs:** the repository, the policy and the credentials are checked, and the user is asked about a
   policy [that they have not agreed to](policy.md#whose-policy-it-is).
2. **The image** is downloaded and becomes a file system ([rootfs.md](rootfs.md)), once per image.
3. **The network:** `moat-vmd` makes the VM's disk, namespace and firewall, and the first time also
   [its copy of the image](vm.md#disks). On macOS the session process makes [all of that](vm-macos.md). Then the resolver and the proxy start on its sockets.
   Everything the guest can reach is there before the guest is.
4. **The VM boots.** Over vsock it gets the certificate of the session's certificate authority, the
   [workspace](#workspace) and the first settings of the agent.
5. **The setup:** if the image does not have the agent, it is installed, and then the scripts of the project and of the
   user run ([setup.md](setup.md)). If that fails, the session ends here.
6. **The agent runs** as the user of the image, on the user's [terminal](#terminal). From there the user can
   [leave it and come back](attach.md).
7. **The result:** when the agent ends, however it ends, everything else in the VM is killed, and its work is packed
   and fetched. Then the VM is ended. Only after that does the host look at what it got.
8. **The branch** `moat/<session>` appears in the user's repository, if there is something new. With
   [`--name`](attach.md#names) it is `moat/<name>-<session>`. Files that are not in Git come back
   [in another way](output.md), if somebody has named them.

`moat` exits with the code of the agent, or with 125 if Moat itself failed or a file of
[`--out`](output.md#what-moat-exits-with) is missing. What Moat says goes to standard error, so
`moat run claude -- -p … | jq` works. With [`--detach`](attach.md#starting-without-looking) it returns when the agent
starts, and only the session is on standard output.

## Workspace

**In.** The agent gets a clone with everything `HEAD` can reach, as a Git bundle over vsock, on the new branch
`moat/<session>` in `/work`. `--rev` names [another commit](output.md#a-clean-build) than `HEAD`.
What does not go in: other branches, the stash, remotes and their URLs (which can hold
tokens), the configuration except for the user's name and email, submodules, and changes that are not committed. Moat
says so if there are any. Shallow clones cannot be passed on.

**Out.** What `HEAD` in the VM points to, minus what the user has already. Changes the agent did not commit become a
last commit, because the VM is about to go away. Commits that are only on other branches in the VM are lost.

What cannot come back must not take the rest with it, and Moat says what is missing:

- If the last commit fails, or makes the result too large, the agent's own commits come back without it.
- 256 MiB of the VM's disk are set aside until the agent has ended, so that its work can be packed from a full disk.
- A Git repository that the agent has made in the workspace comes back as ordinary files, without its history. Git
  itself would take over only a link to a commit that stays in the VM.
- Changes in submodules and in further worktrees do not come back.

Two things are lost with the VM: commits that are larger than 1 GiB together, and everything if the agent has destroyed
the repository.

The branch is `moat/<session>`, so there cannot be one called `moat`. Moat checks that before the session.

**The way back is an attack surface** (attack 7 in the [threat model](threat-model.md)): the bundle can hold any
bytes. So

- it is at most 1 GiB, and every step has a time limit;
- it is unpacked in a quarantine, a bare repository that borrows the objects of the user's, without hooks and
  templates; Git gets no configuration there, neither the user's nor the system's;
- from there a `git fetch` with `fsckObjects` takes the commits into the user's repository. It refuses trees that
  would write into `.git`, `.gitmodules` that run commands, and commits with something missing, and then takes nothing;
- hooks are off (`core.hooksPath=/dev/null`), also the user's own, and nothing is checked out, so no filter runs;
- Git may use at most 4 GiB of address space there, because a small pack can describe a huge object. macOS has no such
  limit, so Moat looks at the memory of Git every 100 ms there, with what is compressed or swapped out, and ends it above
  4 GiB;
- the name of the branch comes from the host, never from the guest.

If a result is refused, the bundle stays next to the log and Moat says where, so the work is not lost.

Git runs with a fresh environment, without the credentials that `moat` may have in its own.

**The user looks at the result before using it,** and Moat prints the command for that: `git diff <commit> <branch>`. It
compares the files, so nothing can hide between the commits; `git log -p` shows of a merge only that there was one. The
commit is written in full, because a tag that came with the repository can be called like the start of it.

**The repository can be hostile before there is a VM.** Git finds a repository also in a directory that only looks like
the inside of one (`HEAD`, `objects`, `refs`, `config`), and somebody can have committed such a directory, with a command
in its settings. `git status` in there runs it. So Moat calls Git in the user's checkout with
`safe.bareRepository=explicit`, and, because Git before 2.38 ignores that, does not go on in a checkout without a `.git`
at its top, which cannot be part of a repository.

## Policy and credentials

The policy is `moat.toml` in the user's checkout, read before the VM starts. If it is new or has changed, `moat run`
[shows what it opens and asks](policy.md#whose-policy-it-is); without a terminal that needs `--trust-policy` or an
earlier yes. `--policy` adds presets to it; rules in the file still come first, so a `deny` there stays one. The preset
the agent needs for its own API is always added. Without a file, that preset is all there is.

| | API key | Subscription |
|---|---|---|
| Chosen by | `ANTHROPIC_API_KEY` | `--subscription`, or `anthropic:subscription` in the policy |
| In the VM | `ANTHROPIC_API_KEY=moat-placeholder-anthropic` | what the user signs in with, gone with the session or [kept for the next one](sign-ins.md) |
| Preset | `anthropic`: only the session's key | `anthropic:subscription`: credentials pass through unread |

With Codex these are `OPENAI_API_KEY`, `openai` and `openai:subscription`. `--allow` adds hosts to the policy, and
`--secret` gives credentials for others to the proxy ([agents.md](agents.md#secrets-for-other-programs)).

Without a key Moat does not switch to a subscription by itself, because that gives up a countermeasure
([threat-model.md](threat-model.md#limits)). Moat never reads the credentials of a Claude Code on the host. It does not
take the token of a subscription either, such as one from `claude setup-token`: in `ANTHROPIC_API_KEY` it is refused,
because the proxy would have to hold it. The user signs in inside the VM instead. At a terminal Moat asks whether to
[keep that](sign-ins.md) for the next sessions of the repository. If not, the user signs in again in every session.

## The agent's environment

The environment of the image, and:

- **Trust:** the session's certificate authority replaces `/etc/ssl/certs/ca-certificates.crt`. It is the only one
  the VM needs, since every connection ends at the proxy. Tools that bring their own list are pointed at the file:
  `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CARGO_HTTP_CAINFO` and so on. Java knows no such variable, so its
  `keytool` adds the certificate to the list of every Java in the image. The certificate is also in
  `/usr/local/share/ca-certificates`, with a link in `/etc/ssl/certs`, where `update-ca-certificates` and the Java of
  Debian and Ubuntu find it when they are installed or updated during the session.
- **Proxy:** `HTTPS_PROXY` and `HTTP_PROXY`. Connections end at the proxy without them as well, but with them a tool
  gets told why a host is denied instead of "unknown host".
- **Time zone:** `TZ` is that of the user, so that commits and times on the screen are right. Its file from
  `/usr/share/zoneinfo` goes into the VM, because small images have none. The agent learns from it roughly where the user
  is, as from the commits that the user has made. `TZ=UTC moat run claude` keeps that from it. An image that sets `TZ`
  keeps its own, and if the user's has no name, it is UTC.
- **Claude Code:** `CLAUDE_CODE_GZIP_REQUEST_BODIES=0`, because the proxy has to read a body to check it;
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1` and
  `DISABLE_UPDATES=1`, because the policy denies that traffic anyway or the version is that of the image.
  `~/.claude.json` answers the questions of the first start: the folder is trusted, since it is the user's own
  repository and everything it can start runs in the VM, and the placeholder may be used.
- **Codex:** the settings in [agents.md](agents.md#codex).

Moat does not add `--dangerously-skip-permissions`. Whether the agent asks is up to the user.

## Terminal

If a person sits at a terminal, the agent gets one of the same size, and every key but Ctrl-Q goes to it. That one opens
Moat's [menu](attach.md). Otherwise the agent gets pipes, and standard input is passed on unless it is a terminal. With
`--detach` it always gets a terminal, which `moat attach` shows.

**What the agent prints is the attacker's**, and a terminal takes commands from what is printed: put something into the
clipboard, answer with text as if the user had typed it, print, save files. So output that goes to a terminal is taken
apart and only what drawing needs is written again: text, colors, cursor movement, erasing, modes, the title. Dropped
are, among others, the clipboard (OSC 52), links that show another address than they open (OSC 8), device control
strings, window operations and reports, and 8-bit control characters. When the agent has ended, the terminal is reset,
and answers it has not delivered yet are discarded. Modes get through only if that reset undoes them, each in a sequence
of its own, and the alternate screen only by one of its three names (1049), so that Moat always knows which screen is
shown.

If the agent has no terminal but its output goes to one (`echo … | moat run claude -- -p`), only text and colors get
through: it could not read an answer of the terminal, so the user's shell would. Output that goes to a file or a pipe is
data and stays as it is.

What a filter cannot do: the agent draws the whole screen, so it can also draw something that looks like the user's
shell and asks for a password. **As long as `moat` runs, do not type into that terminal what the agent must not know.**
While the agent runs, lines of Moat itself start with `moat:`, but the agent can print that as well.

## What Moat says

Before the agent has the terminal, `moat run` shows what it does:

```

  Moat  Claude Code in shop

  • moat.toml in this repository is new. This is what it lets the agent do:

       preset  npm
     ! mode    allow: everything that no rule and no preset is about
     ! 1 line opens something without the checks of a preset

  ? Use it?
    y  yes
    w  go on without the file
  ❯ n  stop

    ↑ ↓ or a key selects, Enter confirms

  ✓ preparing the image  0.3s
  ⠹ starting the VM  2s
```

- **Steps** (`✓`, `✗` for the one that has failed) take time, and remarks (`•`) come above the one that runs. What a
  remark says does not depend on its color, and neither does what a question asks.
- **A question starts at the answer that opens nothing.** A key selects and only Enter confirms. Esc and the end of the
  input are the answer it starts at, and Ctrl-C ends `moat`. The word of an answer does the same as its key, also letter by
  letter. If SIGTERM or SIGINT ends `moat` during a question, the terminal is as before.
- **What was typed before a question is thrown away, and what was pasted is no answer:** several keys that arrive at once
  go back to where the question started, and so does what follows within 100 ms. The exception is the key or the word of an
  answer together with Enter.
- **From the agent's first output on**, lines of Moat start with `moat:` again, because they are below what the agent has
  printed. With a [setup](setup.md) that is from its first step on.

`NO_COLOR` turns the colors off, also those in the [menu](attach.md). If standard error is not a terminal, or `TERM` is
not set, `dumb` or `linux`, there are only lines that start with `moat:`, and a question is one that takes a line. So
nothing changes for scripts. What goes to `sessions/<session>.txt` is the same everywhere.

The session process does not draw. It says what is a step, a remark or an error
([`wire.rs`](../crates/moatvm-session/src/attach/wire.rs)), and the [view](attach.md#two-processes) draws that
([`tell.rs`](../crates/moatvm-session/src/terminal/tell.rs)). The questions are in
[`ask.rs`](../crates/moatvm/src/ask.rs).

## Signals and crashes

| When | SIGINT | SIGTERM, SIGHUP |
|---|---|---|
| The VM starts, also with `--detach` | ends everything at once | the same |
| The [setup](setup.md#what-the-user-sees) runs | the step gets SIGTERM, after 10 s SIGKILL, and the session ends | the same |
| The agent runs on a terminal | ends only the [view](attach.md#two-processes) | the same |
| The agent runs without one | goes to the agent | the agent gets SIGTERM, after 10 s SIGKILL; its work is still fetched |
| The result is fetched | first a warning, the second one gives the work up | the same |
| Files [besides the commits](output.md) are fetched | gives up these files, but not the work | the same |

At a terminal, Ctrl-C is a key like any other and goes to the agent. While the result is fetched there, it ends only the
view, and the work still arrives. If a signal ends a session that is just starting, the files of its VM go with it. A guest
that was taken over, or that is out of memory, may never say that the agent has ended. 30 s after the SIGKILL Moat closes the connection, gives the terminal
back and tries to fetch the work. If the session process is killed, `moat-vmd` ends the VM, and the next session removes the
files. The agent's work is lost then. If [`moat-vmd` has to stop](vmd.md#when-moat-vmd-has-to-stop), the session ends as
with SIGTERM.

## Files on the host

| `MOAT_STATE_DIR`, default `~/.local/state/moat`, on macOS `~/Library/Application Support/moat` | |
|---|---|
| `images/` | converted images, which [go by themselves](housekeeping.md#by-themselves) |
| `vms/` | only on macOS: the disks of running VMs, gone with them |
| `work/<session>/` | the result of a running session on its way and its [name](attach.md#names), gone with it |
| `sessions/<session>.jsonl` | its [log](log.md), until [`moat log prune`](log.md#moat-log-prune) removes it. It takes at most 1 GiB; then nothing gets through any more |
| `sessions/<session>.txt` | what Moat said during the session |
| `outputs/<session>/` | files that came back [besides the commits](output.md), until `moat outputs prune` removes them |
| `policies/` | which policies the user [has agreed to](policy.md#whose-policy-it-is), a file for each repository |
| `sign-ins/` | for which repositories [a sign-in is kept](sign-ins.md), a file for each, on macOS the disks with them, the [key](sign-ins.md#encryption) for them, or on macOS its name in the keychain |
| `run/<session>` | the [socket](attach.md#the-socket) of a running session |

All of it belongs to the user, and nobody else can look into it. `XDG_STATE_HOME` moves it on Linux, as usual. There the
disks of the VMs are with [`moat-vmd`](vmd.md#installing-it).

`MOAT_LIB_DIR`, default `../lib/moat` next to the program, has `moat-init`, `mke2fs` and what `moat-vmd` needs. `make
dist` makes it.

## The image

`ghcr.io/moatvm/base` is an ordinary image on Debian with Node, Python, a C compiler and Git, and without an agent,
which is [installed when a session starts](setup.md#installing-the-agent). Moat has its digest compiled in and downloads
it the first time ([release.md](release.md#the-image-base) says how it is made). That is the only thing Moat itself gets
from the network, apart from images that `--image` names. Go and Rust are not in it. Whoever needs them makes [an image
of their own](agents.md#an-image-of-your-own); the presets `go` and `cargo` are there.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Arguments, policy, environment, terminal filter, clean-up | nothing | `make test` |
| The [question about the policy](policy.md#how-it-is-tested), with keys, Ctrl-C and a terminal that can only print | Git | `make test` |
| The workspace, against the real `moat-init` server without a VM: the way in and out, and bundles an attacker made | Git, Linux | `make test` |
| The [setup](setup.md#how-it-is-tested) | Linux, for a part of it nothing | `make test` |
| Whole sessions against npm, GitHub, and the Anthropic and OpenAI APIs, as a user without root | the internet, Docker or Podman, on Linux also [`moat-vmd`](vmd.md#installing-it) and KVM | `make test-session` |
| Attacks on whole sessions, as root in the VM ([red-team.md](red-team.md)) | the same without the internet, on Linux also root for the networks around it | `make test-red-team` |

`make test-session` tries the ways out from inside the VM: foreign key, `npm publish`, a gist, a push, fronting, DNS,
the LAN, the metadata address. It needs no API key: the real APIs refuse a made-up one, which shows that the request got
there. The [red-team suite](red-team.md) goes further, against services of its own.

## Not here yet

- `--publish` for ports of the VM, and a cache for dependencies.
- Going on with a conversation. Claude Code says `claude --resume …` when it ends, but the conversation is gone with the
  VM.
