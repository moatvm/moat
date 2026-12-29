# The setup

An image has the system and the tools. The setup is what comes on top when a session starts: the agent, if the image
does not have it, and scripts of the project and of the user. It runs in the VM, in every session, after the workspace
is there and before the agent starts.

```bash
moat run claude                             # installs Claude Code in the VM if the image does not have it
moat run claude --setup ./my-setup.sh       # and runs something of your own before the agent starts
moat run claude --setup ./tools.sh --setup-user root
```

```toml
# moat.toml
[setup]
script = "scripts/moat-setup.sh"            # in the repository, as it was committed
user = "root"                               # default: the user of the image

[agents]                                    # versions to install if the image does not have the agent
claude = "2.1.352"                          # default for both: latest
codex = "0.180.0"
```

The code is in [`moatvm-session`](../crates/moatvm-session), `src/agent/setup.rs`.

## The steps

They run one after the other, and each has to succeed before the next one starts:

| | Step | Runs as |
|---|---|---|
| 1 | **The agent**, if its program (`claude`, `codex`) is not in the image: `npm install -g` | root |
| 2 | **The project's script**, `[setup]` in `moat.toml` | the user of the image, or `user` |
| 3 | **The user's script**, `--setup FILE`, from the host | the user of the image, or `--setup-user` |

`moat run shell` and `moat run -- <command>` leave out the first one.

- **If a step fails, the session ends** and says which one it was. The agent does not start, `moat run` exits with 125,
  and there is no branch: nothing of the agent's work can be lost yet.
- **Nothing of it is kept.** What comes out of a VM is never the start of another one. What takes long belongs into an
  [image](agents.md#an-image-of-your-own).
- **What a script changes in the workspace** and Git does not ignore comes back with the agent's work, as if the agent
  had done it.
- **What a script leaves running** runs on next to the agent. On a terminal it has to be started with `setsid`, because
  the end of a script ends what still belongs to its terminal.

## Installing the agent

If the image has the agent, that one runs, nothing is installed, and the policy stays as it is. If not, Moat installs it
in the VM, in every session. If there is no npm either, the session ends before the VM starts and says what is missing.
The table for users is in [agents.md](agents.md#an-image-without-the-agent).

It is `@anthropic-ai/claude-code@latest` or `@openai/codex@latest`, unless somebody [says another
version](#the-version). Whoever wants a faster start or no download makes an image with the agent in it.

**Who says what is in the image?** The host, not the VM. While an image is
[converted](rootfs.md#from-image-to-file-system), the store looks for the programs in the directories of the image's
`PATH`, with the rules by which `moat-init` finds them later, and remembers the answer with the image. So nothing that
the guest says makes the policy any wider, and what is missing is known before a VM starts.

**The command** is `npm install -g` for that one package, from `registry.npmjs.org` whatever npm is configured to use,
because the policy opens no other registry. Its cache is removed at once. npm 12 and newer run the scripts of packages
only if they are [allowed](https://docs.npmjs.com/cli/v12/commands/npm-install-scripts), and Claude Code needs its own
to put its program into place. npm warns when it has left one out but does not fail, so Moat starts the agent once with
`--version` afterwards, as the user who gets it. The version is on the screen then.

### The version

`--agent-version VERSION` says it for one session, `[agents]` in `moat.toml` for everybody who works on the project. The
first wins over the second, and without both it is `latest`.

```bash
moat run claude --agent-version stable      # a tag on npm: Claude Code's stable is about a week old
moat run codex --agent-version 0.180.0
```

- **It is a whole version or a tag**, and nothing else: `1.2.3`, `1.2.3-alpha.4`, `latest`. npm would take much more after
  the `@`, such as another package (`npm:…`), a URL, a file or a Git repository. `moat.toml` can be somebody else's, so
  Moat refuses all of that before there is a VM. Ranges such as `^2.1` are refused as well.
- **It opens nothing**, so nobody is [asked](policy.md#whose-policy-it-is) about it. The package and the registry stay the
  same. A repository can ask for an old version with known holes; what that can do is limited by the VM, as for
  [everything in it](threat-model.md).
- **An agent in the image is never replaced.** Moat says that the version in `moat.toml` is not installed then, and goes
  on. With `--agent-version` the session ends before the VM starts, because it cannot do what the user wants.
- **Not every version works behind the proxy.** Moat's settings are for current ones.

## The network

**The setup has exactly the network of the session**, behind the same proxy with the same policy. There is no wider one
for it, because the project's script is part of the repository, which the agent can change. `apt-get install` needs the
preset `apt`, and the agent then has it, too.

**If Moat installs the agent, the preset `npm` is on**, also without a `moat.toml` and without a question: it could not
work otherwise. It allows [reading packages](policy.md#presets) and nothing else, so `npm publish` stays closed. It is
on for the whole session, because the policy does not change while one runs. `moat run` says so, and the preset is in
the [session log](log.md).

**A rule in `moat.toml` still comes first**, as everywhere. If one denies what npm has to read, or wants to ask where
nobody can be asked, the session ends before the VM starts and says so. Then the image needs the agent.

## The scripts

- **They need no [agreement](policy.md#whose-policy-it-is) of their own**, because they open nothing. They can do in the
  VM what the agent can do there anyway, also as root: [nothing in the VM is trusted](threat-model.md). Whoever goes on
  without the `moat.toml` of a repository goes on without its script as well.
- **The project's script** runs as it is in the commit the agent starts from, in `/work`. It has to be an ordinary file
  that is executable (`git add --chmod=+x`). That is checked before the VM starts.
- **The user's script** is read from the host before the VM starts, at most 1 MiB, and is executable in the VM whatever
  it is on the host. It runs in `/work` as well. When it has ended it is removed, so that the agent does not find it.
  Put no credentials into it all the same: what it does with them is in the VM, and [no real ones belong
  there](threat-model.md).
- **Both start with a line such as `#!/bin/bash`**, or else run with the `sh` of the image.
- **After a script with a user of its own**, everything in `/work` is given back to the user of the image. Otherwise a
  script that uses Git as root would keep the agent from committing. While it runs, Git refuses the workspace to root,
  because that belongs to somebody else, until the script says `git config --global --add safe.directory /work`.
- **They have the [environment](run.md#the-agents-environment) of the agent**: the proxy, the certificate, placeholders
  instead of credentials.

**Not cloud-init:** it needs Python, and most of what it does (users, disks, network, SSH keys) `moat-init` does or a
session does not need.

## What the user sees

Before npm starts, `moat run` says what it does, why, and how to avoid it:

```
moat: This image has no claude. Installing @anthropic-ai/claude-code@latest in the VM, for this session only.
moat: The session may read packages from registry.npmjs.org for that.
moat: To skip this, use an image that has it: https://github.com/moatvm/moat/blob/main/docs/agents.md#images
```

**At a terminal, the steps have the terminal of the agent**, one after the other: the same screen, the same
[filter](run.md#terminal), the same keys. Ctrl-C goes to the script, which ends, and with it the session. Between two
steps, when no program would notice it, Ctrl-C ends the session itself. Moat's menu works, so the user can [leave and
come back](attach.md), and the questions of the mode `ask` can be answered. After each step the modes of the terminal
are reset, so that a script does not leave its own to the agent.

**Without a terminal, what the steps print goes to standard error**, so that `moat run claude -- -p … | jq` gets only
what the agent says. Standard input belongs to the agent; the steps have none.

**A signal to `moat run` while a step runs ends the session.** The step gets SIGTERM, also for a SIGINT, because a shell
takes notice of that only when what it runs has ended, and after 10 s SIGKILL. The agent does not start then, even if
the step has ended well. Between two steps a signal ends everything at once, as while the VM starts.

The [log](log.md) has a line for the end of each step. Requests before that line are those of the setup. If a step
fails, the log ends as that of any session, with what the firewall has stopped and without an exit code of an agent.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| `[setup]`, `--setup` and `--setup-user`; `[agents]` and `--agent-version`, and that npm gets nothing but a version from them; which programs an image has; what a policy says about npm | nothing | `make test` |
| Several programs on one terminal: order, users, a step that fails, Ctrl-C, signals, control characters, leaving and coming back | Linux | `make test` |
| The agent is in the image: nothing is installed and npm stays closed. It is not: Claude Code and Codex are installed and reach their APIs. A version from `moat.toml` and from the command line. No npm: a clear error. Scripts of the project and of the user | [as the others there](run.md#how-it-is-tested) | `make test-session` |
| A hostile script of the project, as root, reaches nothing more than the agent and leaves nothing for the next session. With npm open for the installation, publishing stays closed | the same | `make test-red-team` |
