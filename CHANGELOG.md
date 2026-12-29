# Changelog

What changes for somebody who uses Moat. The version is that of all crates and programs in this repository; before 1.0 a
new minor version may break things, and says so here.

## 0.5.0 (2026-12-29)

**This version closes security holes: please update from every earlier one.** A security review of 0.4.0 found them, and
the attacks are public with the fixes. End your sessions first. On Linux `moat` and `moat-vmd` have to be from the same
version again: run `sudo make install` or `install.sh` with the update.

What was possible, and is not any more:

- An agent could make the terminal itself press `y` in Moat's menu, and so allow its own request
  ([docs/ask.md](docs/ask.md#what-the-terminal-says)).
- A repository with a directory that Git takes for a repository could run a command on the host when `moat run` was
  started in there ([docs/run.md](docs/run.md#workspace)).
- What a merge had changed by itself was not in the output of the command that Moat prints for the review. That is now
  `git diff` with the whole commit.
- On Linux the users of the VMs could have the numbers of somebody's containers. They now start at 2,100,000,000, and no
  VM starts if `/etc/subuid` or `/etc/subgid` gives one of these away ([docs/vm.md](docs/vm.md#the-jail)).
- On macOS a VM could end its own network process by sending more than it may.
- With a second `Content-Encoding`, or `_` instead of `-` in the name of a header, a request got past some checks of the
  proxy ([docs/proxy.md](docs/proxy.md)).
- Names from the VM, from an image or from a registry could make up a line of `moat log` or of Moat itself, and error
  messages about images could command the terminal. The agent could leave the terminal in the alternate screen.
- What an agent tried right before its end could be missing in the log. It was stopped and counted.
- A page of `moat web` that was still open after its end went on with whoever took the port. It now stops
  ([docs/web.md](docs/web.md#when-it-ends)).

What you may notice:

- **A terminal that does not say where its cursor is takes no yes.** All common ones do. A no still counts, and
  `moat attach` in another terminal, `moat web` or a rule in `moat.toml` work.
- **`moat run` refuses a checkout without a `.git` at its top**, such as a bare repository.

## 0.4.0 (2026-12-28)

- `moat run` shows what it does while a session starts, with the time each step takes. Its questions are small menus: a
  key or the arrows select, Enter confirms, and what is pasted is no answer. The menu behind Ctrl-Q looks
  the same and takes the arrows and Enter as well; its keys work as before. `NO_COLOR` turns the colors off. Without a
  terminal everything is as before ([docs/run.md](docs/run.md#what-moat-says)).
- `moat run --detach`, or `-d`, starts a session without showing it and prints its six digits. It needs no terminal
  ([docs/attach.md](docs/attach.md#starting-without-looking)).
- `moat run --name fix-login` gives a session a name on top of its digits. `attach`, `exec`, `pull`, `stop` and `log`
  take it, `moat ls` and `moat web` show it, and the branch is `moat/fix-login-4be1c0`
  ([docs/attach.md](docs/attach.md#names)).
- A session that was started with an older `moat` has to be attached to and stopped with that version.
- `--agent-version` and `[agents]` in `moat.toml` say which version of Claude Code or Codex is installed when the image
  has none ([docs/setup.md](docs/setup.md#the-version)). An older `moat` refuses a `moat.toml` with `[agents]`.
- Without one, Claude Code is now `latest`, as Codex is, and no longer `stable`. `claude = "stable"` brings that back.
- **Files that are not in Git come back, too.** `moat run --out dist/ -- make dist` brings back what was built, also a
  report after a failure. `[output]` in `moat.toml` names such paths for a project, `moat get` takes them from a session
  that runs, and `moat outputs` shows and removes them ([docs/output.md](docs/output.md)). The files are never executable,
  and links and repositories are left out. An older `moat` refuses a `moat.toml` with `[output]`.
- `moat run --rev moat/<session>` starts from another commit than `HEAD`, for a clean build of a branch that you have
  reviewed.

## 0.3.0 (2026-12-27)

- **Sign in once.** With `--subscription` at a terminal, `moat run` asks whether to keep the sign-in for this
  repository. After a yes, the next session of the repository does not have to sign in again. The sign-in is on a small
  encrypted disk that only the VMs read ([docs/sign-ins.md](docs/sign-ins.md)). `moat sign-ins` shows what is kept, and
  `moat sign-ins forget` removes it.
- `moat` and `moat-vmd` have to be from the same version again: run `sudo make install` or `install.sh` with the update.
- GitHub Actions builds the files of a release and attests from which commit. `gh attestation verify` checks it
  ([docs/release.md](docs/release.md#what-proves-what)). The signed checksums stay.

## 0.2.0 (2026-12-27)

- `moat web` shows the running sessions in a browser on the same machine: the agent's terminal, open questions and the
  log ([docs/web.md](docs/web.md)). It is optional and needs the program `moat-web`, which is not in the bundle: there
  is an archive of its own, or `cargo install moatvm-web`.
- **No images to build any more.** `moat run` downloads `ghcr.io/moatvm/base`, whose digest is part of the program. The
  images `claude` and `codex` are gone, and Docker or Podman is only needed for an image of your own.
- If the image does not have Claude Code or Codex, Moat installs it in the VM with npm, in every session. The session
  may read packages from npm then, and `moat run` says so.
- A script can prepare the VM before the agent starts: `[setup]` in `moat.toml` for the project, `--setup` and
  `--setup-user` for one of your own ([docs/setup.md](docs/setup.md)).
- The images are converted once more, because Moat now has to know whether the agent is in them.

## 0.1.0 (2026-12-27)

The first release.

- `moat run` runs Claude Code, Codex, a shell or a program of yours in a microVM, on Linux on x86_64 (Firecracker) and
  on macOS on Apple silicon (Virtualization.framework). The result comes back as a Git branch.
- All traffic goes through a proxy that applies a policy per request, with presets for npm, PyPI, Cargo, Go, Maven, apt,
  GitHub, Anthropic and OpenAI. What no rule names is denied, or you are asked.
- A `moat.toml` in the repository can open more. `moat run` asks once before it uses a new or changed one; scripts say
  `--trust-policy`.
- Credentials stay outside of the VM; the proxy puts them in. With a subscription you sign in inside of the VM.
- `moat attach`, `ls`, `log` and `images` show, log and clean up what sessions do and leave.

What it does not protect against is in the [threat model](docs/threat-model.md#limits).
