<img src="docs/logo.svg" alt="The logo of Moat: a star fort" width="96" height="96">

# Moat

Moat runs coding agents (Claude Code, Codex or your own) in a microVM with egress and ingress you control.

> **Status: early development.** `moat run` runs Claude Code, Codex, a shell or a program of yours in a microVM, on
> Linux and on macOS. What is still missing is in the [phases](docs/concept.md#phases) of the concept.

## The idea

You want to let an agent run unattended without it being able to leak data, reach internal systems or change your
machine. Moat gives the agent its own microVM that has no route out. Every connection ends at a proxy on the host,
which allows only what a policy permits. The result comes back as a Git branch that you review.

- **Protocol-aware policies instead of host lists.** "npm allowed" means reading packages, not `npm publish`.
  "GitHub allowed" means `git clone`, not `git push` and not a new gist. There are [presets](docs/policy.md#presets) for
  npm, PyPI, Cargo, Go, Maven, apt, GitHub and the APIs of Anthropic and OpenAI, and you can write rules of your own.
- **Local first, one binary, open.** For your laptop, your own servers and CI runners, without a cloud account.
- **Visibility.** Requests, DNS lookups and denials are in a [log](docs/log.md); in `ask` mode the proxy holds an
  unknown request and [asks you](docs/ask.md). A policy can also limit how much may be uploaded.

How it works:

- The VM reaches only the proxy and a DNS resolver on the host. The host forwards nothing.
- The proxy terminates TLS, applies rules per method and path, and opens its own verified connection to the
  destination. It refuses private, link-local and Tailscale address ranges.
- The resolver answers only names the policy allows and never forwards a query.
- The VM holds placeholders instead of credentials. The proxy puts in the real value, only for the host it belongs to.
- The agent works on a clone of your repository. Its commits come back as a branch; nothing from it runs on your
  machine.

The details are in [docs/concept.md](docs/concept.md), the attacks this is built against in
[docs/threat-model.md](docs/threat-model.md). Read its [limits](docs/threat-model.md#limits) before you rely on Moat.

**The policy is a file in the repository**, `moat.toml`. In a repository that is not yours, it is somebody else's. So
`moat run` shows what a new or changed file opens and asks before it uses it
([docs/policy.md](docs/policy.md#whose-policy-it-is)).

## Installing

On a Mac with Apple silicon and macOS 26 or newer, with [Homebrew](https://brew.sh):

```bash
brew install moatvm/tap/moat
```

On Linux on x86_64 with systemd, KVM, nftables, iproute2 and Git, download the
[latest release](https://github.com/moatvm/moat/releases/latest). How to check and install it is in
[docs/release.md](docs/release.md#by-hand), also for a Mac without Homebrew. How to build Moat yourself is
[below](#from-the-source).

## Trying it

In a Git repository, with your key for the Anthropic API in `ANTHROPIC_API_KEY`:

```bash
cd ~/my-project
moat run claude --policy npm,github-read
```

The first session downloads Moat's image, `ghcr.io/moatvm/base`. Claude Code itself is installed in the VM each time,
and the session may read packages from npm for that. An image with the agent in it starts faster
([docs/agents.md](docs/agents.md#images)).

Claude Code starts on a clone of the repository, and its commits come back as the branch `moat/<session>`. How that
works is in [docs/run.md](docs/run.md).

Ctrl-Q and then `d` leaves Claude Code running, as does closing the window; `moat attach` shows it again
([docs/attach.md](docs/attach.md)). `moat run --detach` starts a session without showing it, and `--name fix-login` gives
it a name. `moat log --denied` shows what it was not allowed to do ([docs/log.md](docs/log.md)).

Files that are not in Git, such as a program that was built or a test report, come back if you name them:
`moat run --out dist/ -- make dist`. `--rev` builds a branch that you have reviewed, without the agent
([docs/output.md](docs/output.md)).

`moat run codex` does the same with Codex, `moat run shell` starts a shell, and `moat run --image ./my-image -- program`
runs whatever you like. How to give it credentials that it never sees, and how to make an image, is in
[docs/agents.md](docs/agents.md).

With a Claude or ChatGPT subscription, `--subscription` lets you sign in inside of the VM. Moat asks whether to keep that
for the next sessions of the repository ([docs/sign-ins.md](docs/sign-ins.md)).

A script in `moat.toml` or with `--setup` prepares the VM before the agent starts ([docs/setup.md](docs/setup.md)).

`moat ls` shows what each session takes of the CPUs and the memory, `moat images` which images Moat has converted, and
`moat images prune` removes those that no session uses ([docs/housekeeping.md](docs/housekeeping.md)).

`moat web` shows the sessions in a browser on the same machine. It is optional and needs one more program, `moat-web`:
with `brew install moatvm/tap/moat-web`, from the [release](https://github.com/moatvm/moat/releases/latest) or with
`cargo install moatvm-web` ([docs/web.md](docs/web.md)).

## Platforms

- **Linux** on x86_64: Firecracker with the jailer, and nftables.
- **macOS** 26 or newer on Apple silicon: Virtualization.framework, and a network stack in a process without rights.
  Some countermeasures are [weaker there](docs/threat-model.md#attacks-and-countermeasures).

Moat itself is written in Rust, on your machine and in the VM.

## Development

The toolchain is pinned in [mise.toml](mise.toml) and [rust-toolchain.toml](rust-toolchain.toml). With
[mise](https://mise.jdx.dev) or [rustup](https://rustup.rs) installed:

```bash
mise install        # optional: rustup installs the pinned toolchain on first use
make check          # lint, tests and build
make help           # all targets
```

`make check` works on Linux and macOS. See [CONTRIBUTING.md](CONTRIBUTING.md) before you send a change.

### From the source

On Linux on x86_64, with what a release needs and a C compiler, CMake, and Docker or Podman to build the guest kernel:

```bash
make dist                       # moat, Firecracker and the guest kernel
sudo make install               # to /usr/local, with the service that makes the VMs
sudo usermod -aG moat "$USER"   # who may use it; then sign in again
```

`moat` itself needs no root. Only the VM does, so a small service makes it, and nothing else:
[docs/vmd.md](docs/vmd.md).

On a Mac with Apple silicon and macOS 26 or newer nothing needs root, so there is no service and nothing to install:
after `make dist`, `target/dist/bin/moat` works as it is. That needs the Xcode Command Line Tools and Docker or Podman
([docs/vm-macos.md](docs/vm-macos.md)).

## Security

Moat is a security tool, and a way around its sandbox is a vulnerability. Please report it privately:
[SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). Contributions are accepted under the
[Developer Certificate of Origin](CONTRIBUTING.md#sign-your-work); there is no CLA.
