# Moat

Moat runs coding agents (Claude Code, Codex, custom agents) in a microVM with egress and ingress the user controls.
The design and its ten decisions are in [docs/concept.md](docs/concept.md), the attacks it is built against in
[docs/threat-model.md](docs/threat-model.md). Read both before designing anything new.

**Status:** `moat run` works on Linux and macOS. The parts are library crates (table below), and it joins them. Phase 1
is done, and what is missing of the others is in the concept. The work follows the [phases](docs/concept.md#phases) of
the concept. Concept first: agree the design of a part with the maintainer before implementing it.

## Languages

- **Rust** for everything that runs at the user: the CLI `moat`, the policy proxy, the DNS resolver, the guest init,
  later the host agent. The one exception is the page of `moat web`: a few files of JavaScript written by hand, without
  a framework, npm or a build step ([docs/web.md](docs/web.md#javascript)).
- **Go** only for the future control plane, which lives in another repository and talks to the Rust parts only over
  gRPC. No Go, no cgo and no FFI to Go in this repository.
- Everything in the repository is in English: code, comments, docs, commit messages.

## Layout

- One Cargo workspace at the root, crates in `crates/<name>`, toolchain pinned in `rust-toolchain.toml`, shared lints
  in `[workspace.lints]`.
- Package names start with `moatvm` and equal the directory name (`moat` is taken on crates.io). Binaries are named
  `moat` and `moat-<part>`.
- Binaries stay thin: argument parsing and wiring in `main.rs`, logic in modules and library crates that tests can
  call without a process.
- The session core (VM, proxy, resolver) is a library: the CLI uses it now, a host agent later. The proxy must be
  usable on its own.
- Each component gets a design doc in `docs/<name>.md`, written before the code.
- Nothing in this repository depends on the control plane or on enterprise features (open core).

| Crate | What |
|---|---|
| `crates/moatvm` | the CLI, binary `moat` |
| `crates/moatvm-session` | a session: joins the parts, the workspace, the terminal ([docs/run.md](docs/run.md)), agents and other programs ([docs/agents.md](docs/agents.md)), what is installed and run before them ([docs/setup.md](docs/setup.md)), leaving and coming back ([docs/attach.md](docs/attach.md)), old images and what sessions take ([docs/housekeeping.md](docs/housekeeping.md)), staying signed in ([docs/sign-ins.md](docs/sign-ins.md)), files that come back besides the commits ([docs/output.md](docs/output.md)) |
| `crates/moatvm-web` | sessions in the browser, optional, binary `moat-web`; no other crate depends on it ([docs/web.md](docs/web.md)) |
| `crates/moatvm-proto` | the protocol between the host and the guest init, and its host side ([docs/proto.md](docs/proto.md)) |
| `crates/moatvm-init` | PID 1 in the VM, binary `moat-init`, a static Linux binary ([docs/init.md](docs/init.md)) |
| `crates/moatvm-policy` | the policy: `moat.toml`, rules, presets ([docs/policy.md](docs/policy.md)) |
| `crates/moatvm-log` | the session log as JSON lines, shared by all parts ([docs/log.md](docs/log.md)) |
| `crates/moatvm-net` | how the proxy and the resolver get what the guest sends ([docs/net.md](docs/net.md)) |
| `crates/moatvm-stack` | the network of a VM on macOS: packet filter and TCP/IP stack ([docs/stack.md](docs/stack.md)) |
| `crates/moatvm-dns` | the resolver ([docs/dns.md](docs/dns.md)) |
| `crates/moatvm-proxy` | the policy proxy ([docs/proxy.md](docs/proxy.md)), questions to the user and upload limits ([docs/ask.md](docs/ask.md)) |
| `crates/moatvm-rootfs` | OCI images to ext4 root file systems ([docs/rootfs.md](docs/rootfs.md)) |
| `crates/moatvm-vm` | the Firecracker microVM, its jail and its network ([docs/vm.md](docs/vm.md)), and the backend for macOS ([docs/vm-macos.md](docs/vm-macos.md)) |
| `crates/moatvm-vmd` | on Linux the only part with root: makes one VM per connection, binary `moat-vmd`, and its client ([docs/vmd.md](docs/vmd.md)) |

## Platforms

Linux (Firecracker with the jailer, nftables) and macOS (Virtualization.framework through `objc2-virtualization`, a
userspace network on smoltcp). Development works on both.

- Linux-only code goes behind `#[cfg(target_os = "linux")]`, macOS-only code behind `"macos"`, each with a
  counterpart that returns a clear error on other systems. Neither build may break because of the other.
- `make lint` runs clippy for a Linux and a macOS target on either system, so both sides of every `cfg` are compiled.
- Firecracker, the jailer, the guest kernel and mke2fs are pinned with checksums in
  [deploy/versions.env](deploy/versions.env).
- Firecracker needs Linux with `/dev/kvm`, the macOS backend a Mac with Apple silicon. Code that is not tied to the VM
  (policy, proxy rules, resolver, protocol) must be testable without it.

## Development on macOS and Linux

The toolchain is pinned in [mise.toml](mise.toml) and [rust-toolchain.toml](rust-toolchain.toml): run `mise install`,
or let rustup install it on first use. To change the Rust version, edit both files and `rust-version` in
`Cargo.toml` together; `make lint` fails when they differ.

| Task | Command |
|---|---|
| All targets | `make help` |
| Lint, tests and build: run before you say work is done | `make check` |
| Tests / one crate | `make test` / `cargo test -p moatvm` |
| Lint (pinned versions agree, `cargo fmt --check`, clippy and rustdoc `-D warnings` for Linux and macOS, licenses and sources of the dependencies; [docs/ci.md](docs/ci.md#lint)) | `make lint` |
| Known vulnerabilities in the dependencies (needs the network) | `make advisories` |
| Firewall tests, on Linux as root | `make test-root` |
| Tests with real microVMs, on Linux with KVM as root, or on macOS on Apple silicon | `make test-vm` |
| The pinned `mke2fs` for the tests of `moatvm-rootfs` (`make test` runs it) | `make mke2fs` |
| The image of `moat run` (`images/Dockerfile`) for the tests; the published one is pinned in the code ([docs/release.md](docs/release.md#the-image-base)) | `make image` |
| The image for working on Moat in Moat ([docs/development.md](docs/development.md)), into `target/dev-image` | `make dev-image` |
| `moat` with the kernel and on Linux Firecracker, into `target/dist` | `make dist` |
| On Linux: install that with the service `moat-vmd` ([docs/vmd.md](docs/vmd.md)), before the next three | `sudo make install` |
| Attacks on `moat-vmd` by a user in the group `moat`, on Linux with KVM | `make test-vmd` |
| Tests of whole sessions against the real services, on Linux with KVM as that user, or on macOS on Apple silicon | `make test-session` |
| Attacks from inside of whole sessions ([docs/red-team.md](docs/red-team.md)), on Linux with KVM as root, or on macOS on Apple silicon | `make test-red-team` |
| A session while the Mac sleeps: somebody has to put it to sleep | `make test-sleep` |
| The page of `moat web` in a real browser: Chromium, Chrome or `MOAT_TEST_BROWSER` | `make test-web` |
| `moat-web` into `target/dist`, where `moat web` finds it | `make web` |
| Sign-offs of the commits since `origin/main`, as CI checks them | `make signoff` |
| The bundle of a release, as `release.yml` builds it ([docs/release.md](docs/release.md)); tagging, signing and publishing are the maintainer's | `make release` |
| What crates.io would get, without uploading | `make release-crates` |
| Format | `make fmt` |
| The static `moat-init` / its tests in a microVM (needs KVM, [docs/init.md](docs/init.md#tests)) | `make build-init` / `make test-init-vm KERNEL=…` |

CI (`.github/workflows/ci.yml`) runs `make check` and `make advisories` on pushes to `main` and on pull requests;
`signoff.yml` checks that all commits of a pull request are signed off. While the repository is private, both run on our
own runner on the maintainer's server, where jobs are not isolated from each other: what one leaves in the runner's
home, the next one finds. Once it is public they run on GitHub's runners, and ours has to be gone before that
([docs/ci.md](docs/ci.md#when-the-repository-becomes-public)). `release.yml` builds and attests the files of a release
from a tag ([docs/ci.md](docs/ci.md#building-releases)).

Portability:

- The Makefile and scripts must run on GNU Make 3.81 and on both BSD (macOS) and GNU userlands: no `sed -i`,
  `readlink -f`, `date -d`, `grep -P` or `.ONESHELL`.
- No hardcoded paths such as `/usr/local` or `/opt/homebrew`; never two files that differ only in case.
- Line endings are LF (`.gitattributes`). Anything that listens on the host binds to `127.0.0.1`, never `0.0.0.0`.

## Rust conventions

- `unsafe_code` is denied for the workspace. An exception needs `#[allow(unsafe_code, reason = "…")]` on the smallest
  item, a `// SAFETY:` comment and review.
- Library crates return their own error types. No `unwrap()` or `expect()` on a path that handles input from the
  guest or the network; they are fine in tests and at startup, where failing fast is correct. Clippy refuses them
  everywhere outside of tests: an exception needs `#[allow(clippy::expect_used, reason = "…")]` on the smallest item.
- Unit tests in a `#[cfg(test)] mod tests` at the bottom of the file, table-driven where there are several cases.
  Keep decisions (does this request match the policy?) in plain functions and types, so they are testable without a
  VM or a socket.
- Dependencies: add one only when it does real work, and say why in the change. Every crate is code that runs next
  to the user's credentials. Commit `Cargo.lock`; builds use `--locked`.

## Rules that come from the security model

These hold for every change. If a change needs an exception, stop and ask.

- **The agent is hostile, and so is everything in the VM.** Whatever comes out of the guest (packets, DNS queries,
  vsock messages, HTTP requests, Git data, file names) is untrusted input: validate it, bound its size, never panic
  on it.
- **Only `moat-vmd` has root**, and it gets numbers and open files: no paths, no commands, nothing that comes from a guest.
  Whatever parses the guest's data runs as the user.
- **The VM has no route out.** No forwarding, no masquerading, no network device that reaches the LAN. The VM reaches
  the proxy, the resolver and its vsock channel, nothing else.
- **Only the proxy opens connections to the outside.** It takes the name from SNI and `Host`, resolves it itself and
  refuses private, loopback, link-local, ULA and Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) addresses after
  resolving.
- **The resolver answers only names from the policy and never forwards a query**, not even in `ask` mode.
- **No real credentials in the VM**, only placeholders. Real values stay in the proxy's memory: never logged, never
  written to disk, never in error messages, URLs or images.
- **Never collect, store or intermediate Claude.ai or ChatGPT subscription tokens.** With a subscription the user
  signs in inside the VM, and the proxy passes those requests through without reading or changing the credentials
  ([docs/concept.md](docs/concept.md#secrets)). One thing may outlive the session, and only after the user's yes for the
  repository: the file with the sign-in, on an encrypted disk that only VMs read and write. No code on the host
  decrypts it, and no token goes from the host into a VM ([docs/sign-ins.md](docs/sign-ins.md)).
- **The workspace is a Git clone and the result is a branch.** Nothing from the guest's copy runs on the host: no
  hooks, no config, no filters.
- **Deny is the default.** A request that no rule matches is denied (or held, in `ask` mode). Every connection, DNS
  lookup and denial goes into the session log.
- **A countermeasure comes with a test that tries to get around it**, in the crate and, as far as it can be attacked from
  inside of the VM, in the [red-team suite](docs/red-team.md). A change to one updates
  [docs/threat-model.md](docs/threat-model.md).

## Iceway is the template

Iceway is the maintainer's private PaaS project in Go, with a Firecracker runtime (jailer, cgroups, network
namespace, tap, nftables), a guest init with a vsock protocol, an OCI-to-ext4 converter and a DNS resolver. Its code
is the proven starting point for the Linux side: **port it to Rust, do not copy it.** Iceway has no open-source
license, so nothing moves over verbatim unless the maintainer decides so. The table in
[docs/concept.md](docs/concept.md#relationship-to-iceway) says which part helps where and what has to change.

## GitHub

- License Apache-2.0. Contributions come under the DCO (`Signed-off-by`, see
  [CONTRIBUTING.md](CONTRIBUTING.md#sign-your-work)); there is no CLA.
- Rules of the `moatvm` organization for workflows: actions are pinned to a full commit SHA, only actions made by
  GitHub (`actions/*`, `github/*`) are allowed, `GITHUB_TOKEN` is read-only, and a workflow that a pull request from
  a fork can trigger never runs on a self-hosted runner ([docs/ci.md](docs/ci.md#pull-requests-from-forks)). The one
  exception is the job that attests releases, and it runs no code of ours ([docs/ci.md](docs/ci.md#building-releases)).
- Never put real credentials in the repository.
