# Working on Moat in Moat

An agent that works on Moat can do so in a session of Moat. `images/dev/Dockerfile` is the image for it: Moat's own
[`base`](agents.md#images) with the tools for this repository. [`moat.toml`](../moat.toml) says what the session may reach.

```bash
make dev-image                                          # once, and when a tool changes; needs Docker or Podman
moat run claude --image ./target/dev-image
moat run claude --image ./target/dev-image --agent-version 2.1.352
```

The image is for the processor of the machine, x86_64 or arm64. Nobody publishes it, and Moat
[builds no images](agents.md#an-image-of-your-own): look at what an agent has changed in `images/dev`, `deploy` and the
`Makefile` before you build it again, because that runs outside of the VM.

## What is in it

| | Version | For |
|---|---|---|
| Git, a C compiler, make, Python, Node, ripgrep | from `base` | building, and the tests |
| Rust with clippy, rustfmt and all targets | `rust-toolchain.toml` | everything |
| cargo-deny | `Makefile` | `make lint`, `make advisories` |
| mke2fs, debugfs, e2fsck | `deploy/versions.env` | `make test` |
| Chromium | Debian's | `make test-web` |
| CMake, ShellCheck | Debian's | C code of dependencies, the scripts in `deploy/` |

- **The versions are those of the commit the image was built from.** After a new version of Rust, cargo-deny or mke2fs,
  build it again: `moat.toml` does not open where Rust comes from.
- **There is no agent in it.** Moat [installs](setup.md#the-version) the version you want.
- **The crates are downloaded in every session**, with the preset `cargo`. `github-read` is for the database of known
  vulnerabilities.

## What works in a session

`make check`, `make advisories`, `make test-web` and `make build-init`.

What starts microVMs does not (`make test-vm`, `test-session`, `test-red-team`, `test-vmd`, `test-init-vm`): there is no
KVM in the VM. Nor does what needs a container (`make dist`, `image`, `release`) or root (`make test-root`). Run those on
the host, on the branch that came back, after you have looked at it.
