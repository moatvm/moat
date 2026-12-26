# CI

[`ci.yml`](../.github/workflows/ci.yml) runs `make bootstrap check` (lint, tests, build) on pushes to `main` and on
pull requests. `make check` on your own machine runs the same.

A second job runs `make advisories`: [cargo-deny](https://embarkstudios.github.io/cargo-deny/) looks up the crates in
`Cargo.lock` in the [RustSec database](https://rustsec.org) of known vulnerabilities. It is not part of `make check`,
because it needs the network and can turn red without a change here.

[`signoff.yml`](../.github/workflows/signoff.yml) checks that every commit of a pull request, merges included, is
[signed off](../CONTRIBUTING.md#sign-your-work). The sign-off need not name the author of the commit: what a coding
agent wrote is signed off by the person who sends it. `make signoff` checks your branch the same way.

The workflows follow the rules of the `moatvm` organization: only actions made by GitHub, pinned to a full commit
SHA, and a read-only `GITHUB_TOKEN`.

## Lint

`make lint` checks quality and style without running the code. Every finding fails it.

| Part | What it checks | Rules |
|---|---|---|
| `lint-versions` | the Rust version is the same everywhere | |
| `lint-fmt` | the format, with rustfmt | [`rustfmt.toml`](../rustfmt.toml) |
| `lint-clippy` | clippy's default lints; no `unwrap()`, `expect()` or `panic!` outside of tests; `// SAFETY:` on `unsafe`; a reason on every `#[allow]`; some lints for style | [`Cargo.toml`](../Cargo.toml), for tests [`clippy.toml`](../clippy.toml) |
| `lint-docs` | no broken links in doc comments, with rustdoc | |
| `lint-deps` | crates only from crates.io, and only with licenses that go with Apache-2.0, with cargo-deny | [`deny.toml`](../deny.toml) |

An exception to a clippy lint goes on the smallest item and says why:
`#[allow(clippy::expect_used, reason = "the length is checked above")]`.

The first `make lint` builds the pinned cargo-deny, which takes a few minutes. It stays in `~/.cache/moat/tools`.

## The runner

Jobs run on our own runner on the maintainer's server, not on GitHub's hosted runners. It runs as the user `moat-ci`,
with everything in that user's home: no sudo, no container engine, no access to other homes, at most 4 CPUs and 8 GB.
[`deploy/ci-runner/setup.sh`](../deploy/ci-runner/setup.sh) made it and can make it again; the runner is registered
for this repository only, with the label `moat`.

- **What a job leaves in the home stays for the next job.** That is what makes it fast (rustup's toolchains in
  `~/.rustup`, downloaded crates in `~/.cargo`, the mke2fs of the tests in `~/.cache/moat/artifacts`, cargo-deny in
  `~/.cache/moat/tools`), and it is why only code we trust runs there.
- **Look at it:** `sudo -u moat-ci XDG_RUNTIME_DIR=/run/user/$(id -u moat-ci) systemctl --user status actions-runner`.
- **Disk:** old toolchains stay in `~/.rustup/toolchains`; `rustup toolchain uninstall <version>` as that user
  removes one.
- **Down?** Jobs wait for the runner for up to a day, then GitHub cancels them. `make check` needs only your own
  machine.
- **No secrets.** The runner holds no credentials except its own registration, and the workflow has none to give it.

## Pull requests from forks

Code from a fork never runs on our own runner. The `runs-on` expression in both workflows sends a pull request from
a fork to a GitHub-hosted runner instead.

That expression is not enough by itself: a pull request can change the workflow file it runs with. While the
repository is private this does not matter, because it cannot be forked. **Before the repository becomes public**,
either take the runner off this repository or set Settings > Actions > General to require approval for the workflows
of all external contributors, and approve a run only after reading its changes to `.github/`.
