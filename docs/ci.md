# CI

[`ci.yml`](../.github/workflows/ci.yml) runs `make bootstrap check` (lint, tests, build) on pushes to `main` and on
pull requests. `make check` on your own machine runs the same.

[`signoff.yml`](../.github/workflows/signoff.yml) checks that every commit of a pull request, merges included, is
[signed off](../CONTRIBUTING.md#sign-your-work). The sign-off need not name the author of the commit: what a coding
agent wrote is signed off by the person who sends it. `make signoff` checks your branch the same way.

The workflows follow the rules of the `moatvm` organization: only actions made by GitHub, pinned to a full commit
SHA, and a read-only `GITHUB_TOKEN`.

## The runner

Jobs run on our own runner on the maintainer's server, not on GitHub's hosted runners. It runs as the user `moat-ci`,
with everything in that user's home: no sudo, no container engine, no access to other homes, at most 4 CPUs and 8 GB.
[`deploy/ci-runner/setup.sh`](../deploy/ci-runner/setup.sh) made it and can make it again; the runner is registered
for this repository only, with the label `moat`.

- **What a job leaves in the home stays for the next job.** That is what makes it fast (rustup's toolchains in
  `~/.rustup`, downloaded crates in `~/.cargo`, the mke2fs of the tests in `~/.cache/moat/artifacts`), and it is why
  only code we trust runs there.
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
