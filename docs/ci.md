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
SHA, and a read-only `GITHUB_TOKEN`. There is [one exception](#building-releases).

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

## Building releases

[`release.yml`](../.github/workflows/release.yml) builds the files of a [release](release.md#making-one) when a tag `v*`
is pushed, or without attesting them when somebody starts it by hand. It publishes nothing.

| Job | Where | What |
|---|---|---|
| `check` | Linux | the tag is on `main` and has the version in `Cargo.toml` |
| `kernel` | Linux on arm64 | the guest kernel for macOS. It is built in a container, and GitHub's Macs cannot start one. The Mac's build takes it only with the checksum in `deploy/versions.env` |
| `linux`, `macos` | Linux on x86_64, macOS on arm64 | `make release`; the files stay with the run |
| `attest` | Linux | attests all files of the release |

**The exception.** `attest` has `id-token: write`, with which it proves to [Sigstore](https://www.sigstore.dev) which
workflow it is, and `attestations: write`, to store the result here. Whoever runs code in that job can sign in the name
of the workflow, so it only downloads the files, compares their names and calls GitHub's action. It checks out nothing
and starts nothing that was built. No job may write to the repository.

**No caches.** Other workflows, those of pull requests among them, can write what a cache gives back. So this one uses
none, and builds everything from pinned sources.

**Who can start it.** Two settings of the repository protect it, and the workflow alone does not: whoever can push a tag
can change the workflow in the commit under it.

- The ruleset [`release-tags.json`](../.github/rulesets/release-tags.json): only an admin makes, moves or deletes a tag
  `v*`.
- The environment `release`: `attest` waits until the maintainer approves it, and it takes only tags `v*`. **It has to
  exist before the first tag**, because GitHub makes one without any protection if a workflow names one that is not
  there.

An admin of the repository makes both once. The number is the maintainer's, from `gh api user --jq .id`:

```bash
gh api -X POST repos/moatvm/moat/rulesets --input .github/rulesets/release-tags.json
gh api -X PUT repos/moatvm/moat/environments/release --input - <<'JSON'
{
  "reviewers": [{ "type": "User", "id": 448556 }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON
gh api -X POST repos/moatvm/moat/environments/release/deployment-branch-policies -f name='v*' -f type=tag
```

The user of an attestation has to look at the tag, too: a workflow of the same name on another branch can attest what it
wants, and only `--source-ref` [tells them apart](release.md#what-proves-what).

## The runner

While the repository is private, jobs run on our own runner on the maintainer's server. Once it is public, they run on
GitHub's hosted runners, which are free for public repositories: a new VM for each job, so nothing a pull request does
there reaches the next one. The `runs-on` line of each job switches by itself.

Our own runner runs as the user `moat-ci`, with everything in that user's home: no sudo, no container engine, no access
to other homes, at most 4 CPUs and 8 GB.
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
- **Only for a private repository.** `setup.sh` refuses to register it for a public one.

## Pull requests from forks

Code from a fork never runs on our own runner. While the repository is private, it cannot be forked: Settings > General >
"Allow forking" stays off as long as the runner is registered. Once it is public, the runner is gone.

The `runs-on` line sends a fork to GitHub's runners in any case, but it is not enough by itself: a pull request runs
with its own version of the workflow, and can write `runs-on: self-hosted` into it. A runner that is registered would
take that job. So it has to be removed, not only left unused. GitHub advises [the same](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners).

## When the repository becomes public

These steps need `gh` with admin rights on the repository. **The first comes before the change to public:**

1. Remove our own runner. The list at the end has to be empty. Push nothing from then until the repository is public:
   such a job would wait for a runner that is gone, and running it again does not change where it runs.

   ```bash
   gh api repos/moatvm/moat/actions/runners --jq '.runners[].id' |
     xargs -I{} gh api -X DELETE repos/moatvm/moat/actions/runners/{}
   gh api repos/moatvm/moat/actions/runners --jq '.runners[].name'
   ```

   Then on the server, which also deletes everything in the runner's home:

   ```bash
   sudo loginctl disable-linger moat-ci
   sudo systemctl stop "user@$(id -u moat-ci).service"
   sudo systemctl revert "user-$(id -u moat-ci).slice"
   sudo userdel -r moat-ci
   ```

2. Make the repository public. A pull request whose checks still wait for our runner gets new ones with the next push,
   or when it is closed and opened again.
3. Protect `main` ([below](#what-main-accepts)). GitHub refuses rulesets for a private repository of an organization on
   the free plan, so this cannot be done earlier.

   ```bash
   gh api -X POST repos/moatvm/moat/rulesets --input .github/rulesets/main.json
   ```

## What main accepts

The ruleset [`main.json`](../.github/rulesets/main.json) holds for everyone, maintainers included:

- Changes come only through a pull request; nobody pushes to `main` directly.
- The checks "All commits are signed off" and "make check (Linux)" have to pass. "Known vulnerabilities in
  dependencies" is not required, because a new advisory would block pull requests that have nothing to do with it.
- `main` cannot be deleted, and its history cannot be rewritten with a force-push.
- No approval is required: there is one maintainer, and nobody can approve their own pull request. With a second one,
  set `required_approving_review_count` to 1 and `dismiss_stale_reviews_on_push` to `true`, so that an approval does
  not count for what is pushed after it.

The file is only the source. After a change to it is merged, an admin of the repository applies it:

```bash
gh api repos/moatvm/moat/rulesets --jq '.[] | select(.name == "main").id' |
  xargs -I{} gh api -X PUT repos/moatvm/moat/rulesets/{} --input .github/rulesets/main.json
```

A pull request that renames one of the two jobs changes the file, too, and cannot be merged by itself, because `main`
still waits for the old name. An admin applies its version of the file right before the merge. Other open pull requests
then need `main` merged into them to get the check with the new name.

Nobody can go around the rules, but an admin can turn them off for a moment in Settings > Rules, for example when a
server that `make check` downloads from is down.

A required check says that it is green, not that it is honest: a pull request can change the workflow and the script
that make it. Read changes to `.github/` before merging.
