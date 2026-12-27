# Contributing to Moat

Thank you for your interest. Moat is in early development: the [concept](docs/concept.md) is decided, and its
[phases](docs/concept.md#phases) say what is there and what is still missing.

## Before you start

- **Talk first about anything larger than a fix.** Open an issue and describe what you want to change. The design is
  agreed before code is written, so that nobody builds something that does not fit the concept or the
  [threat model](docs/threat-model.md).
- **Security problems do not go into issues.** Report them privately: [SECURITY.md](SECURITY.md).

## Setup

You need [rustup](https://rustup.rs) or [mise](https://mise.jdx.dev), GNU Make and a C toolchain for linking (Xcode
Command Line Tools on macOS, `build-essential` or `gcc` on Linux). The Rust version is pinned in
[rust-toolchain.toml](rust-toolchain.toml).

```bash
make check    # lint, tests and build; must be green before you open a pull request
make fmt      # format the code
```

Development works on Linux and macOS. Running a real microVM needs Linux on x86_64 with `/dev/kvm`, or a Mac with Apple
silicon and macOS 26 or newer. The tests that do so are not part of `make check`: `make help` lists them.

An agent can work on Moat inside of Moat, in an image that has all of these tools:
[docs/development.md](docs/development.md).

## Changes

- Everything in the repository is in English: code, comments, documentation and commit messages.
- Keep a pull request to one topic, with tests for what it changes.
- A change to a countermeasure updates [docs/threat-model.md](docs/threat-model.md) and comes with a test that tries
  to get around it.
- A new dependency needs a reason in the pull request. Moat is a security tool, and every crate it pulls in is code
  that runs next to your credentials.
- The conventions for the code are in [CLAUDE.md](CLAUDE.md). They are written for coding agents and apply to people
  as well.

## Sign your work

Moat uses the [Developer Certificate of Origin](https://developercertificate.org) (DCO), version 1.1, instead of a
contributor license agreement. With the DCO you state that you wrote the contribution or otherwise have the right to
submit it under the project's license. You keep the copyright of your work.

Sign off every commit by adding this line to its message, with your name and an email address you can be reached at:

```
Signed-off-by: Jane Doe <jane@example.com>
```

`git commit -s` adds it for you from `user.name` and `user.email`. To sign off commits you already made, use
`git commit --amend -s` for the last one or `git rebase --signoff main` for a branch. CI checks every commit of a pull
request; `make signoff` does the same on your machine.

## License

Moat is licensed under [Apache-2.0](LICENSE). As section 5 of the license says, what you contribute is under the same
license.
