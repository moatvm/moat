# Releases

A release is a version `vMAJOR.MINOR.PATCH`: a tag on `main`, files on GitHub, and the crates on crates.io.

## What is in a release

| File | |
|---|---|
| `moat-VERSION-linux-x86_64.tar.gz` | `moat`, the service `moat-vmd`, Firecracker, the jailer, the guest kernel, `mke2fs`, `moat-init`, and the script that installs all of it |
| `moat-VERSION-macos-aarch64.tar.gz` | the same for macOS on Apple silicon, without what only Linux needs |
| `moat-web-VERSION-linux-x86_64.tar.gz`, `moat-web-VERSION-macos-aarch64.tar.gz` | `moat-web`, the optional program behind [`moat web`](web.md) |
| `moat-VERSION-sources.tar` | the source of the guest kernel and of `mke2fs`, with our configuration, patch and build scripts: both are under the GPL |
| `SHA256SUMS`, `SHA256SUMS.sig` | checksums of the files above, and our signature of them |

**The image is not in it.** `moat` has the digest of [`ghcr.io/moatvm/base`](#the-image-base) compiled in and downloads
it when the first session starts. So nothing has to be built on the user's machine, and no Docker or Podman is needed.

**We do not pass Claude Code on**, neither in a release nor in an image. The VM gets it unmodified from Anthropic's
package on npm ([setup.md](setup.md#installing-the-agent)). It is not open source. Anthropic's
[conditions](https://code.claude.com/docs/en/legal-and-compliance) say under which terms products may come with it or
run it: among other things the program must not be modified, no way to sign in may be taken away, and every user signs
in with an account or a key of their own.

`licenses/` in each archive has the license of every program and crate that is compiled in.

## Installing a release

### With Homebrew

On macOS 26 or newer on Apple silicon:

```bash
brew install moatvm/tap/moat
```

The formula is in a repository of its own, [moatvm/homebrew-tap](https://github.com/moatvm/homebrew-tap). It builds
nothing and installs the bundle of the release. `brew upgrade` brings the next version; end your sessions first, because
the versions of `moat` and of a running session have to match. `brew uninstall moat` removes it.

**The sessions in a browser** ([web.md](web.md)) are optional and a formula of their own. `moat` finds the program
`moat-web` in the `PATH`. Both have to be of the same version, so upgrade them together:

```bash
brew install moatvm/tap/moat-web
```

**Homebrew checks only the SHA-256 in a formula**, not the signature. The maintainer's script checks the signature when
it changes the formulas, so you trust that repository. Whoever does not want that installs by hand, as follows.

They are formulas and not casks, because macOS would refuse the program of a cask: it has no Developer ID. On Linux they
do not work. Homebrew's directory belongs to a user there, and `moat-vmd` runs nothing that somebody other than root can
change.

### By hand

Download it, and check that it is what we have released. The key is
[`allowed_signers`](../deploy/release/allowed_signers) in this repository, and `ssh-keygen` is part of OpenSSH:

```bash
version=0.5.0 system=linux-x86_64          # or macos-aarch64
url=https://github.com/moatvm/moat/releases/download/v$version
for file in moat-$version-$system.tar.gz SHA256SUMS SHA256SUMS.sig; do curl -fLO "$url/$file"; done
curl -fLO https://raw.githubusercontent.com/moatvm/moat/main/deploy/release/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@moatvm.dev -n moat-release -s SHA256SUMS.sig < SHA256SUMS &&
  grep "moat-$version-$system" SHA256SUMS | shasum -a 256 -c      # or sha256sum -c
```

Only if that says `Good "moat-release" signature` and `OK`, go on. If you have the
[GitHub CLI](https://cli.github.com), you can also check [where the files come from](#what-proves-what), from
version 0.3.0 on:

```bash
gh attestation verify moat-$version-$system.tar.gz --repo moatvm/moat \
  --signer-workflow moatvm/moat/.github/workflows/release.yml --source-ref refs/tags/v$version
```

Unpack it:

```bash
tar -xzf moat-$version-$system.tar.gz && cd moat-$version-$system
```

**Linux** on x86_64 with systemd, KVM, nftables, iproute2, Git and a C library of version 2.36 or newer (Debian 12,
Ubuntu 24.04, Fedora 37). [vmd.md](vmd.md#installing-it) says what is installed where:

```bash
sudo deploy/install.sh install . /usr/local
sudo usermod -aG moat "$USER"               # then sign in again
```

A newer version is installed the same way, over the old one; end your sessions first, because the versions of `moat` and
of a running session have to match. `sudo deploy/install.sh uninstall /usr/local` removes it.

**macOS** 26 or newer on Apple silicon: there is nothing to install. Keep the directory and add its `bin/` to your
`PATH`; `moat` finds `lib/` next to it. The program has no Developer ID, only an ad-hoc signature, so macOS refuses it
when a browser has downloaded it. After `curl` it starts. Whoever has used a browser can remove the mark, after checking
the signature above: `xattr -dr com.apple.quarantine moat-*`.

**The sessions in a browser** ([web.md](web.md)) are optional. Whoever wants them downloads and checks the archive
`moat-web-VERSION-…` of the same version in the same way, and puts the program `moat-web` in it next to `moat`, or
anywhere in the `PATH`. `cargo install moatvm-web` does the same.

`cargo install moatvm` gives you only the program `moat`, without the kernel and everything else a session needs.

### What proves what

| Check | What it proves | What it needs |
|---|---|---|
| `SHA256SUMS.sig` | the maintainer has released these files. Somebody who takes over the GitHub account cannot make it, because the [key](#the-key) is not there. But they could replace `allowed_signers`, so this protects only who has that file from before: keep it | `ssh-keygen` |
| `gh attestation verify` | GitHub Actions has built these files, with the workflow [`release.yml`](../.github/workflows/release.yml), from the commit of the tag | `gh`, signed in |
| `gh release verify v0.5.0 --repo moatvm/moat` | these are the files that were published under the tag, and nobody has replaced them. Not how they were built | `gh`, signed in |

The second is an [attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations): the workflow
signs with an identity that GitHub gives it for a few minutes, so there is no key that could be stolen. The signature
names the repository, the workflow, the tag and the commit, and is in a public log. **The options matter:** without
`--signer-workflow` and `--source-ref` the check also accepts what another workflow or another branch of this repository
has attested. Neither this nor the signature says that the code is good.

## Making one

What cannot be taken back is in **bold**. The rest can be repeated.

1. **A pull request** sets the version in `Cargo.toml` (once in `[workspace.package]`, once per crate of ours in
   `[workspace.dependencies]`) and the date in [`CHANGELOG.md`](../CHANGELOG.md). `make release-crates` checks what
   crates.io would get.
2. **Try the build** on `main`, before there is a tag. [`release.yml`](../.github/workflows/release.yml) builds the
   files on GitHub's machines ([ci.md](ci.md#building-releases)), and does not attest them when it is started by hand:

   ```bash
   gh workflow run release.yml --repo moatvm/moat --ref main
   gh run list --repo moatvm/moat --workflow release.yml      # its number
   gh run download RUN --repo moatvm/moat --pattern 'release-*' --dir target/trial
   ```

   **Test these files, not a build of your own:** install the bundle on a Linux machine with KVM and unpack it on a Mac,
   and run the test suites there with the programs from the bundle ([below](#testing-a-bundle)).
3. **Tag the same commit.** The workflow starts again, and waits before it attests the files until the maintainer
   approves it on the page of the run:

   ```bash
   git tag -a v0.5.0 -m "Moat 0.5.0" && git push origin v0.5.0
   ```

   A tag is never moved, because what was attested under it stays valid. If something is wrong from here on, the next
   try is a new version.
4. **Get the files.** Those for Linux have the same checksums as in step 2. Those for macOS do not, so run the suites
   with them once more.

   ```bash
   rm -rf target/release-files
   for system in linux-x86_64 macos-aarch64; do
     gh run download RUN --repo moatvm/moat --name release-$system --dir target/release-files
   done
   ```
5. **Sign**, on the maintainer's machine, on the commit of the tag. It signs nothing that the workflow has not attested
   for this version:

   ```bash
   make release-sign   # SHA256SUMS and SHA256SUMS.sig
   ```
6. **Publish.** With [immutable
   releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) turned on in
   the settings of the repository, GitHub locks the tag and the files once the release is published. So it is a draft
   until all files are there:

   ```bash
   gh release create v0.5.0 --draft --verify-tag --title "Moat 0.5.0" --notes-file NOTES.md \
     target/release-files/moat-0.5.0-* target/release-files/moat-web-0.5.0-* target/release-files/SHA256SUMS*
   ```

   Look at the draft, then **publish it**.
7. **Homebrew**, in a clone of [moatvm/homebrew-tap](https://github.com/moatvm/homebrew-tap). The script checks the
   signature and puts the version and the SHA-256 into both formulas:

   ```bash
   ./update.sh 0.5.0       # then commit and push
   ```
8. **crates.io**, last, because its pages link to the repository:

   ```bash
   cargo login
   deploy/release/publish-crates.sh 0.5.0
   ```

   **A published version is never deleted**, only yanked, and the name stays ours. crates.io takes five new names at
   once and then one every ten minutes, so the first release takes more than an hour. The script waits, and goes on
   where it was when it is started again.

### Building on your own machine

```bash
make release        # target/release-files/
```

makes the files for the system it runs on, Linux on x86_64 or macOS on Apple silicon, with Docker or Podman. It builds
the commit, not the directory, and refuses to run with changes that are not committed.

On Linux everything is compiled in a pinned container, so the same commit gives the same bytes on every machine. Anybody
can check that way what GitHub has built. On macOS it does not.

### The image `base`

`base` in [`images/Dockerfile`](../images/Dockerfile) is an ordinary image for x86_64 and arm64, without an agent. It is
published on GitHub's registry as `ghcr.io/moatvm/base`, so that nobody has to build it. It has a version of its own, a
date, and changes only when somebody publishes a new one, not with every release.

**The Debian packages in it are as Debian has made them**, and many are under the GPL. Their licenses are in the image,
in `/usr/share/doc/<package>/copyright`, and `/usr/share/doc/moat-base/sources` says where their source is: a line for
each source package with its exact version and its page on [snapshot.debian.org](https://snapshot.debian.org), which
keeps every version that Debian ever had. That includes what a program was built with and has parts of, such as the
crates in ripgrep. Node and npm are not Debian's; their licenses are in the image as well.

```bash
docker run --rm ghcr.io/moatvm/base:20261227-2 cat /usr/share/doc/moat-base/sources
```

The maintainer publishes it, on a machine with Docker and its containerd image store. CI does not: its `GITHUB_TOKEN`
may not write packages.

```bash
deploy/images/push-base.sh 20261227-2           # builds it and pushes nothing
docker login ghcr.io                            # a token with write:packages, for this only
deploy/images/push-base.sh 20261227-2 --push
```

1. **Test it before `--push`:** `deploy/build-image.sh my-base` gives the image for this machine's processor, for
   `moat run --image ./my-base`.
2. The script says the digest of `base`. It goes into `BASE_IMAGE` in
   [`session.rs`](../crates/moatvm-session/src/session.rs) and the tag into the example in
   [agents.md](agents.md#an-image-of-your-own), with a pull request. Only then `moat` uses the image.
   `images/dev/Dockerfile` starts from it as well.

**What was published is never replaced**, and an image whose digest is in a release is never deleted: that version of
Moat stops working without it. The script takes no tag that is there already, and an image with a new one gets the
packages that Debian has at that time.

### The key

Releases are signed with an SSH key that is used for nothing else and is only on the maintainer's machine, never where
releases are built, so it is not a secret in GitHub Actions either. Made once, with a passphrase:

```bash
mkdir -p ~/.config/moat
ssh-keygen -t ed25519 -C "Moat releases" -f ~/.config/moat/release-key
echo "releases@moatvm.dev namespaces=\"moat-release\" $(cut -d' ' -f1,2 ~/.config/moat/release-key.pub)" \
  > deploy/release/allowed_signers          # commit it
```

A new key is one more line there. The old line stays, so that old releases can still be checked.

### Testing a bundle

The suites take the programs from `MOAT_LIB_DIR` and `MOAT`, and make images of their own from the one in
`MOAT_TEST_IMAGE`. On Linux, after installing the bundle, and with the source of the same commit:

```bash
make image                                  # target/test-image, needs Docker or Podman
MOAT_LIB_DIR=/usr/local/lib/moat MOAT=/usr/local/bin/moat MOAT_STATE_DIR=$HOME/.cache/moat/release-test \
  MOAT_TEST_IMAGE=$PWD/target/test-image CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" \
  cargo test -p moatvm --test red_team --locked -- --ignored --test-threads=1
```

`--test session` needs the same, but runs without the runner, as a user in the group `moat`, and with
`MOAT_AS_ROOT="sudo -E"` for the tests that stop the service: without `-E` root does not know `MOAT_STATE_DIR`. On macOS
the paths are those of the unpacked bundle, and neither suite needs root.

## The crates

All library crates are published, because crates.io takes `moatvm` only if everything it depends on is there as well.
They have the version of the release, and their interfaces may change with every version before 1.0. `moatvm-init` is
not published: it is the program in the VM, and comes with the bundle.
