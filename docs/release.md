# Releases

A release is a version `vMAJOR.MINOR.PATCH`: a tag on `main`, files on GitHub, and the crates on crates.io.

## What is in a release

| File | |
|---|---|
| `moat-VERSION-linux-x86_64.tar.gz` | `moat`, the service `moat-vmd`, Firecracker, the jailer, the guest kernel, `mke2fs`, `moat-init`, and the scripts that build the images and install all of it |
| `moat-VERSION-macos-aarch64.tar.gz` | the same for macOS on Apple silicon, without what only Linux needs |
| `moat-VERSION-sources.tar` | the source of the guest kernel and of `mke2fs`, with our configuration, patch and build scripts: both are under the GPL |
| `SHA256SUMS`, `SHA256SUMS.sig` | checksums of the files above, and our signature of them |

**The images are not in it.** The image `claude` has Claude Code in it, which is not open source: its license keeps all
rights with Anthropic, under [these terms](https://code.claude.com/docs/en/legal-and-compliance), and none of it says
that others may pass it on. So `deploy/build-images.sh` in the bundle builds the images on your machine, from the same
pinned versions as ours, and Claude Code comes from Anthropic's package on npm. That needs Docker or Podman, once per
version of Moat.

`licenses/` in the bundle has the license of every program and crate that is compiled in.

## Installing a release

Download it, and check that it is what we have released. The key is
[`allowed_signers`](../deploy/release/allowed_signers) in this repository, and `ssh-keygen` is part of OpenSSH:

```bash
version=0.1.0 system=linux-x86_64          # or macos-aarch64
url=https://github.com/moatvm/moat/releases/download/v$version
for file in moat-$version-$system.tar.gz SHA256SUMS SHA256SUMS.sig; do curl -fLO "$url/$file"; done
curl -fLO https://raw.githubusercontent.com/moatvm/moat/main/deploy/release/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@moatvm.dev -n moat-release -s SHA256SUMS.sig < SHA256SUMS &&
  grep "$system" SHA256SUMS | shasum -a 256 -c      # or sha256sum -c
```

Only if that says `Good "moat-release" signature` and `OK`, go on:

```bash
tar -xzf moat-$version-$system.tar.gz && cd moat-$version-$system
deploy/build-images.sh                      # as you, some minutes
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

`cargo install moatvm` gives you only the program `moat`, without the kernel and everything else a session needs.

## Making one

What cannot be taken back is in **bold**. The rest can be repeated.

1. **A pull request** sets the version in `Cargo.toml` (once in `[workspace.package]`, once per crate of ours in
   `[workspace.dependencies]`) and the date in [`CHANGELOG.md`](../CHANGELOG.md). `make release-crates` checks what
   crates.io would get.
2. **Build** on the commit on `main`, on Linux on x86_64 and on a Mac with Apple silicon, each with Docker or Podman:

   ```bash
   make release        # target/release-files/
   ```

   It builds the commit, not the directory, and refuses to run with changes that are not committed. On Linux everything
   is compiled in a pinned container, so the same commit gives the same bytes on every machine. On macOS it does not.
3. **Test the files, not a build of your own:** install the bundle on a Linux machine with KVM and unpack it on a Mac,
   and run the test suites there with the programs from the bundle ([below](#testing-a-bundle)).
4. **Sign**, on the maintainer's machine, with the files of both systems in `target/release-files`:

   ```bash
   make release-sign   # SHA256SUMS and SHA256SUMS.sig
   ```
5. **Tag and publish.** For the first release the repository has to become public before this, and our own runner goes
   away before that: [ci.md](ci.md#when-the-repository-becomes-public). With [immutable
   releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) turned on in
   the settings of the repository, GitHub locks the tag and the files once the release is published. So it is a draft
   until all files are there:

   ```bash
   git tag -a v0.1.0 -m "Moat 0.1.0" && git push origin v0.1.0
   gh release create v0.1.0 --draft --verify-tag --title "Moat 0.1.0" --notes-file NOTES.md \
     target/release-files/moat-0.1.0-* target/release-files/SHA256SUMS*
   ```

   Look at the draft, then **publish it**.
6. **crates.io**, last, because its pages link to the repository:

   ```bash
   cargo login
   deploy/release/publish-crates.sh 0.1.0
   ```

   **A published version is never deleted**, only yanked, and the name stays ours. crates.io takes five new names at
   once and then one every ten minutes, so the first release takes more than an hour. The script waits, and goes on
   where it was when it is started again.

### The image `base`

`base` in [`images/Dockerfile`](../images/Dockerfile) is an ordinary image for x86_64 and arm64, without an agent. It is
published on GitHub's registry as `ghcr.io/moatvm/base`, so that nobody has to build it. It has a version of its own, a
date, and changes only when somebody publishes a new one, not with every release.

**It is a Debian with programs under the GPL**, so whoever passes it on has to offer their source. That is a second
image under the same tag, `ghcr.io/moatvm/base-sources`: the source of every Debian package in any layer of `base`, in
the version that is in it, and of what those were built with and have parts of, such as the crates in ripgrep. The files
are Debian's, checked against the checksums of the source package. To look at them:

```bash
docker create --name sources ghcr.io/moatvm/base-sources:20261227 sources
docker cp sources:/sources . && docker rm sources
```

Node and npm are not Debian's and not under the GPL. Their licenses are in the image.

The maintainer publishes both, on a machine with Docker and its containerd image store. CI does not: its `GITHUB_TOKEN`
stays read-only.

```bash
deploy/images/push-base.sh 20261227           # builds both and pushes nothing: 700 MB of sources the first time
docker login ghcr.io                          # a token with write:packages, for this only
deploy/images/push-base.sh 20261227 --push    # the sources first, then base
```

1. **Test it before `--push`:** `deploy/build-image.sh base my-base` gives the image for this machine's processor, for
   `moat run --image ./my-base`.
2. **The first time, make both packages public** in their settings on GitHub. They are private at first.
3. The script says the digest of `base`.

**What was published is never deleted or replaced**, neither `base` nor its sources. A version of Moat that names a digest
stops working without it, and the sources have to be there as long as the image is. The script takes no tag that is there
already.

### The key

Releases are signed with an SSH key that is used for nothing else and is only on the maintainer's machine, never where
releases are built. Made once, with a passphrase:

```bash
mkdir -p ~/.config/moat
ssh-keygen -t ed25519 -C "Moat releases" -f ~/.config/moat/release-key
echo "releases@moatvm.dev namespaces=\"moat-release\" $(cut -d' ' -f1,2 ~/.config/moat/release-key.pub)" \
  > deploy/release/allowed_signers          # commit it
```

A new key is one more line there. The old line stays, so that old releases can still be checked.

### Testing a bundle

The suites take the programs from `MOAT_LIB_DIR` and `MOAT`. On Linux, after installing the bundle, and with the source
of the same commit:

```bash
MOAT_LIB_DIR=/usr/local/lib/moat MOAT=/usr/local/bin/moat MOAT_STATE_DIR=$HOME/.cache/moat/release-test \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" \
  cargo test -p moatvm --test red_team --locked -- --ignored --test-threads=1
```

`--test session` runs without the runner, as a user in the group `moat`, and needs `MOAT_AS_ROOT="sudo -E"` for the
tests that stop the service: without `-E` root does not know `MOAT_STATE_DIR`. On macOS the paths are those of the
unpacked bundle, and neither suite needs root.

## The crates

All library crates are published, because crates.io takes `moatvm` only if everything it depends on is there as well.
They have the version of the release, and their interfaces may change with every version before 1.0. `moatvm-init` is
not published: it is the program in the VM, and comes with the bundle.
