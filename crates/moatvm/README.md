# moatvm

The command line of [Moat](https://github.com/moatvm/moat), which runs coding agents (Claude Code, Codex or your own) in
a microVM with egress and ingress you control. The program is called `moat`.

**`cargo install moatvm` alone is not enough.** A session also needs a guest kernel, an init, `mke2fs`, an image and, on
Linux, Firecracker and a small service. All of that is in the
[releases on GitHub](https://github.com/moatvm/moat/releases), together with `moat` itself:
[how to install one](https://github.com/moatvm/moat/blob/main/docs/release.md#installing-a-release).

The other crates called `moatvm-…` are the parts that this one joins. Of these, `moatvm-proxy` (the policy proxy),
`moatvm-policy` and `moatvm-dns` are of use without a VM. Their interfaces still change with every version.
