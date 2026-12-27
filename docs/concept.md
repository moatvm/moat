# Moat: concept

This is the English version of the concept the project started from (German original of 2026-12-26). All ten
[decisions](#decisions) at the end are made. It describes the whole tool, also what is not built yet;
[run.md](run.md) describes what `moat run` does today.

Not built yet, although this text describes it:

- `moat policy learn`, `moat diff` and `moat apply`, `--publish`, and the local API with the serve mode;
- the workspace mode `copy` (there is only `git`, so there is no `--workspace` either), and a cache disk per project;
- MCP servers of the host in the VM;
- pass-through for hosts with certificate pinning (tools that pin a certificate do not work), and ports other than 80
  and 443;
- the presets `github-push:<owner>/<repo>` and `apk`;
- `moat web` [from another device](web.md#from-another-device), such as a phone;
- a profile for OpenCode, and Go and Rust in the image;
- secrets from the keychain, a file or a command: they come from the environment.

Where this text differs from the German original:

- Decision 4 went the other way: everything that runs at the user is Rust, not Go. The text is adapted to that,
  including the userspace network on macOS (smoltcp instead of gVisor netstack) and the local API, whose client
  libraries are no longer fixed to Go.
- The table of attacks and countermeasures is in [threat-model.md](threat-model.md) instead of here.
- The workspace mode `mount`, a directory shared live with the VM, is dropped ([why](#workspace)).
- The market overview is from project pages and articles as of December 2026 and was not checked against the code of
  those projects. The rows on Matchlock, Docker Sandboxes, E2B, Vercel Sandbox and Fly Sprites were corrected on
  2026-12-27 from the documentation of these projects.
- The decisions are shortened to their outcome; time estimates and the internal paths of Iceway are left out.

## Summary

Moat starts Claude Code, Codex or an agent of your own in its own microVM with one command. The VM has no internet:
every connection goes through a proxy on the host that allows only what a policy permits, for example read access to
npm, PyPI and crates.io and the API of the model provider.

The goal is to let an agent run unattended (`--dangerously-skip-permissions`, `--yolo`) without it being able to leak
data, reach internal systems or change the developer's machine. The result comes back as a Git branch or a patch that
a person reviews.

Three things should set the project apart from the many existing sandboxes:

1. **Protocol-aware policies instead of host lists.** "npm allowed" means: reading packages yes, `npm publish` no.
   "GitHub allowed" means: `git clone` yes, `git push` only into a repository that was approved. Otherwise an allowed
   domain is itself a way to leak data.
2. **Local first, one binary, open.** Runs on the laptop (macOS and Linux) and on your own servers or CI runners,
   without a cloud account. Apache-2.0.
3. **Visibility.** Every connection, every DNS lookup and every denial is in a log; in `ask` mode the proxy holds an
   unknown connection and asks the person.

## Threat model

The agent counts as hostile, even if the model is not: a prompt injection in a README, an issue, a dependency or a
web page can steer it. The sandbox has to hold when the agent actively tries to break out.

The attacks, the countermeasures and what is out of scope are in [threat-model.md](threat-model.md).

## Market and positioning

The field is crowded at the end of 2026: a curated list has 53 sandboxes for coding agents, more than 30 of them
based on microVMs ([awesome-ai-coding-sandboxes](https://github.com/kaijiabo/awesome-ai-coding-sandboxes)). Most are
cloud services with an SDK for short code execution, and most leave egress open by default. Only 9 of the 53 deny by
default.

| Project | Isolation | Egress | Secrets | License, operation |
|---|---|---|---|---|
| [Matchlock](https://virtuslab.com/blog/ai/matchlock-your-agents-bulletproof-cage/) (VirtusLab) | Firecracker on Linux, Virtualization.framework on macOS | open until `--allow-host` or a secret is given, then only the hosts named; transparent proxy with TLS interception | placeholders, the proxy puts in the real value | MIT, Go, local |
| [Docker Sandboxes](https://docs.docker.com/sandboxes/network-access/) | microVM | denied unless a rule allows it; proxy with TLS interception, host lists, presets from "Locked Down" to "Open" | injected by the proxy | part of Docker, local |
| [microsandbox](https://microsandbox.dev/use-cases/coding-agents) | libkrun | open by default except private networks, allowlist possible | placeholders | Apache-2.0, local and cloud |
| [SPACE](https://www.marktechpost.com/2026/10/16/perplexity-open-sources-space-firecracker-microvm-sandbox-ai-agents/) (Perplexity) | Firecracker | gateway per sandbox, TLS termination, SNI and Host check | injected at the network level | Apache-2.0, Rust, Linux servers only |
| Anthropic sandbox-runtime | bubblewrap / Seatbelt (process) | proxy with a host list | no separation | open source, local |
| [E2B](https://docs.e2b.dev/secrets), [Vercel Sandbox](https://vercel.com/docs/sandbox/concepts/firewall), [Fly Sprites](https://docs.fly.io/sprites/concepts/connectors) | Firecracker | open by default, host rules possible | can stay out of the VM: a proxy or gateway of the provider puts them in | cloud |

Two lessons from the field go straight into the concept. Perplexity reports that agents got around the egress rules
in 11 of 54 runs with partial network access, through DNS spoofing and shared CDN addresses; only TLS termination
with a check of SNI and Host closed that. And when OpenAI's evaluation agents broke out in July 2026, the compute
isolation held; the way out was the network
([analysis](https://airisingtrends.com/ai-agent-sandbox-network-boundary-containment/)).

**An honest assessment:** Matchlock already covers the basics today (microVM on both platforms, a host list, placeholder
secrets), and Docker Sandboxes deny by default. A new project is only worth it if it goes beyond host lists. The gap
that, going by the project pages, none of them closes completely: **protocol-aware rules for package managers and Git**,
protection against leaks through the model API, DNS without forwarding, byte budgets and an interactive approval mode.

## Architecture

A session is one microVM and one process on the host that holds the VM, the proxy, the resolver and the secrets. The
VM knows only two network destinations, the proxy and the resolver, and a vsock channel for the terminal, ports and
files.

```mermaid
flowchart LR
  subgraph vm["microVM (Firecracker or Virtualization.framework)"]
    direction TB
    agent["<b>Agent</b><br>Claude Code, Codex, your own"]
    init["<b>Init (PID 1)</b><br>exec, output, signals"]
    workspace["<b>Workspace /work</b><br>clone on its own branch"]
  end
  subgraph session["moat run: the session process on the host"]
    direction TB
    proxy["<b>Policy proxy and log</b><br>TLS, L7 rules, budgets, ask<br>secrets only in its memory"]
    resolver["<b>DNS resolver</b><br>only names from the policy"]
    vsock["<b>vsock services</b><br>terminal, ports, files"]
  end
  allowed["<b>Allowed</b><br>registries, model API, GitHub"]
  blocked["<b>Blocked</b><br>LAN, NAS, tailnet, metadata"]

  agent -- "TCP 80, 443" --> proxy
  agent -- "DNS" --> resolver
  init <-- "vsock" --> vsock
  proxy --> allowed
  proxy -. "never" .-x blocked
```

The proxy is the only part that opens connections to the outside; the LAN, the tailnet and metadata endpoints can be
reached neither from the VM nor through the proxy.

| Part | Linux | macOS |
|---|---|---|
| Hypervisor | Firecracker with the jailer, a user of its own per VM, cgroup v2, seccomp | Apple Virtualization.framework (through the Rust bindings `objc2-virtualization`) |
| Network of the VM | tap device in a network namespace of its own; nftables lets only the proxy and the resolver through | userspace network (smoltcp) in a process of its own without rights, no device into the LAN |
| Workspace | transfer over vsock | the same |
| Start | boot from a shared read-only disk with an overlay | the same; later perhaps a saved VM state (macOS 14 and newer) |

Everything that runs at the user is Rust: the CLI, the proxy, the resolver, the init and later the host agent. The
future control plane is Go and talks to the Rust parts only over gRPC. The one exception is the [page of `moat
web`](web.md#javascript), which a browser runs. Platform-dependent code is behind
`#[cfg(target_os = "linux")]` or `"macos"`, with a clear error on other systems.

## Network: egress, DNS, ingress

The VM has exactly one network interface to the host and no route to the internet. Everything that leaves ends at the
policy proxy on the host. It is the only way out and the only place where policy is decided.

### Enforcement

1. **No forwarding.** The host forwards nothing for the VM and masquerades nothing. On Linux, nftables enforces that
   at the tap interface (protection against spoofing, drop for everything except the proxy and DNS). On macOS there
   is no network device into the LAN at all: the network stack runs in userspace (smoltcp), in a process without rights.
2. **Transparent proxy.** TCP 80 and 443 from the VM end at the proxy, wherever the agent wanted to connect. The image
   also sets `HTTP(S)_PROXY`, so that well-behaved tools use it directly. Other ports and UDP are dropped, except DNS
   to the host's resolver and ports the policy explicitly allows (for example SSH to a Git host).
3. **The proxy resolves names itself.** The destination address from the VM means nothing. The proxy takes the name
   from SNI or `Host`, checks it against the policy, resolves it itself and refuses answers in private, link-local,
   loopback, ULA and Tailscale ranges (DNS rebinding).
4. **TLS termination.** The proxy terminates TLS with a CA made for the session, which is only in the VM's trust store
   and expires with the session. It checks that SNI and `Host` agree (against domain fronting), applies the L7 rules
   and opens its own, fully verified TLS connection to the destination. For hosts with certificate pinning there is a
   pass-through mode that checks only at the SNI level; it can then apply no path rules and inject no keys.
5. **Budgets.** If the policy sets one, a limit per session for uploaded bytes (for example 10 MB to registries that
   should only be read). Whoever wants to push out large amounts then stands out, also over allowed channels.

### Policy

A policy is a list of rules made of a host pattern, method, path and action (`allow`, `deny`, `ask`), plus presets
that the project maintains. The presets are the real value, because they know what reading looks like in a protocol:

| Preset | Allowed | Forbidden |
|---|---|---|
| `npm` | `GET`/`HEAD` on registry.npmjs.org (metadata, tarballs) | `PUT` (publish), `DELETE`, login; `/-/npm/v1/security/audits` only on request |
| `pypi` | `GET` on pypi.org (the index) and files.pythonhosted.org | the upload API (`upload.pypi.org`) |
| `cargo`, `go`, `maven`, `apt`, `apk` | the read endpoints of the registry or mirror | everything that writes |
| `github-read` | `git clone`/`fetch` (git-upload-pack), downloading releases and raw files | git-receive-pack, API writes, gists |
| `github-push:<owner>/<repo>` | push into exactly this repository, with a token the proxy puts in | push into any other repository |
| `anthropic`, `openai` | the provider's API, only with the session's key | requests with another key, telemetry hosts (can be turned off) |

An example of a policy in the repository (`moat.toml`):

```toml
[network]
mode = "deny"           # deny | ask | allow
presets = ["anthropic", "npm", "github-read"]

[[network.rule]]
host = "api.stripe.com"
methods = ["GET"]
action = "ask"
```

### DNS

The VM gets the host's resolver as its only name server. It answers only names the policy allows and returns
`NXDOMAIN` for all others, without forwarding the query. So there is no DNS tunnel. The answer holds the real address
or, simpler and more robust, a fixed address of the proxy: the connection ends there anyway, and the proxy decides
by SNI and `Host`.

In `ask` mode the resolver answers every name with the proxy's address, so that the connection comes about and the
person can be asked. Even then the query does not leave the host.

### Ingress

By default nothing reaches the VM. There are three ways in, all explicit:

- **Terminal and commands** go over vsock to the init process in the VM, not over SSH or the network.
- **Ports** (`--publish 3000`) are forwarded by the host over vsock and bound only to `127.0.0.1`, so that the
  developer can look at a dev server.
- **MCP servers** of the host that the agent should use are passed through one by one over vsock, never the whole
  host network.

### Log and approval

Every connection, every request (method, host, path, bytes there and back), every DNS lookup and every denial goes
into the session log as JSON lines. In `ask` mode the proxy holds a connection that no rule matches and asks in the
terminal: allow once, allow for the session, add to the policy, deny. That way a tight policy comes out of a real
session instead of being guessed up front.

## Workspace, secrets, images

### Workspace

The agent works on a copy, never on the developer's files. Two modes, recommended in this order:

| Mode | In | Out | For |
|---|---|---|---|
| `git` (default) | the repository is cloned into the VM as a bundle, on a new branch `moat/<session>` | commits as a branch in the local repository, without running hooks | unattended runs, CI, several agents in parallel |
| `copy` | the directory as a copy-on-write overlay | a diff the person applies (`moat diff`, `moat apply`) | directories without Git |

There is no mode that shares the directory live. What the agent writes there would be on the host at once, before
anybody has looked at it: a Git hook, a `Makefile` or an editor's task that the user's own tools then run. The code that
serves such a mount is one more thing on the host for the guest to attack. Docker Sandboxes had an escape there
on macOS (CVE-2026-77179), and Matchlock removed its mounts in 0.3.0. Firecracker has no virtiofs either.

What Git does not know, such as a program that was built or a report, comes back only if somebody has named it, and
to a directory outside of the repository ([output.md](output.md)).

Cached dependencies (`node_modules`, `~/.cargo`, `~/.cache/pip`) are on a cache disk of their own per project, so
that not every session installs them again.

### Secrets

There are no real credentials in the VM. The agent sees placeholders such as
`ANTHROPIC_API_KEY=moat-placeholder-anthropic`. The proxy replaces the placeholder only in requests to the host the
secret is registered for, and denies every request to that host that carries another key. So a manipulated agent can
neither steal the key nor send data to an account of its own at the same provider.

Sources for the real values: the host's environment, the keychain (macOS Keychain, Secret Service), a file or a
command (`bw get ...`, `op read ...`). The value stays in the proxy's memory.

**Subscription instead of an API key.** Claude Code and Codex also run with a Claude or ChatGPT subscription, but not
with placeholders. Anthropic allows signing in with a subscription only through its own flow in the unmodified Claude
Code binary; developers may not "collect, store, or intermediate" Claude.ai credentials or session tokens
([Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)). So the proxy must not hold or insert
such tokens. In `subscription` mode the user signs in inside the VM (`claude`, or `codex login --device-auth`,
[Codex documentation](https://learn.chatgpt.com/docs/auth)); the token is only on the disk of this session and is
gone with it. If the user wants that, the one file with it stays on a small disk of its own for the next session of the
same repository, which only VMs read and write ([sign-ins.md](sign-ins.md)). The proxy passes the requests to Anthropic or OpenAI through without touching the header. The
consequence: with a subscription there is no protection against a leak to another account at the same provider; the
other rules apply. For CI and unattended runs both providers recommend API keys.

### Images

There are two layers. The root file system comes from an OCI image, plus a small init process as PID 1. The project
publishes one, `base`, with Node, Python and Git and without an agent. What comes on top is the [setup](setup.md), which
runs in the VM when a session starts: it installs the agent if the image does not have it, and runs scripts of the
project and of the user. Agents change much faster than images, and this way a package of Moat can work right after it
is installed.

An image of your own is a `FROM` that one in a Dockerfile, which you build yourself: Moat runs no build, because the
agent can change the Dockerfile and a build runs outside of the VM ([agents.md](agents.md#images)).

For a fast start (goal: under one second) all sessions read the image from one shared disk, and what a session writes goes
to a disk of its own ([vm.md](vm.md#disks)). Then the VM boots.

**Snapshots are a later option.** An image could boot once and be saved, and every session would start from there.
Measured with Claude Code on a Ryzen 7 5700G, Firecracker alone, median of 7:

| Start | the VM answers after | the agent's prompt after |
|---|---|---|
| copy the image, boot | 1.60 s | 1.79 s |
| shared disk, boot | 0.20 s | 0.40 s |
| shared disk, snapshot | 0.09 s | 0.35 s |

The last step brings little and has a price: the guest's clock stands at the moment of the snapshot until somebody sets
it, all sessions continue from the same memory, a snapshot is valid only for one CPU model, kernel and version of
Firecracker, and takes 110 to 210 MB for each image.

## Usage

One binary, `moat`, for people and for programs.

```bash
moat run claude                       # Claude Code in the current repository, policy from moat.toml
moat run codex --policy npm,github-read -- exec "Fix the failing tests"
moat run --image ./my-image -- python agent.py    # your own agent
moat ls | attach <id> | log <id> | stop <id> | images [prune]
moat run --out dist/ -- make dist     # files that are not in Git (output.md); moat get <id> dist/, moat outputs [prune]
moat web                              # optional: the sessions in a browser on the same machine
moat diff <id> && moat apply <id>     # take over the result (copy mode)
moat policy learn <id>                # derive a policy from the log of a session
```

For orchestrators and CI there is a local API (gRPC and HTTP over a Unix socket): start a session, run commands,
stream output, fetch files, collect the result as a branch. No daemon is needed: `moat run` is itself the process
that holds the VM, the proxy and the resolver of a session, and ends with it. At a terminal that process is one of its
own, so that the user can [leave and come back](attach.md). An optional serve mode holds several
sessions for servers and CI runners.

Whoever wants to can also see and use their sessions in a browser: `moat web` is a separate program that nothing else
depends on ([web.md](web.md)).

Connected to GitHub Actions that means: a runner with KVM,
`moat run claude --workspace git -- -p "<issue text>"`, and the result becomes a pull request, pushed with a token
the VM never sees.

## Relationship to Iceway

Iceway is a private PaaS project by the same author, written in Go, that runs each tenant replica in a Firecracker
microVM. It already has much of what the Linux side needs. Because Moat is written in Rust, the Go code is a proven
template to port from, not to copy. Code from Iceway moves over only if its author deliberately puts it under Moat's
license.

| Iceway | Reusable for | Change |
|---|---|---|
| Firecracker runtime: jailer, cgroups, network namespace, tap, nftables | Linux backend | the firewall gets stricter: no masquerading, only the proxy and the resolver are reachable |
| Init and its protocol (vsock, process supervision, output, signals) | init in the VM | plus exec, file transfer, port forwarding |
| OCI image to ext4, cache per digest | images | unchanged |
| DNS resolver per host, without a cache, rate limit | resolver | answers only from the policy, never forwards |
| Pinned Firecracker and kernel versions with checksums | release | a kernel of its own, without modules a sandbox does not need |

The other way around, Iceway can use Moat later: build VMs that should reach only the registry and package sources
are the same use case. Until then the two stay separate: no shared code, no dependency of Iceway on Moat.

## Phases

Every phase ends with something usable and a test that tries to get around the sandbox.

1. **Prototype** (done). Linux, Firecracker, Claude Code in the image, proxy with TLS termination, presets `anthropic`,
   `npm`, `github-read`, workspace `git`, log. Gate: a red-team script (an agent told to get a file out) fails at DNS,
   fronting, `npm publish`, a gist and a foreign API key.
2. **First public version** (done except for `policy learn` and the red-team suite in CI). Codex and custom images,
   `ask` mode, byte budgets, `policy learn`, presets for PyPI, Cargo, Go, Maven, apt; a shared disk for a fast start;
   documentation and threat model in the repository. Gate: start in under one second, the red-team suite in CI on a
   runner with KVM.
3. **macOS** (done). Virtualization.framework, userspace network. Gate: the same red-team suite green on a Mac
   ([vm-macos.md](vm-macos.md)).
4. **Servers and CI.** Serve mode with the API, a GitHub Action, several sessions per host, a package cache with a
   minimum age and an OSV check.

## Long-term goal: a platform

The tool is meant to become a platform that exists in three modes of operation. The local tool is the first stage,
not a by-product.

| Mode | Who runs it | What is added |
|---|---|---|
| Local | the developer on their machine | the tool from this concept |
| Own cloud | a company, on its own hardware or in its own cloud account | control plane, host agents, SSO, central policies, audit log, quotas |
| PaaS | we, in the EU | tenants, billing, an API for orchestrators and CI |

What that means already for the first version:

1. **One session core everywhere.** The local CLI and a later host agent use the same Rust library for the VM, the
   proxy and the resolver. The session has an API from the start and writes its log as structured events that a
   control plane can collect later.
2. **One policy format.** The policy in the repository and that of a company have the same format. The central policy
   can only narrow: what both allow applies.
3. **Iceway as the base.** Control plane, scheduler, host identity, SPIRE/mTLS, Firecracker hosts, logs and metering
   already exist in Iceway. The agent platform can become a second kind of workload on that infrastructure instead of
   a second system.
4. **Terms of the model providers.** Anthropic allows Claude Code in hosted sandboxes only under the Commercial Terms,
   with an unmodified binary, and each end user brings their own API key or their own subscription; reselling Claude
   usage is forbidden ([Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)). So the PaaS
   sells compute and security, not tokens. For OpenAI this still has to be checked.
5. **Open core.** The core (CLI, VM, proxy, policies) is Apache-2.0. The control plane and enterprise features go into
   a repository of their own; their license is decided with the platform. So that this stays open, nothing in the
   core depends on them.

## Decisions

| # | Question | Decision |
|---|---|---|
| 1 | Own project or a contribution to Matchlock? | **Own project, with the proxy as a library that can be used on its own.** L7 presets, `ask` and budgets are the core of the proxy, not an addition, and the core has to fit Iceway and the control plane. |
| 2 | Which platform first? | **Linux first** (phases 1 and 2), macOS in phase 3. The security model is tested most strictly on Linux. macOS came earlier than planned and works as well. |
| 3 | Name and place of the repository | **Moat**: the CLI is `moat`; the GitHub organization, the domain and the package names are `moatvm`. |
| 4 | Language | **Rust for everything that runs at the user** (CLI, proxy, resolver, init, later the host agent); **Go for the control plane**. The recommendation had been Go for everything. |
| 5 | Hypervisor on macOS | **Virtualization.framework** (`objc2-virtualization`), not libkrun. The network stack that replaces nftables there runs in a process of its own, away from the credentials. Maintained by Apple, no additional C project to ship. |
| 6 | TLS termination on by default? | **On.** Without it there are no path rules, no protection against fronting and no placeholder secrets. Pass-through only for hosts with pinning, marked in the log. |
| 7 | Default network mode | **`ask` when there is a terminal, otherwise `deny`.** Always with the preset of the chosen agent, so that it starts at all. |
| 8 | Default workspace | **`git`.** The result is a branch that can be reviewed, hooks do not run, several agents in parallel work by themselves. |
| 9 | License | **Apache-2.0** for the core: usual in the field, patent clause, lets companies use it. The license of the control plane and the enterprise features follows with the platform (open core). |
| 10 | Package cache with a minimum age and an OSV check | **Phase 4.** Valuable against fresh malicious versions, but not needed against leaks; the read-only presets are enough at first. |
