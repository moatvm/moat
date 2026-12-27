# Policy

The policy says what the agent in a session may reach. It is the `[network]` table of `moat.toml`; the crate
[`moatvm-policy`](../crates/moatvm-policy) reads it. The [resolver](dns.md) and the [proxy](proxy.md) decide by the
same `Policy` value, so that they cannot disagree.

**Status:** implemented.

`moat.toml` has a second table, `[setup]`, with a script that prepares the VM. It is no part of the policy, because it
opens nothing: [setup.md](setup.md). Nor is the third, `[agents]`, with the [versions](setup.md#the-version) of the agents
that Moat installs.

```toml
[network]
mode = "deny"           # deny | ask | allow
presets = ["anthropic", "npm", "github-read"]

[[network.rule]]
host = "api.stripe.com"
methods = ["GET"]
path = "/v1/**"
action = "ask"          # allow | deny | ask

[network.upload]        # how much may be sent, see below
npm = "50 MB"
```

## Order

1. **The user's rules**, in the order of the file. The first one whose host, method and path match decides.
2. **The presets**, all of them together: if one allows the request, it is allowed. If none does, but the host belongs
   to one of them, it is denied, in every mode. So `npm publish` is denied in `ask` mode as well, and is not one more
   question the user might click away.
3. **The mode**, for everything no rule and no preset is about.

So a rule can narrow a preset (`host = "api.github.com"`, `action = "deny"`) as well as widen it. A request that a rule
allows is sent as it is: what the preset for that host [demands](proxy.md#what-a-preset-can-demand) of the body, or puts
into the headers, does not apply to it. With an `allow` rule for `api.anthropic.com`, the agent can have Anthropic's
servers contact any other server. If the session has an API key, that is still the only one that passes there.

`mode` may be left out. The caller then sets the default: `ask` with a terminal, otherwise `deny`
([decision 7](concept.md#decisions)). How the user is asked, and what an answer covers, is in [ask.md](ask.md). If there
is nobody to ask, `ask` means `deny`.

## Fields of a rule

| Field | Meaning |
|---|---|
| `host` | A host name, or `*.` and a host name for every name below it, at any depth but without the name itself. `*` alone and `*.com` are errors: for everything there is `mode`. |
| `methods` | HTTP methods in upper case, from a fixed list (HTTP and WebDAV, without `CONNECT` and `TRACE`, which the proxy never passes on). A misspelled one is an error, because a `deny` rule with it would never match. Left out: all, also methods that are not in the list. |
| `path` | A path in which `*` stands for one segment; `/**` at the end stands for everything below. Upper and lower case differ. Matched against the [decoded path](#paths) without the query. Left out: all. |
| `http` | `true`: an `allow` rule also holds for unencrypted HTTP on port 80. Left out: only for HTTPS. `deny` and `ask` rules always hold for both. |
| `action` | `allow`, `deny` or `ask` |
| `upload` | How much the agent may send because of this rule, to all its hosts together: `"200 MB"`, or `"none"` for no limit. Not for `deny`. Left out: the [default](#upload-limits), which is no limit. |

A policy is about names, never about addresses: `10.0.0.1` as `host` is an error. Host names are compared in lower
case and without the trailing dot, wherever they come from (DNS query, SNI, `Host` header); `HostName` is the only type
that compares them.

An unknown table, field, preset or value is an error, so also `[Network]`. A policy with a typo must not turn into one
that means something else. If another part of Moat gets a table of its own in `moat.toml`, it is added to the known
ones.

## Upload limits

Whatever allows a request can also limit how much may be sent because of it in a session. There is no limit unless the
file sets one: `upload` for a rule, `[network.upload]` for a preset by its name, and `default` there for everything that
has none of its own, except the presets of model APIs. Sizes are a whole number with `kB`, `MB` or `GB`, or `none`. What
counts, and why the limit belongs to the rule and not to the host, is in [ask.md](ask.md#upload-limits).

## Paths

Servers disagree on what `..`, a double slash or an encoded slash means, and a rule has to hold for all of them. So
rules never see the path as it was sent, only a `RequestPath`:

- It is percent-decoded once, `%2F` included, and repeated slashes count as one: a rule for `/private/**` holds for
  `//private/x` and `/private%2Fx` as well.
- A path is refused before any rule is asked if it has a `.` or `..` segment (also encoded, or as `..;x`), a backslash,
  a control character or invalid encoding. So `/public/**` does not allow `/public/../admin`.

What a server does beyond that, such as ignoring upper and lower case or cutting off `;x`, the policy cannot know. An
`allow` rule for what is needed is safer than a `deny` rule for what is not.

## Presets

| Preset | Hosts | Allows |
|---|---|---|
| `anthropic` | `api.anthropic.com` | `POST /v1/messages/**` with a [checked body](proxy.md#what-a-preset-can-demand), `GET` of `/v1/models/**` and `/api/**` (settings of Claude Code) |
| `anthropic:subscription` | `api.anthropic.com`, `platform.claude.com` (where Claude Code exchanges and renews the token) | the same, and on `platform.claude.com` `POST /v1/oauth/token` and `GET /v1/oauth/**` |
| `openai` | `api.openai.com` | `POST /v1/responses`, `/v1/responses/compact` and `/v1/responses/input_tokens` with a [checked body](proxy.md#what-a-preset-can-demand), `GET /v1/models/**` |
| `openai:subscription` | `chatgpt.com`, `auth.openai.com` | [what Codex needs](agents.md#with-a-chatgpt-subscription) to work and to sign in |
| `npm` | `registry.npmjs.org` | `GET` |
| `pypi` | `pypi.org`, `files.pythonhosted.org`, `upload.pypi.org` | `GET` of the index (`/simple/**`, `/pypi/**`) and of the files; nothing on `upload.pypi.org` |
| `cargo` | `index.crates.io`, `static.crates.io`, `crates.io` | `GET` of the index and the crates, and of `/api/v1/crates/**` on `crates.io` (`cargo search`, `cargo info`) |
| `go` | `proxy.golang.org`, `sum.golang.org`, `storage.googleapis.com` | `GET` of modules the mirror [already has](#services-that-pass-something-on) and of checksums; on `storage.googleapis.com` only the mirror's own bucket, where it keeps large files such as toolchains |
| `maven` | `repo.maven.apache.org`, `repo1.maven.org`, `central.sonatype.com`, `ossrh-staging-api.central.sonatype.com` | `GET` of artifacts from the first two; nothing on the others, where they are published |
| `apt` | `deb.debian.org`, `security.debian.org`, `archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com` | `GET`, also over [unencrypted HTTP](#unencrypted-apt) |
| `github-read` | `github.com`, `api.github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `uploads.github.com` | on `github.com` cloning and fetching, releases, archives and raw files; nothing on `uploads.github.com`; on the others `GET` |

Presets hold only for HTTPS (except `apt`), `GET` includes `HEAD`, and a request that reads may not have a body. Cloning
and fetching from GitHub is the exception: Git asks for what it wants with a `POST`, whose body is not checked.
Credentials must be the session's own ([proxy.md](proxy.md#what-a-preset-can-demand)), except with
`anthropic:subscription` and `openai:subscription`.

The presets for package sources, except `npm`, allow no query either, because no package manager needs one. The
exceptions are the search of `crates.io` and the signed URLs of the Go mirror's bucket.

A host where nothing is allowed is in a preset so that uploading there is denied in every mode, like `npm publish`.

What they leave out on purpose: `npm audit` and `npm login` (both send data), the GraphQL API and Git LFS of GitHub
(reading needs `POST` there), and the web pages of `github.com`, whose visits the owner of a repository can see.

Other sources are not in a preset either: PPAs and other archives for `apt`, Gradle's plugin portal, the snapshots of
Maven Central, `test.pypi.org`. Nor are Rust toolchains from `static.rust-lang.org` and Gradle itself
(`services.gradle.org`). A rule for the host allows each of them:

```toml
[[network.rule]]
host = "static.rust-lang.org"
methods = ["GET", "HEAD"]
action = "allow"
```

**`npm` can be on without being in `moat.toml`:** `moat run claude` and `moat run codex` need it when the image does not
have the agent, because Moat [installs it in the VM](setup.md#installing-the-agent) then. `moat run` says so, and nobody
is asked: it could not work otherwise. It is the preset as above, for the whole session. The rules of the file come
first as always, so one that denies it ends the session before it starts.

The presets for a subscription are presets of their own because they give up a countermeasure
([threat-model.md](threat-model.md#limits)); it should be visible in the policy that one is on. The two of a provider
exclude each other. An agent gets the one of its own provider, and those of others in `moat.toml` are left out and their
hosts denied ([agents.md](agents.md#what-moat-knows-about-whom)).

### Services that pass something on

Reading is not harmless everywhere. Two services would pass data on to others, so the proxy changes the requests their
presets allow:

- **`go`: `Disable-Module-Fetch: true`.** For a module or version they do not know, `proxy.golang.org` and
  `sum.golang.org` ask the server in the module's path. A request for `attacker.example/<data>/@v/list` would make
  Google's servers bring the data to the attacker. With the header they answer only with what they have. The price: a
  version that nobody has asked the mirror for yet is "not found". `go` then tries the repository itself, which works
  for GitHub with `github-read`, but the checksum database does not know the version either. Asking for it once outside
  of Moat (`go list -m <module>@<version>`) helps.
- **`pypi`: `User-Agent: moat`, and one spelling for every path.** PyPI [publishes](https://docs.pypi.org/api/bigquery/)
  its download log, with what the client says about itself in this header, such as its name and the version of Python.
  Whatever an agent wrote there could come out in a public table. The log also has the path as it was sent, and
  `/simple//s%69x/` is the same page as `/simple/six/`, so the proxy sends the path the policy has seen, without
  needless slashes and percent-encoding.

A rule of the user's for one of these hosts comes before the preset, and its requests go out as they are.

### Unencrypted apt

The images of Debian and Ubuntu have `http://` URLs in their sources, so `apt` allows both. What comes back is safe,
since apt checks its signature. But networks on the way see which packages are asked for, and whatever else is in the
path. Credentials of the session are never sent without encryption.

## Whose policy it is

Moat reads `moat.toml` before the VM starts, from the user's checkout and never from the VM. But the file is part of the
repository. In one that the user has cloned it is somebody else's, and in the user's own the agent can change it on its
branch, which is merged some day. A policy with `mode = "allow"`, or with a rule for a host of the attacker's, opens the
way out for everything in the VM. A rule for a host of a preset is enough for that, because it
[replaces what the preset checks](#order), so no host in the file has to look strange.

**So the file counts only once the user has agreed to it.** At a terminal, `moat run` shows what it does and asks,
before anything is started:

```
  • moat.toml in this repository has changed. This is what it lets the agent do:

       preset  npm
    +  preset  pypi
    -  deny    everything at api.github.com
    +! allow   everything at api.anthropic.com, without the checks of the preset anthropic
     ! 1 line opens something without the checks of a preset

  ? Use it?
    y  yes
    w  go on without the file
  ❯ n  stop
```

- `+` is new and `-` is gone since the last policy the user has agreed to here. The rules are in the order of the file,
  because the first one that matches decides, and a rule that has moved is marked as well.
- `!` marks what opens a host without the checks of a preset: the mode `allow`, the presets for subscriptions, and rules
  for hosts of a preset. The end of the list says how many there are, and whether its start has left the screen.
- Names of hosts are ASCII, and paths are shown as in a URL, cut in the middle if they are long. So nothing in the file
  can draw something else on the terminal. A file of more than 256 KiB is refused.
- **A yes is for this policy in this repository**, with all its worktrees. A file with other comments is the same policy.
  Moat remembers the last 16 of them, so going back to another branch does not ask again.
- **What opens nothing is not asked about:** a file that has only `deny` rules, upload limits and the modes `deny` and
  `ask`.
- **`w` goes on without the file**, also without what it denies or limits. `moat.toml` stays as it is.
- **What was typed before the question** does not answer it, not even while the list was shown. Nor does what
  is [pasted](run.md#what-moat-says). Everything but `y` and `w` stops.
- **Without a terminal nobody can be asked.** `moat run` then ends with an error that shows the same list, unless the
  user has agreed at a terminal before. `--trust-policy` uses the file without a question, this time only. In CI that
  means: whoever can change `moat.toml` decides what the agent may reach. So do not use it for pull requests of
  strangers.
- **A rule that `p` adds** ([ask.md](ask.md#what-is-asked-and-what-an-answer-covers)) is one the user has just agreed to.
  It needs no further question, if the rest of the file needed none.

The session uses the very text the user has seen; the file is not read a second time. The answers are in `policies/` in
the [state directory](run.md#files-on-the-host), where nothing in a VM gets to. If others can write to that directory,
Moat refuses to run.

It does not help against a yes without reading, and other programs of the user can write there as the user can.

`[output]` in the same file names [files that come back](output.md) besides the commits. It opens nothing, so nobody is
asked about it either.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Rules, presets, paths, and how a policy is shown to the user | nothing | `make test` |
| Which policy a yes is for, with real repositories | Git | `make test` |
| The question of the real `moat run`: at a terminal, in a script, with keys typed ahead | Git | `make test` |
| A repository that brings an open policy ([red-team.md](red-team.md)) | see there | `make test-red-team` |
