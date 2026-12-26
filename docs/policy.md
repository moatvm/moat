# Policy

The policy says what the agent in a session may reach. It is the `[network]` table of `moat.toml`; the crate
[`moatvm-policy`](../crates/moatvm-policy) reads it. The [resolver](dns.md) and the [proxy](proxy.md) decide by the
same `Policy` value, so that they cannot disagree.

**Status:** implemented.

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

So a rule can narrow a preset (`host = "api.github.com"`, `action = "deny"`) as well as widen it.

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
| `upload` | How much the agent may send because of this rule, to all its hosts together: `"200 MB"`, or `"none"` for no limit. Not for `deny`. Left out: the default. |

A policy is about names, never about addresses: `10.0.0.1` as `host` is an error. Host names are compared in lower
case and without the trailing dot, wherever they come from (DNS query, SNI, `Host` header); `HostName` is the only type
that compares them.

An unknown table, field, preset or value is an error, so also `[Network]`. A policy with a typo must not turn into one
that means something else. If another part of Moat gets a table of its own in `moat.toml`, it is added to the known
ones.

## Upload limits

Whatever allows a request also limits how much may be sent because of it in a session: 10 MB, except for the presets of
model APIs, which have no limit. `[network.upload]` sets others, by the name of the preset, and `default` for everything
that has none of its own. Sizes are a whole number with `kB`, `MB` or `GB`, or `none`. What counts, and why the limit
belongs to the rule and not to the host, is in [ask.md](ask.md#upload-limits).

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
| `npm` | `registry.npmjs.org` | `GET` |
| `github-read` | `github.com`, `api.github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | on `github.com` cloning and fetching, releases, archives and raw files; on the others `GET` |

Presets hold only for HTTPS, `GET` includes `HEAD`, and a request that reads may not have a body. Credentials must be
the session's own ([proxy.md](proxy.md#what-a-preset-can-demand)), except with `anthropic:subscription`.

What they leave out on purpose: `npm audit` and `npm login` (both send data), the GraphQL API and Git LFS of GitHub
(reading needs `POST` there), and the web pages of `github.com`, whose visits the owner of a repository can see.

`anthropic:subscription` is a preset of its own because it gives up a countermeasure
([threat-model.md](threat-model.md#limits)); it should be visible in the policy that it is on. The two Anthropic presets
exclude each other.

## Whose policy it is

Moat reads `moat.toml` before the VM starts, from the user's checkout and never from the VM. But the file is part of the
repository, and the agent can change it on its branch: whoever merges that branch gives the next session the new
policy. Look at changes to `moat.toml` in a review.
