# Session log

Every connection, every DNS lookup and every denial of a session goes into one log, as JSON lines: one object per line,
with `time` (UTC, RFC 3339) and `event`. The crate [`moatvm-log`](../crates/moatvm-log) defines the events and writes
them; every part of the session shares one `Log`.

| `event` | Fields |
|---|---|
| `session` | always the first: `name` of the session, digest of the `image`, `base` (the commit the agent starts from), and the policy: `mode`, `presets`, the number of `rules` |
| `end` | `exit`: the agent's exit code, as the guest says, or null; `branch` and `commit`: the [result](run.md#workspace), null if there is nothing new |
| `dns` | `name`, `type`, `answer`: `proxy` (the proxy's address), `empty` (no record of this type), `denied` (NXDOMAIN), `refused` |
| `dns_invalid` | `reason`: what is wrong with a message to the resolver that is not a valid query. It was answered with an error (FORMERR, NOTIMP) or not at all |
| `dns_dropped` | `queries`: how many were dropped because the guest asked too fast |
| `packet` | `reason`: `denied` (somewhere the guest may not go, or too many connections) or `spoofed` (a forged source address), `protocol` (the IP protocol number), `destination`, `port` (TCP and UDP only). The [firewall](vm.md#denials) reports at most 20 per second |
| `firewall` | `denied`, `spoofed`: how many packets the firewall stopped in the whole session, without IPv6 |
| `connection_denied` | `host` (or null), `reason`: the [proxy](proxy.md) closed a connection before there was a request on it, for example TLS for a host the policy does not allow |
| `request` | `id`, `method`, `scheme`, `host`, `path` (decoded, without the query), `decision`: `allow` or `deny`, `reason`: the rule, the preset, the mode or the check that decided. `host` and `path` are null if the request named none that is valid |
| `question` | `id`, `asks`: `read`, `send` or `upload`, `host` ([ask.md](ask.md)). Written when the question comes up; the request that raised it follows once it is decided |
| `answer` | `id` of the question, `answer`: what the user said, `session`, `once`, `policy`, `deny` or `never` |
| `response` | `id` of the request, `status` (null without a response), `sent` and `received`: bytes of the bodies, `error` if it failed |

A `request` is written before anything is sent, a `response` when it has ended. A `CONNECT` appears only if it is
denied: what matters is the requests inside.

## Rules

- **The log fails closed.** What lets something through records it first; if that fails, it refuses. The log has a
  maximum size, and after the first error it stays failed. So an agent cannot act unseen by filling the disk.
- **No credentials.** No header, query string or body goes into an event.
- **Values from the guest** are bounded in size by whoever records them. The log is printable ASCII: everything else is
  escaped (`\u001b`, `\u009b`, `\u202e`), so a value can neither start a line of its own nor change what a terminal
  shows. Names in `dns` events have everything but printable ASCII escaped as in a zone file (`\032`).
- New fields and events can come at any time; whoever reads the log ignores what it does not know.
