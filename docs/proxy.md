# Policy proxy

The proxy is the only way out of the VM. It terminates TLS, decides about every request by the [policy](policy.md),
replaces placeholders with the real credentials and opens its own connection to the destination. It answers the attacks
1, 2, 4, 5 and 6 of the [threat model](threat-model.md#attacks-and-countermeasures). The crate is
[`moatvm-proxy`](../crates/moatvm-proxy), a library that runs in the session process and can be used without a VM.

**Status:** implemented, used by [`moat run`](run.md). Not there yet: pass-through hosts, WebSockets.

## Interface

- `Proxy::new(policy, log, secrets, questions)` makes the proxy and a certificate authority for this session. `questions`
  is where it asks the user ([ask.md](ask.md)): the caller shows what is open and hands in the answers. Without it,
  nobody is asked, and what would be a question is denied.
- `ca_pem()` is the certificate for the trust store of the VM. The key never leaves the process; it is gone with it.
- `serve(listeners)` runs until it is dropped. The caller makes the [listeners](net.md), because they belong into the
  network of the VM, where only the guest may reach them: on Linux `198.18.0.1`, ports 80 and 443 (where nftables
  sends everything the guest opens to these ports) and 3128 (for `HTTPS_PROXY`). Connections to the outside are made
  in the namespace of the process.

Every listener takes TLS, HTTP and HTTP for a proxy (`CONNECT` and absolute URLs); the first byte tells them apart.

## The way of a request

1. **TLS.** A connection without SNI, or with a name the policy has nothing for, ends here. After a `CONNECT`, SNI must
   name the same host. Otherwise the proxy makes a certificate for the name. Only HTTP/1.1 is offered.
2. **The host.** SNI, `Host` and the host of an absolute URL must agree, and the port must be 443 (80 without TLS). The
   address the guest connected to is never looked at.
3. **The path.** It is percent-decoded, and repeated slashes count as one. A path with `.` or `..` segments, a
   backslash, control characters or invalid encoding is refused: servers disagree on what these mean, and a rule has to
   hold for all of them. The method must be in upper case. `TRACE` and `TRACK` are always refused: a server that answers
   them sends the request back, with the real credentials in it.
4. **The policy** allows, denies or has the user [asked](ask.md): then the request waits here. Unencrypted HTTP needs a
   rule with `http = true`, the preset `apt`, or a yes of the user to exactly that. A preset can also set terms for
   credentials, the body and headers ([below](#what-a-preset-can-demand)).
5. **The upload limit**, if there is one for what has allowed the request ([ask.md](ask.md#upload-limits)). Its line,
   its headers and the announced length of its body have to fit. A body without a length counts while it is sent.
6. **The log.** The decision is recorded before anything is sent. If that fails, the request is refused.
7. **The new request.** Hop-by-hop headers (with `Upgrade`) are removed, and headers that ask a server for another
   method, path or host (`X-HTTP-Method-Override`, `X-Original-URL`, `X-Forwarded-Host`, ...). This holds for every
   spelling of a name that some servers take for the same, such as `X_HTTP_Method_Override`: for them whatever is not a
   letter or a digit is one sign. `Host` and the length of the body (or that it comes in chunks) are written by the
   proxy, so the destination cannot read the request in another way than the proxy did.
8. **The connection.** The proxy resolves the name itself and connects to a public address of it. Private, loopback,
   link-local, ULA, Tailscale (`100.64.0.0/10`) and reserved ranges are refused, also as IPv4 in IPv6, and so is
   `168.63.129.16`, the public address behind which a VM at Azure reaches the platform. So are the networks of the
   machine's own interfaces, whatever their addresses: with IPv6, a NAS in the LAN has a public one. For IPv6 that is at
   least the /56 around each address, because a provider gives a site more than the one network an interface shows. The
   name is resolved once per connection, so an answer that changes in between (DNS rebinding) makes no difference. The
   certificate is checked against the certificate authorities of the host.
9. **The response** is streamed to the guest, redirects included: the next request is decided like any other.

A refused request gets a response with the reason in plain words, for the agent to read, and the header `x-moat:
refused`. If a name resolves to an address that is not public, the response says only that; the address is in the log.

## What a preset can demand

- **Only the session's credentials.** The header a secret is for may hold exactly its placeholder, alone or as a bearer
  token. Anything else there is refused, because it would be somebody else's account (attack 2), and so is every other
  header with credentials, also in [another spelling](#the-way-of-a-request): `Authorization`, `Cookie`, and names that
  end in `token`, `key`, `secret`, `password` or `credentials`, such as `PRIVATE-TOKEN` or `X-Goog-Api-Key`.
  `Set-Cookie` headers do not reach the guest, since it could not send the cookie back. A host the session has a secret
  for is always treated this way, whatever allowed the request, and gets nothing over unencrypted HTTP.
  `anthropic:subscription` and `openai:subscription` turn this off: the credentials pass through unread.
- **No body**, for presets that only read.
- **A header with a fixed value**, for services that would pass on what they get: `Disable-Module-Fetch` for Go's module
  mirror and `User-Agent` for PyPI ([why](policy.md#services-that-pass-something-on)). The proxy replaces whatever the
  guest has sent there. For PyPI it also spells the path anew.
- **A checked body**, for `POST /v1/messages/**` of the Anthropic API. Some fields make Anthropic's servers contact
  another server, which would be a leak the proxy cannot see: sources of type `url`, `mcp_servers` and the web fetch
  tool. The body is read as a whole (at most 32 MB) and refused if it has one of them. It must not be compressed: any
  `Content-Encoding` other than `identity`, in any of several headers, is refused. So Claude Code in the VM needs
  `CLAUDE_CODE_GZIP_REQUEST_BODIES=0`. This holds with a subscription as well.
- **The same for the Responses API of OpenAI** (`POST /v1/responses`), but the other way around: there is a list of the
  tools a request may declare, because many of OpenAI's hosted tools contact others
  ([agents.md](agents.md#the-preset-openai)).

A `Secret` is a host, a header, a placeholder and a value. The Anthropic API takes its key in `x-api-key` and in
`authorization`, so it gets one for each. A user makes others with
[`--secret`](agents.md#secrets-for-other-programs). The value is never in an error, a log event or `Debug` output.

What this cannot see: a credential in a header with an unusual name, in the query, the path or the body. And if a host
sends back what it got, for example an echo service, the guest learns the value. Give a session secrets only for hosts
that do not.

## Limits

| Limit | Value |
|---|---|
| Connections of the guest | 512 per listener; more wait |
| Time for the TLS handshake | 30 s |
| Time for the head of a request, and between two requests | 120 s |
| Head of a request | 64 KiB, path and query 8 KiB |
| Buffer for a response the guest does not read, and the head of one | 64 KiB |
| Bodies that are checked | 32 MB each, 120 s to arrive; 8 at a time, from the first byte until the destination has taken the last one |
| The rest of a body after its request has an answer, which is thrown away so that the guest gets to read the answer | 30 s |
| A destination that takes nothing of a request | 60 s, then the connection is closed |
| Resolving, connecting to one address, TLS with the destination | 10 s, 5 s, 10 s |
| Open questions to the user, requests that wait for an answer, how long they do | 16, 128, 90 s |

Other bodies are streamed, up to the [upload limit](ask.md#upload-limits) of what allows them, if it has one.

## Dependencies

hyper for HTTP/1.1 on both sides; rustls with aws-lc-rs for TLS (rustls has deprecated its ring provider); rcgen for the
certificates; rustls-native-certs for the certificate authorities of the host; nix for the networks of the host's
interfaces; serde_json to check bodies. There is no HTTP/2: clients fall back to HTTP/1.1, and it would be a second,
much larger parser for hostile input.

## How it is checked

The tests in the crate play the guest against a destination on `127.0.0.1`: another SNI than `Host`, foreign keys,
`npm publish`, a gist, request smuggling, relays through the Messages API, addresses that are not public, a destination
that reads nothing, a full log, questions with every answer and with none, uploads around the limit. curl, git, npm,
Claude Code and Codex were run against it by hand, with local stand-ins for GitHub and the APIs. The
[red-team suite](red-team.md) attacks it from inside a VM.
