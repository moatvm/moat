# Policy proxy

The proxy is the only way out of the VM. It terminates TLS, decides about every request by the [policy](policy.md),
replaces placeholders with the real credentials and opens its own connection to the destination. It answers the attacks
1, 2, 4, 5 and 6 of the [threat model](threat-model.md#attacks-and-countermeasures). The crate is
[`moatvm-proxy`](../crates/moatvm-proxy), a library that runs in the session process and can be used without a VM.

**Status:** implemented as a library, not yet used by a command. Missing until later phases: holding a request in `ask`
mode, byte budgets, pass-through hosts, WebSockets.

## Interface

- `Proxy::new(policy, log, secrets)` makes the proxy and a certificate authority for this session.
- `ca_pem()` is the certificate for the trust store of the VM. The key never leaves the process; it is gone with it.
- `serve(listeners)` runs until it is dropped. The caller binds the listeners, because they belong into the network
  namespace of the VM: on Linux `198.18.0.1`, ports 80 and 443 (where nftables sends everything the guest opens to
  these ports) and 3128 (for `HTTPS_PROXY`). Connections to the outside are made in the namespace of the process.

Every listener takes TLS, HTTP and HTTP for a proxy (`CONNECT` and absolute URLs); the first byte tells them apart.

## The way of a request

1. **TLS.** A connection without SNI, or with a name the policy has nothing for, ends here. After a `CONNECT`, SNI must
   name the same host. Otherwise the proxy makes a certificate for the name. Only HTTP/1.1 is offered.
2. **The host.** SNI, `Host` and the host of an absolute URL must agree, and the port must be 443 (80 without TLS). The
   address the guest connected to is never looked at.
3. **The path.** It is percent-decoded, and repeated slashes count as one. A path with `.` or `..` segments, a
   backslash, control characters or invalid encoding is refused: servers disagree on what these mean, and a rule has to
   hold for all of them. The method must be in upper case.
4. **The policy** allows or denies. Unencrypted HTTP needs a rule with `http = true`. A preset can also set terms for
   credentials and the body ([below](#what-a-preset-can-demand)).
5. **The log.** The decision is recorded before anything is sent. If that fails, the request is refused.
6. **The new request.** Hop-by-hop headers (with `Upgrade`) are removed, and headers that ask a server for another
   method, path or host (`X-HTTP-Method-Override`, `X-Original-URL`, `X-Forwarded-Host`, ...). `Host` and the length of
   the body are written by the proxy, so the destination cannot read the request in another way than the proxy did.
7. **The connection.** The proxy resolves the name itself and connects to a public address of it. Private, loopback,
   link-local, ULA, Tailscale (`100.64.0.0/10`) and reserved ranges are refused, also as IPv4 in IPv6, and so are the
   machine's own public addresses. The name is resolved once per connection, so an answer that changes in between
   (DNS rebinding) makes no difference. The certificate is checked against the certificate authorities of the host.
8. **The response** is streamed to the guest, redirects included: the next request is decided like any other.

A refused request gets a response with the reason in plain words, for the agent to read, and the header `x-moat:
refused`.

## What a preset can demand

- **Only the session's credentials.** `Authorization`, `X-Api-Key` and `Cookie` may hold exactly the placeholder of the
  session for this host, alone or as a bearer token. Anything else is refused, because it would be somebody else's
  account (attack 2). A host the session has a secret for is always treated this way, whatever allowed the request, and
  its `Set-Cookie` headers do not reach the guest. `anthropic:subscription` turns this off: the credentials pass
  through unread.
- **No body**, for presets that only read.
- **A checked body**, for `POST /v1/messages/**` of the Anthropic API. Some fields make Anthropic's servers contact
  another server, which would be a leak the proxy cannot see: sources of type `url`, `mcp_servers` and the web fetch
  tool. The body is read as a whole (at most 32 MB) and refused if it has one of them. It must not be compressed, so
  Claude Code in the VM needs `CLAUDE_CODE_GZIP_REQUEST_BODIES=0`. This holds with a subscription as well.

A `Secret` is a host, a placeholder and a value. Its value is never in an error, a log event or `Debug` output.

## Limits

| Limit | Value |
|---|---|
| Connections of the guest | 512 per listener; more wait |
| Time for the TLS handshake | 30 s |
| Time for the head of a request, and between two requests | 120 s |
| Head of a request | 64 KiB, path and query 8 KiB |
| Bodies that are checked | 32 MB each, 8 at a time, 120 s to arrive |
| Resolving, connecting to one address, TLS with the destination | 10 s, 5 s, 10 s |

Other bodies are streamed and have no limit until there are byte budgets (phase 2).

## Dependencies

hyper for HTTP/1.1 on both sides; rustls with aws-lc-rs for TLS (rustls has deprecated its ring provider); rcgen for the
certificates; rustls-native-certs for the certificate authorities of the host; serde_json to check bodies. There is no
HTTP/2: clients fall back to HTTP/1.1, and it would be a second, much larger parser for hostile input.

## How it is checked

The tests in the crate play the guest against a destination on `127.0.0.1`: another SNI than `Host`, foreign keys,
`npm publish`, a gist, request smuggling, relays through the Messages API, addresses that are not public, a full log.
curl, git, npm and Claude Code were run against it by hand, with local stand-ins for GitHub and the Anthropic API.
The proof from inside a VM comes with the red-team suite.
