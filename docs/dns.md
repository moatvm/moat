# DNS resolver

The resolver is the only name server the VM can reach. It answers names the [policy](policy.md) allows with the address
of the proxy and everything else with NXDOMAIN. It never asks anyone: there is no upstream, no cache and no socket for
outgoing queries in the crate ([`moatvm-dns`](../crates/moatvm-dns)). That is the countermeasure against attack 3 in the
[threat model](threat-model.md#attacks-and-countermeasures): a name such as `<data>.attacker.tld` ends on the host.

It is a library that runs in the session process. The caller says [where queries arrive](net.md) over UDP and TCP,
because that belongs into the VM's network, while the session process runs outside of it. On Linux these are two
sockets in the VM's namespace, and nftables sends every DNS query of the guest there, whatever server it asks.

## Answers

| Query | Answer |
|---|---|
| `A` or `ANY` of a name the policy allows | the proxy's address (`198.18.0.1`), TTL 60 s |
| Any other type of such a name | no records (NODATA) |
| Any other name, single labels such as `localhost`, everything that is not a host name | NXDOMAIN |
| Not class `IN` | REFUSED |
| Not exactly one question, cut off, a compressed name | FORMERR |
| Not a standard query (update, notify) | NOTIMP |
| A response, or less than a header | nothing |

- **The proxy's address instead of the real one.** Every connection ends at the proxy anyway, and it decides by SNI and
  `Host`. So the resolver has no reason to look up anything, and a guest gains nothing by using another address.
- **No `AAAA`,** because the network of the VM is IPv4 only. **No `HTTPS` records,** because they could point a client
  to HTTP/3 or an encrypted ClientHello.
- **A name counts as allowed** if some request to it could be: a preset covers it, a rule allows it or asks about it, or
  the mode is `ask` or `allow` (then every host name is answered, still without a query to anyone). This only spares
  the agent connections that would fail. The proxy decides about every request again.

## Hostile input

Queries are written by the adversary. The parser is our own, about 60 lines without a dependency: a fixed header and
one name without compression, nothing after the question is looked at. A general DNS library would bring all record
types, and with them far more code that reads bytes from the guest.

| Limit | Value |
|---|---|
| Queries | 200 a second, and as many at once; above that they are dropped (over TCP, the connection is closed) |
| Query size | 4096 bytes |
| TCP connections | 16 at a time, 10 s without a query |

An answer is at most 16 bytes longer than the question, and always fits into UDP.

The resolver never waits to send a UDP answer. A guest that does not answer ARP keeps the send buffer full for seconds;
answers that do not fit are lost, and the guest has to ask again.

## Log

Every query is an event in the [session log](log.md) with its name, type and answer, and so is every message that is
not a valid query, with what is wrong with it. Dropped queries are counted; the number is logged with the next query, or
within a second if there is none, and at the end of the session. If the log cannot be written, the answer is SERVFAIL.

## From Iceway

The template is Iceway's resolver for its hosts. Taken over: the behavior for negative answers and broken queries, the
rate limit, TCP next to UDP. Left out: forwarding, upstream servers, tables per tenant and their reloading, truncated
answers.
