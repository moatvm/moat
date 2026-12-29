# Questions and upload limits

A policy that is too tight stops the agent, and one that is too wide lets data out. Two things help with that:

- **Questions:** in `ask` mode the proxy holds a request that no rule and no preset is about, and the user decides.
- **Upload limits:** whatever is allowed may send only so much in a session, if the user wants that. An allowed
  destination is still a channel, and this makes it a narrow one.

Both are decided in the [proxy](proxy.md) (`ask.rs` and `limit.rs` in [`moatvm-proxy`](../crates/moatvm-proxy)); the
session shows the questions in [Moat's menu](attach.md).

## What the user sees

When there is a question, the terminal rings and its title says `Moat has a question: Ctrl-Q`. **Nothing opens by
itself.** Ctrl-Q opens the menu, and with a question it looks like this:

```
  Moat  session 3f9a2c  ↑ ↓ and Enter, or a key

  May the agent read from docs.rs?  (1 of 2)

  GET https://docs.rs/serde/latest/serde/

    y  yes, for this session: read everything there
    o  yes, but only this request
    p  yes, and add a rule to moat.toml
    n  no, not in this session
    x  no, and ask nothing more in this session

    d       leave: the agent goes on (back with moat attach 3f9a2c)
    s       stop the agent and fetch its work
    Ctrl-Q  send Ctrl-Q to the agent
  ❯ Esc     back to the agent
```

After an answer comes the next question, or the agent again. The arrows and Enter do the same as the keys. The selection
starts at Esc, also for the next question, so Enter is an answer only if the user has gone to one. Esc leaves a question
open. `moat ls` shows how many there are, so a user who has left the session finds them with `moat attach`.

## What is asked, and what an answer covers

A question is about one **destination**: the host, whether it is encrypted, and whether the agent wants to **read** or to
**send**. Reading is `GET` or `HEAD` without a body, everything else is sending. So a yes to reading the documentation of a
library is not a yes to a form on the same host. A yes to sending includes reading, and a no to reading includes sending.

| Answer | Holds for |
|---|---|
| `y` | this destination, until the session ends |
| `o` | the one request that is shown. Others to the same destination are the next question |
| `p` | as `y`, and a rule for it is added to `moat.toml` in the user's checkout |
| `n` | this destination, until the session ends |
| `x` | everything that would be asked about from now on, and everything that is open |

What a preset or a `deny` rule refuses is never asked about ([policy.md](policy.md#order)): `npm publish` is not one more
question that somebody might click away. A rule with `action = "ask"` asks in every mode; its answer holds for that rule
and that host, and there is no `p`, because the rule already says what the user wants. There is none for a destination
that is not encrypted either: a rule with `http = true` holds for the encrypted one as well, and nobody asked about that.

**`p` writes to a file of the user's.** Moat appends a `[[network.rule]]` with the host, `GET` and `HEAD` if it was
about reading. It does so only if the file is still a policy that Moat understands and is the same one plus this rule
afterwards. The host is the only thing in it that comes from the agent, and it is a valid host name. If it does not
work, the answer counts as `y`, and Moat says at the end of the session what was not written. The change is not
committed: it shows up in `git diff`. The next session [does not ask](policy.md#whose-policy-it-is) about the new file
because of this rule.

## While nobody answers

The request waits, at most 90 seconds from when the question came up. Most tools and agents give up a little later, and
this way they get told why. The question stays open: the answer then holds for the next try, and until then further
requests to that destination are refused at once. So an agent that runs alone overnight loses 90 seconds per destination,
not per request.

Without a terminal (`moat run claude -- -p … | jq`, a CI job) nobody can be asked. Then the default mode is `deny`, and
what the policy says `ask` to is denied.

## Against a hostile agent

The agent draws the screen the user looks at, and it chooses what is asked.

| Attack | Countermeasure |
|---|---|
| Draw a question that looks like Moat's | An answer counts only behind the Moat key, which the agent never gets. In a drawn menu `y` is a key for the agent and allows nothing |
| Bring up a question just when the user types | Questions do not open by themselves. In the menu, a key counts as an answer only after the question has been on the screen for half a second, also if it has just changed or if the terminal was too small for it until now. For a yes the time starts when the [terminal says](#what-the-terminal-says) that it has got that far. Enter is only another way to press the key that is selected, and a yes that was selected is not any more when the request changes. Only a no counts whatever request is shown, so that the agent cannot prevent it by changing that all the time |
| Swap the request between looking and answering | An answer names the question and the request it was shown with; `o` is good for that request only |
| Hide what is asked | The host is shown whole. The URL is shown as it was sent, in printable ASCII, as long as there is room for it, with the number of characters that are missing. It cannot push the question out of the terminal, and a terminal that is too small for the question, with the host and the start of the path in the URL, takes no yes |
| Overwhelm the user with questions | One question per destination, 16 open at a time and 128 requests that wait; more is refused. `x` ends it. Changes reach the terminal five times a second at most |
| Have the terminal press the key | A terminal answers questions of the agent as if somebody typed, and some answers end in `y`. In the menu Moat takes every sequence apart to its end, however late and in whatever pieces it comes, and nothing in one is a key |
| Hide the hint | While a question is open, the title is Moat's; the agent's comes back afterwards. A faked hint only leads to a menu without a question |
| Use the question itself as a channel | While it is open nothing has left: no DNS query, no connection |

The user can still be talked into a yes. That one is theirs to judge ([threat-model.md](threat-model.md#limits)). An
upload limit bounds what it costs, for whoever sets one.

### What the terminal says

On a slow connection, or after a lot of output, the terminal shows the menu long after Moat has written it. So Moat asks
the terminal where its cursor is, right after the question. Terminals answer in order: with the answer the question is on
the screen, and the half second begins. The agent can ask the same and cause any number of answers, so Moat puts the
cursor at four random places in a row and waits for these four. The agent does not get the answers to Moat.

**A terminal that does not answer takes no yes**, and Moat says so when somebody tries. The question to it is `CSI 6 n`,
as old as the VT100. A no counts in any case. The other ways are `moat attach` in another terminal, `moat web`,
and a rule in `moat.toml`.

## Upload limits

**There is no limit unless `moat.toml` sets one.** What is too much depends on the project, and a limit that stops the
agent in the middle of its work for no good reason would only be in the way. Whoever wants one writes:

```toml
[network.upload]
default = "10 MB"       # everything without a limit of its own, except the APIs of models
npm = "50 MB"           # a preset, by its name

[[network.rule]]
host = "uploads.example.com"
action = "allow"
upload = "200 MB"       # a rule. This works without the table above as well
```

Sizes are a whole number with `kB`, `MB` or `GB` (powers of ten), or `none`. For comparison: installing a thousand npm
packages sends less than 1 MB. The `default` is not for the presets of model APIs (`anthropic`, `openai`, and both with
`:subscription`): a long session sends its whole context again and again, some hundred MB. They have a limit only if one
is set by their name.

What counts is everything in a request that the destination gets to see: the request line, the headers and the body. A
preset that only reads allows no body, but a path or a header carries data just as well.

**A limit belongs to what has allowed the request, not to a host.** Otherwise a rule for `*.example.com` would have a new
one for every name the agent comes up with. So a rule has one limit for all its hosts, a preset has one, the mode `allow`
has one, and every destination the user has said yes to has one for the host.

A request whose length is known counts before it is sent, as a whole, and is refused if it does not fit. A body that comes
in chunks is cut off where the limit is. What was counted stays counted, also if the request fails.

The limit for one of the two presets of a provider holds for the other one as well, if that has none: which of them a
session has depends on how the user pays.

In `ask` mode, a request that does not fit is a question as well: a yes allows this request and the same amount once
more, a no is final. In the other modes it is refused, and the response says which limit it was.

What the limits do not do: slow a leak below them down, or see how much a destination learns from *which* of its
pages are read.

## In the log

`question` and `answer` events ([log.md](log.md)) say what was asked and what the user said. The `request` that follows names the
answer as its reason. As everywhere, an answer that cannot be logged allows nothing.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| What an answer covers, limits, waiting and giving up, too many questions; requests against a destination that counts what arrives | nothing | `make test` |
| The menu on a pseudo-terminal: a question, every answer, a drawn copy, keys that come too soon | Linux | `make test` |
| Writing the rule into `moat.toml`, also next to other forms of TOML | nothing | `make test` |
| An attacker in the VM that wants a yes and cannot get one ([red-team.md](red-team.md)) | KVM | `make test-red-team` |
