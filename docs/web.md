# Sessions in the browser

**A design, nothing of it is built yet.**

`moat web` shows the user's running sessions in a browser: the agent's terminal, open [questions](ask.md), the log, and
a button that ends a session. It is for a second screen first, and [later](#from-another-device) for a phone.

```bash
moat web     # prints a link for the browser on this machine, runs until Ctrl-C
```

- **It is optional.** The page and its server are a program of their own, `moat-web`. `moat` has no web server in it,
  and no other part of Moat needs one.
- **One user of a session at a time.** The browser is one more [view](attach.md#two-processes) of a session, and there
  is only ever one. This keeps the terminal simple, and the session process needs no change.
- **It cannot do more than the terminal**, and in some things [less](#what-it-can-do).

## Optional

| | |
|---|---|
| The program | the crate `crates/moatvm-web` with the binary `moat-web`. The crate `moatvm` does not depend on it |
| How to get it | an archive of its own in a release, or `cargo install moatvm-web`. The bundle with `moat` does not have it |
| `moat web` | starts `moat-web` with the same arguments. It looks in `MOAT_LIB_DIR` (default `../lib/moat` next to the program), in the directory `moat` is in, and in `PATH`, and says how to get it if it is nowhere. `moat-web` can be started directly, too |
| When it runs | only as long as the user has it running in a terminal. No service, no start at login, no port that is open without it |
| When it ends | the sessions go on, as when a terminal closes |

It runs as the user, not as root, and is a client of the [sockets](attach.md#the-socket) of the sessions, like
`moat attach`:

```
browser ──HTTP, 127.0.0.1──▶ moat-web ──socket──▶ session process ──vsock──▶ VM
                             moat attach ──socket──┘
```

**It is not part of the session process,** because that one holds the API key and reads what the guest sends. A web
server does not belong next to either. `moat-web` never gets the key: no message on the socket has it.

## One at a time

A session has at most one view: a terminal or a page in a browser. Two of different sizes would fight over the size of
the agent's terminal, and two people typing would mix their keys. This is the rule of
[`moat attach`](attach.md#two-processes) today, and the browser follows it:

- **The overview is not a view.** It asks each session for its `info`, as `moat ls` does. So looking at the list takes
  nothing away from anybody.
- **Opening a session attaches to it.** If it is shown somewhere else, the page says so first and has a button *Take
  over*. The other terminal is then told and ends, as with a second `moat attach`.
- **A view that was displaced does not come back by itself.** The page says that the session is shown elsewhere and has
  the same button. Otherwise two views would take the session from each other forever.
- **After a lost connection** the page asks for the `info` first, and attaches again by itself only if the session has
  no other view. If somebody attaches in the moment between the two, the page still displaces them. They are told, and
  `moat attach` brings the session back; that is not worth another message on the socket.
- **`moat attach` takes a session back from the browser** without asking, as it does today from another terminal.
- **A session without a terminal** (`moat run … | jq`) can be seen in the list, stopped and its log read, but not
  opened.
- **Questions go to the view.** The overview shows only how many are open. To answer one, the user opens the session.

The agent's terminal gets the size of the page, and that of the next terminal when it is attached there.

Watching without taking over, on a second device for example, is left out on purpose. It would need a second kind of
connection in the session process, and an answer to whose size counts. It can come later without changing any of this.

## What it can do

| | In the browser |
|---|---|
| The list of running sessions with state, CPU, memory and the number of open questions (`moat ls`) | yes |
| See the agent and type (`moat attach`) | yes |
| Answer a question: `y`, `o`, `n`, `x` | yes |
| Answer with `p`, which writes a rule into `moat.toml` | no: `moat-web` refuses it. What changes a file on the host stays in the terminal |
| End a session (`moat stop`), after a second click | yes |
| The log, also only what was denied (`moat log`) | yes |
| Start a session, agree to a policy, `exec`, `pull` | no |

Starting one needs a directory, an API key and perhaps a yes to a [policy](policy.md#whose-policy-it-is). It can come
with the serve mode of the [concept](concept.md#usage).

## The page

The page has two parts, and the border between them is what the security rests on:

```
┌ page ─────────────────────────────────────┐
│ session 3f9a2c     [log] [stop] [leave]   │  Moat's: has the key, talks to moat-web
│ May the agent read from docs.rs?          │
│ [yes] [only this request] [no] [no more]  │
│ ┌ frame ────────────────────────────────┐ │
│ │ the agent's terminal                  │ │  the agent's: no key, no network
│ └───────────────────────────────────────┘ │
└───────────────────────────────────────────┘
```

**The terminal is in a frame of its own** (`<iframe sandbox="allow-scripts">`), drawn by
[xterm.js](https://xtermjs.org). The frame has no origin, so it can reach neither the page around it, nor the key, nor
`moat-web`. The two exchange messages: output goes in; keys and the size come out. The page takes only these two, of
limited length, and only from this frame. So whoever takes over the frame through a bug in xterm.js can type to the
agent, which the agent can do anyway. What else is left to them is [below](#what-the-page-may-load).

**Questions are outside of the frame.** In a terminal the agent draws the whole screen and can draw something like
[Moat's menu](attach.md#limits). Here it cannot draw where the questions are. What a question shows is the same as in
the [menu](ask.md#what-the-user-sees), and so are the rules against a yes that was not meant:

- A question never takes the keyboard. Keys go to the agent until the user moves to a button on purpose. After every
  answer, and when the question changes, the keyboard is the agent's again. Otherwise the next space of a prompt could
  press the same button for the next question.
- A yes counts only after the whole question, with this request, has been on the screen for half a second. For a no it
  is enough that the question has, whatever request it showed.
- An answer names the question and the request it was shown with.

**What comes from the guest is text.** The page puts it in as text and never as HTML. Names and paths in the log are
escaped and cut as [`moat log`](log.md#values-from-the-guest) does it, by the same code: characters that turn the
direction of writing or make up a line do the same harm in a browser. Links in the terminal cannot be clicked, and the
page shows the agent's title nowhere.

**Some keys belong to the browser.** A page does not get Ctrl-W or Ctrl-T, for example. It has buttons for keys that are
missing. Moat's own key (Ctrl-Q) is not needed: its menu is the page.

## The server

`moat-web` listens at `127.0.0.1`, never at another address, and there is no option for one. It speaks HTTP/1.1 with
hyper, which the proxy already uses. Files of the page have nothing secret in them, and anybody on the machine can load
them. Everything below `/api/` needs a [key](#who-gets-in), except for `/api/key`, which gives one out. All other checks
hold for that as well.

| Request | |
|---|---|
| `POST /api/key` | exchanges a code for a key |
| `GET /api/sessions` | the list |
| `GET /api/sessions/<session>/log` | the log |
| `POST /api/sessions/<session>/stop` | ends the session |
| `POST /api/sessions/<session>/view` | attaches. The answer goes on until the view ends: the agent's output, the open questions, what Moat says, and at the start a number for the next one |
| `POST /api/views/<number>/…` | `input`, `size` or `answer` for this view |

**No WebSockets.** A browser lets every website open one to `127.0.0.1` and applies none of its usual rules, which is
how most of the [attacks on similar tools](#what-happened-to-others) worked. With `fetch` and a header of our own, the
browser itself keeps other websites out. It also needs no further crate. The page sends one `input` at a time, so keys
stay in order, and what is typed meanwhile goes with the next.

**At most four views at a time.** Each one keeps a connection open, and a browser makes only about six to one server for
all of its tabs. The others are for keys, answers and the list. A fifth page says that another one has to be closed
first.

**Nothing piles up.** `moat-web` reads from the session only as fast as the browser takes it. If a browser takes nothing
for 10 s, for example because its tab is suspended, the session detaches it, as any [terminal](attach.md#the-screen).
When the connection of a view ends, so does the view. The size of a request, the time for its headers and the number of
connections are limited.

`moatvm-session` gets a public way to attach without a terminal of its own; today `attach` always shows the session on
standard output. The [messages](attach.md#the-socket) stay as they are.

## Who gets in

Every program and every user of the machine can connect to a port at `127.0.0.1`, and so can every website the user has
open. For the socket the kernel says who is there; here a key has to.

1. `moat web` prints a link with a code: `http://127.0.0.1:<port>/#<code>`. A code is 128 random bits, works once and
   for two minutes. Enter in the terminal prints another one, for a second browser.
2. The page exchanges the code for a key, and removes it from the address. What is after the `#` is never sent to the
   server by itself, so it is in no log.
3. The key is 256 random bits. The page keeps it in its local storage and sends it as `Authorization: Bearer …`.
   `moat-web` has it only in memory: **when it ends, all keys are worthless.**

- **Another port each time,** a free one that the system chooses, and no option for it in this step. For a browser the
  port is part of who a page is from. If it were always the same, another user of the machine could take it while
  `moat web` does not run, leave a script in the browser (a service worker) with a page of their own, and that would
  read the next code.
- **No cookie.** Browsers send those to every port of `127.0.0.1`, so another server on the machine would get it. And
  they can send them with requests of other websites.
- **`moat-web` does not open the browser itself.** The link would be among the arguments of that program, where other
  users can read it.
- **`Host` has to be exactly the address in the link,** also for the files. That stops a website whose name suddenly
  leads to `127.0.0.1` (DNS rebinding).
- **`Origin` and `Sec-Fetch-Site`**, if they are there, have to be those of the page for everything below `/api/`. No
  answer allows another origin anything (CORS).

## Attacks

The [adversary](threat-model.md#the-adversary) is the agent, as everywhere. New are websites in the same browser, and
other users of the machine.

| Attack | Countermeasure |
|---|---|
| A website the user has open talks to `moat-web` | a key in a header, no cookie, no WebSocket, checks of `Host` and `Origin` |
| It puts the page into a frame and gets the user to click | `frame-ancestors 'none'` |
| Another user of the machine connects | nothing but the files of the page without a key; a code works once, for two minutes, and is only in the user's terminal |
| The agent's output takes over the terminal in the browser | the [filter](run.md#terminal) before it, the frame around it |
| **The agent uses the browser to get past the proxy:** the browser can reach the internet, the VM cannot | the page and the frame may load nothing from elsewhere and send nothing there. One way is [still open](#what-the-page-may-load) |
| Another user takes the port after `moat web` has ended, and waits for the next one | another port each time, and keys that are worthless by then |
| The agent's terminal puts something into the clipboard, which the user then pastes into a shell | the filter drops the sequence for it. The frame removes the functions for it before it loads anything else |
| The agent draws a question | it counts for nothing: answers come only from outside of the frame |
| A question comes up under the user's mouse | half a second, and the rules [above](#the-page) |
| The agent reaches `moat-web` from the VM | the proxy refuses `127.0.0.1` and the addresses of the host, whatever the policy says |

### What the page may load

Both parts have a Content Security Policy that starts with `default-src 'none'`:

| | Allows |
|---|---|
| The page | its own scripts and styles, connections to `moat-web`, frames only from `moat-web` |
| The frame | its own scripts and styles, and inline styles, which xterm.js needs. No connections at all |

`frame-src` of the page also stops the frame from going to another address, which would carry data in the URL.

This was tried on 2026-12-27 with xterm.js 6.0.0 in Chromium 159, with a hostile script in the frame:

| Way out | Without the policy | With it |
|---|---|---|
| `fetch`, an image, a WebSocket, going to another address, `prefetch`, a stylesheet | open | closed |
| WebRTC | open | open: Chromium ignores `webrtc 'block'`. Closed when the frame removes WebRTC before it loads anything else |
| The clipboard, at the next key the user presses | open | open. Closed in the same way |
| `<link rel="prerender">` | open | **open** |
| Names that are looked up ahead (`dns-prefetch`, `preconnect`) | nothing happened | nothing happened, so this says nothing |

**So the frame is not tight, and it is not the only layer.** To use `prerender`, the agent has to run a script in the
frame or add an element to it. For that it needs a bug in xterm.js that the [filter](run.md#terminal) lets through, and
the policy allows no script but our own files.

**To settle before the code:** whether `prerender` and names looked up ahead can be closed. If not, `moat-web` could
draw the terminal itself. It would use the emulator that the session process already uses ([avt](attach.md#the-screen)),
and the browser would only put text in cells. Then there is no parser of terminal sequences in the browser, but keys,
mouse and selection become our work. Firefox and Safari have to be tried, too.

### What happened to others

| | |
|---|---|
| [Cline Kanban](https://www.oasis.security/blog/cline-kanban-websocket-hijack), May 2026 | no check of the origin and no key: any website could type into the agent's terminal |
| [OpenClaw](https://labs.cloudsecurityalliance.org/research/csa-research-note-clawjacked-websocket-local-agent-hijack-20/), February 2026 | a website could guess the password, because nothing slowed it down at `localhost` |
| [Claude Code's extension for editors](https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/), June 2025 | a WebSocket at `localhost` without a key |
| [AgentAPI](https://cve.circl.lu/vuln/cve-2025-59956), 2025 | DNS rebinding: a website could read the conversation |

### Limits

- **Whoever has a key has the session:** they see the source code on the screen, type to the agent and can say yes to a
  destination. They do not get the API key, and nothing `moat-web` offers runs a program on the host.
- **A bug in `moat-web` itself** is worse than that, because it runs with the user's rights.
- **Extensions of the browser** can read every page, this one as well.
- **The agent still draws in its frame** and can ask for a password there. What the user copies out of it is the
  agent's, too.

## JavaScript

Everything that runs at the user is [Rust](concept.md#decisions), and a page cannot be. The exception is as small as
possible: a few files written by hand, without a framework, without npm and without a build step. They are compiled into
`moat-web`.

xterm.js (MIT, 121 KB compressed) is in the repository as the one file from its package, with its version and checksum.
Nothing is loaded from elsewhere when the page is used. `make advisories` does not know it, so somebody has to follow
its releases by hand.

## From another device

The second step, for a phone or another computer. Moat runs no service for this and still listens only at `127.0.0.1`.
The user brings the way in: an SSH tunnel, [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) or a
reverse proxy of their own, which also does the encryption.

- `--port` for a fixed port, which such a proxy needs.
- `--origin https://laptop.example.ts.net` names the address the page is then reached at. Only `https` is accepted. An
  SSH tunnel to the same port needs nothing of this.
- The code comes as a QR code as well.
- A device keeps its key when `moat web` ends, for a limited time. `moat web devices` shows and removes them. On the
  host there is only a hash of each.
- The rule stays: one view at a time. A phone takes the session over, and `moat attach` takes it back.
- Headers in which a proxy says who the user is are not trusted: every program on the machine can send them to the port.

**To settle before that:** on a machine with several users, another one can take a fixed port while `moat web` does not
run. They would be sent the keys of the devices, and could leave a script in their browsers. And whether the proxies
pass on an answer that never ends without holding it back has to be tried.

Notifications about questions come after that. They would go through the servers of the browser's maker (Web Push), and
`moat-web` would open a connection to the outside, which only the proxy does today. That is a decision of its own.

A relay of ours, which works without any of this, belongs to the [platform](concept.md#long-term-goal-a-platform).

## How it will be tested

| Test | Needs | Command |
|---|---|---|
| Codes and keys: used twice, too late, wrong; `Host`, `Origin`, another website; sizes and times | nothing | `make test` |
| Taking over and being displaced, a browser that takes nothing, a lost connection, a refused `p`, against a session without a VM | Linux | `make test` |
| The page in a browser: a hostile frame that tries every way out and every message to the page; the clipboard; a question that is clicked too soon, or gets a key that was meant for the agent | Chromium | `make test-web` |
| An agent that looks for `moat-web` from the VM ([red-team.md](red-team.md)) | KVM or a Mac | `make test-red-team` |

`make test-web` is not part of `make check`, so that nobody needs a browser to work on Moat. Firefox and Safari are
tried by hand before a release.

With the code, [threat-model.md](threat-model.md) gets the attacks above, and [release.md](release.md) the second
archive.
