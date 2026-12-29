# Sessions in the browser

**Status:** implemented in [`crates/moatvm-web`](../crates/moatvm-web), except for the part [from another
device](#from-another-device), which is a design.

`moat web` shows the user's running sessions in a browser: the agent's terminal, open [questions](ask.md), the log, and
a button that ends a session. It is for a second screen first, and [later](#from-another-device) for a phone.

```bash
brew install moatvm/tap/moat-web     # macOS; or from a release, docs/release.md, or cargo install moatvm-web
moat web                             # prints a link for the browser on this machine, runs until Ctrl-C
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
| How to get it | an archive of its own in a release, on macOS a [formula](release.md#with-homebrew) of its own with Homebrew, or `cargo install moatvm-web`. The bundle with `moat` does not have it |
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
- **After a lost connection** the page asks for the `info` first, and attaches again by itself only if it is still [the
  same `moat-web`](#when-it-ends) and the session has no other view. If somebody attaches in the moment between the two,
  the page still displaces them. They are told, and `moat attach` brings the session back; that is not worth another
  message on the socket.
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
| The list of running sessions with [name](attach.md#names), state, CPU, memory and the number of open questions (`moat ls`) | yes |
| See the agent, and the [setup](setup.md) before it, and type (`moat attach`) | yes |
| Answer a question: `y`, `o`, `n`, `x` | yes |
| Answer with `p`, which writes a rule into `moat.toml` | no: `moat-web` refuses it. What changes a file on the host stays in the terminal |
| End a session (`moat stop`), after a second click | yes |
| The log, also only what was denied (`moat log`) | yes |
| Start a session, agree to a policy, `exec`, `pull` | no |

Starting one needs a directory, an API key and perhaps a yes to a [policy](policy.md#whose-policy-it-is). It can come
with the serve mode of the [concept](concept.md#usage).

## The page

```
┌ page ─────────────────────────────────────┐
│ Moat  session 3f9a2c  [Log] [Stop] [Leave]│
│ ┌ question ─────────────────────────────┐ │  over the terminal, only when there is one
│ │ May the agent read from docs.rs?      │ │
│ │ [yes] [only this request] [no] …      │ │
│ └───────────────────────────────────────┘ │
│ the agent's terminal                      │
│                                           │
│ [Esc] [Tab] [Ctrl-C] [Ctrl-W] …           │  keys that the browser keeps for itself
└───────────────────────────────────────────┘
```

**`moat-web` draws the terminal, not the browser.** The agent's output goes into the same emulator that the session
process uses to draw a screen again ([avt](attach.md#the-screen)), after the same [filter](run.md#terminal). The browser
gets what is in the cells: text, and numbers for colors and style. It puts the text into elements as text. So there is
no parser of terminal sequences in the browser, which is what most programs of this kind have there and what the agent
could attack.

- **Pictures, not a stream.** The page gets the rows that have changed, at most every 20 ms. What the agent draws in
  between is seen only in the next picture, so a fast agent piles nothing up.
- **Keys and the mouse go the other way.** The page says which key was pressed, and `moat-web` turns it into what the
  program in the terminal expects, by the modes it has switched on. A paste comes as one, and cannot end itself.
- **Queries of the program**, such as the one for the cursor's position, are answered by `moat-web`. No answer has text
  of the agent's in it.
- **Lines that have left the screen** can be read with the wheel or Shift-PageUp, unless the program uses the mouse or
  the whole screen itself. With Shift the mouse selects text also if the program wants it. A selection is copied by the
  browser, with Ctrl-C or ⌘C.
- **Not shown:** links, the title that a program sets, pictures, and characters that belong to other ones but do not
  fit into their cell. Characters are always drawn from left to right in the order of the cells.

**A question is over the terminal, and the terminal stays in its box.** In a terminal the agent draws the whole screen
and can draw something like [Moat's menu](attach.md#limits). Here it can draw something like a question only where the
terminal is, and a click there answers nothing. What a question shows is the same as in the
[menu](ask.md#what-the-user-sees), and so are the rules against a yes that was not meant:

- A question never takes the keyboard. Keys go to the agent until the user moves to a button on purpose. After every
  answer, and when the question changes, the keyboard is the agent's again. Otherwise the next space of a prompt could
  press the same button for the next question.
- A yes counts only after the whole question, with this request, has been visible for half a second. In a window that is
  too small for that there is no yes. For a no it is enough that the question has, whatever request it showed, and its
  button stays where it is, above everything that the agent can make longer. So an agent that changes the request all
  the time cannot take the no away.
- An answer names the question and the request it was shown with, and `moat-web` counts the half second itself, too.

**What comes from the guest is text** everywhere else, too. Names and paths in the log are
escaped and cut as [`moat log`](log.md#values-from-the-guest) does it, by the same code: characters that turn the
direction of writing or make up a line do the same harm in a browser.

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
| `GET /api/sessions/<session>/log` | the last 2000 lines of the log, with `?denied` only what was stopped |
| `GET /api/sessions/<session>/words` | what Moat said in a session that has ended |
| `POST /api/sessions/<session>/stop` | ends the session. `<session>` is always the six digits, not a [name](attach.md#names) |
| `POST /api/sessions/<session>/view` | attaches. The answer goes on until the view ends, one JSON object per line: at the start a number for the next one, then what has changed on the screen, the first question, what Moat says, and the end |
| `POST /api/views/<number>/…` | `input`, `size` or `answer` for this view |

**No WebSockets.** A browser lets every website open one to `127.0.0.1` and applies none of its usual rules, which is
how most of the [attacks on similar tools](#what-happened-to-others) worked. With `fetch` and a header of our own, the
browser itself keeps other websites out. It also needs no further crate. The page sends one `input` at a time, so keys
stay in order, and what is typed meanwhile goes with the next.

**At most four views at a time.** Each one keeps a connection open, and a browser makes only about six to one server for
all of its tabs. The others are for keys, answers and the list. A fifth page says that another one has to be closed
first.

**Nobody holds a session up.** If a browser takes nothing for 10 s, for example because its tab is suspended, its view
ends and the session goes on, as with any [terminal](attach.md#the-screen). When the connection of a view ends, so does
the view. A request has 20 s to arrive and at most 4 KiB, or 2 MiB for what is typed.

**Whoever has no key cannot simply keep others out.** Everybody on the machine can connect. A connection on which nobody has shown a
key lasts 20 s, whatever happens on it, and there are at most 64 of them: for another one the oldest is closed. Those
with a key are counted for themselves. Somebody who opens many connections all the time can still disturb a browser that
is about to sign in.

`moatvm-session` has a public way to attach without a terminal of its own for this (`remote`). The
[messages](attach.md#the-socket) are the same.

## Who gets in

Every program and every user of the machine can connect to a port at `127.0.0.1`, and so can every website the user has
open. For the socket the kernel says who is there; here a key has to.

1. `moat web` prints a link with a code: `http://127.0.0.1:<port>/#<code>`. A code is 128 random bits, works once and
   for two minutes. Enter in the terminal prints another one, for a second browser.
2. The page exchanges the code for a key, and removes it from the address. What is after the `#` is never sent to the
   server by itself, so it is in no log.
3. The key is 256 random bits. The page keeps it in its local storage and sends it as `Authorization: Bearer …`.
   `moat-web` has it only in memory: **when it ends, all keys are worthless.**

### When it ends

The port is free then, and any user of the machine can take it. A page that is still open cannot see that: it is the
same address, and a new connection to somebody else looks like one after a short failure. It must not type into what
they show.

- **Every answer proves who gives it.** With the key the page gets a second number, the proof, which it never sends.
  `moat-web` puts it into the header `Moat-Proof` of every answer to a request with that key.
- **Without the proof the page ends.** It shows that, says what to do, and sends nothing any more until it is loaded
  again. The one request that has found it out had the key in it, which is worthless by then, and the number of a
  session.
- **What the user types and answers is sent only as long as the view goes on.** Its answer began with the proof and is
  one connection to the process that has the port. When `moat-web` ends, it breaks.
- **Without any answer the page tries six times,** which is five to ten seconds, and then ends in the same way. A laptop
  that wakes up or changes networks makes requests fail for a moment, also those to `127.0.0.1`, and the browser does
  not say why. That is why one failure is not the end.

What the page cannot prevent: whoever loads it again, or opens an old link, gets what the new owner of the port sends.
A browser also does that by itself, for a tab that it had put to sleep or after a restart. So the page says to close it.
Nothing is sent to them by the browser itself, because there is no cookie. They can read the local storage then, with a
key and a proof that are worthless.

### Why like this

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
| Another user of the machine connects, perhaps very often | nothing but the files of the page without a key; a code works once, for two minutes, and is only in the user's terminal |
| The agent's output becomes more than text in the browser, and with that has the key of the page | the browser gets no terminal sequences; the page has no function that makes HTML out of text, and the [policy](#what-the-page-may-load) of the page forbids those |
| **The agent uses the browser to get past the proxy:** the browser can reach the internet, the VM cannot | for that it needs a script or an element in the page: see the line above. And the page may load nothing from elsewhere and [send nothing there](#what-the-page-may-load) |
| Another user takes the port after `moat web` has ended, and waits for the next one | another port each time, and keys that are worthless by then |
| The same, and a page is still open: they show a session, and the user types into it | the first answer without the [proof](#when-it-ends) of the `moat-web` that the page knows is the end of the page, before anything of it is shown |
| The agent's terminal puts something into the clipboard, which the user then pastes into a shell | the filter drops the sequence for it, and the page writes nothing there: only the user's own copy does |
| The agent draws a question | it is text in the terminal, and a click there answers nothing |
| A question comes up under the user's mouse | half a second, and the rules [above](#the-page) |
| The agent reaches `moat-web` from the VM | the proxy refuses `127.0.0.1` and the addresses of the host, whatever the policy says |

### What the page may load

Every answer has a Content Security Policy that starts with `default-src 'none'` and then allows the page its own
scripts and styles and connections to `moat-web`. No frames, no pictures, no scripts or styles in the HTML. In browsers
that know Trusted Types `trusted-types 'none'` also takes away the functions that make
HTML out of text, such as `innerHTML`. A test reads our files for the names of those, for all other browsers.

**Why not xterm.js in a frame,** which was the first design: the frame would have held a parser of the agent's sequences
and would have needed to be tight. It was tried on 2026-12-27 with xterm.js 6.0.0 in Chromium 159, with a hostile script
in a frame without an origin. The policy stopped `fetch`, pictures, WebSockets, stylesheets and going to another
address. It did not stop WebRTC and the clipboard, which the frame could remove first, nor `<link rel="prerender">`,
which nothing closed. So a bug in xterm.js would have been a way past the proxy.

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
- **The agent still draws in its terminal** and can ask for a password there. What the user copies out of it is the
  agent's, too.
- **The policy of the page is a second layer, and not a tight one.** Should a script of the agent's get into the page
  nevertheless, it has the key, and ways out such as `prerender` and WebRTC.

## JavaScript

Everything that runs at the user is [Rust](concept.md#decisions), and a page cannot be. The exception is as small as
possible: a few files written by hand, without a framework, without npm and without a build step. They are compiled into
`moat-web`. There is no JavaScript of anybody else in it, and nothing is loaded from elsewhere when the page is used. Whatever
can be in Rust is there, such as what a key means to the program in the terminal.

## From another device

**Not built yet.** The second step, for a phone or another computer. Moat runs no service for this and still listens only at `127.0.0.1`.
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

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Codes, keys and proofs: used twice, too late, wrong; `Host`, `Origin`, another website; sizes and nonsense | nothing | `make test` |
| Taking over and being displaced, a browser that takes nothing, a lost connection, a refused `p`, against a session that is made up | nothing | `make test` |
| The screen, keys, the mouse and answers through `remote`, against a real session process | Linux | `make test` |
| The page in a browser: hostile output stays text, nothing is loaded from elsewhere, and the policy refuses what would be; keys, paste and selection; a question that is clicked too soon, gets a key that was meant for the agent, or does not fit into the window; somebody else at the port after `moat-web` has ended | Chromium | `make test-web` |
| The agent tries to reach the host's `127.0.0.1` from the VM ([red-team.md](red-team.md)), which is where `moat-web` listens | KVM or a Mac | `make test-red-team` |

`make test-web` drives the browser with the protocol of its developer tools over a pipe, without Node. It takes the
Chromium or Chrome that is installed, or the program in `MOAT_TEST_BROWSER`, and with `MOAT_TEST_PICTURES=<directory>` it
leaves pictures of the page. It is not part of `make check`, so that nobody needs a browser to work on Moat. Firefox
and Safari are not covered: they are tried by hand before a release.
