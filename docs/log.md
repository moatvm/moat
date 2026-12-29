# Session log

The requests, DNS lookups and denials of a session go into one log, as JSON lines: one object per line, with `time`
(UTC, RFC 3339) and `event`. The crate [`moatvm-log`](../crates/moatvm-log) defines the events, writes them and reads
them again; every part of the session shares one `Log`.

The logs stay when their sessions are gone, each up to 1 GiB. `moat log` shows them, and `moat log prune` removes old
ones.

## The events

| `event` | Fields |
|---|---|
| `session` | always the first: `name` of the session, digest of the `image`, `base` (the commit the agent starts from), the policy: `mode`, `presets`, the number of `rules`, and `agent` (such as `claude`) and `repository`, the user's directory. Older logs do not have the last two. `label` is the [name](attach.md#names) from the user, if there is one |
| `setup` | `step`: a part of the [setup](setup.md) that has ended, such as `npm install --global @openai/codex@latest` or the path of a script; `exit`: its exit code, as the guest says, or null. What comes before it was the setup, not the agent |
| `output` | [files that came back](output.md) besides the commits, if some were wanted: `paths` and `missing`: those of which something has arrived, and the others; `directory`: where they are, or null; `files`, `bytes`, `left_out`: how many; `failed` (true) if they could not be fetched or unpacked, or perhaps not all |
| `end` | `exit`: the agent's exit code, as the guest says, or null; `branch` and `commit`: the [result](run.md#workspace), null if there is nothing new; `failed` (true) if there may be something, but it could not be fetched or taken over |
| `dns` | `name`, `type`, `answer`: `proxy` (the proxy's address), `empty` (no record of this type), `denied` (NXDOMAIN), `refused` |
| `dns_invalid` | `reason`: what is wrong with a message to the resolver that is not a valid query. It was answered with an error (FORMERR, NOTIMP) or not at all |
| `dns_dropped` | `queries`: how many were dropped because the guest asked too fast |
| `packet` | `reason`: `denied` (somewhere the guest may not go, or too many connections) or `spoofed` (a forged source address), `protocol` (the IP protocol number), `destination`, `port` (TCP and UDP only). The [firewall](vm.md#denials) reports at most 20 per second |
| `firewall` | `denied`, `spoofed`: how many packets the firewall stopped in the whole session, without IPv6 |
| `connection_denied` | `host` (or null), `reason`: the [proxy](proxy.md) closed a connection before there was a request on it, for example TLS for a host the policy does not allow |
| `request` | `id`, `method`, `scheme`, `host`, `path` (decoded, without the query), `decision`: `allow` or `deny`, `reason`: the rule, the preset, the mode or the check that decided. `host` and `path` are null if the request named none that is valid |
| `question` | `id`, `asks`: `read`, `send` or `upload`, `host` ([ask.md](ask.md)). Written when the question comes up; the request that raised it follows once it is decided |
| `answer` | `id` of the question, `answer`: what the user said, `session`, `once`, `policy`, `deny` or `never` |
| `response` | `id` of the request, `status` (null without a response), `sent` and `received`: bytes of the bodies, `error` if it failed, `denied` (true) if the proxy has stopped it after all: the host leads to a private address, or the body is longer than an upload limit, which shows only when it is sent |

A `request` is written before anything is sent, a `response` when it has ended. A `CONNECT` appears only if it is
denied: what matters is the requests inside.

**What is not in it:** nothing that has left the host, because the proxy opens no connection without a `request` before
it. But some things that ended at the host leave no line: IPv6 packets, connections to the proxy that sent nothing, were
too slow or did not speak HTTP, and packets beyond 20 per second, which are only in the count of `firewall`.

## Rules

- **The log fails closed.** What lets something through records it first; if that fails, it refuses. The log has a
  maximum size, and after the first error it stays failed. So an agent cannot act unseen by filling the disk.
- **No credentials.** No header, query string or body goes into an event.
- **Values from the guest** are bounded in size by whoever records them. The log is printable ASCII: everything else is
  escaped (`\u001b`, `\u009b`, `\u202e`), so a value can neither start a line of its own nor change what a terminal
  shows. Names in `dns` events have everything but printable ASCII escaped as in a zone file (`\032`).
- New fields and events can come at any time; whoever reads the log ignores what it does not know.

## `moat log`

```bash
moat log [<session>]                  # what a session did, for people
moat log [<session>] --denied         # only what was stopped
moat log [<session>] --follow         # goes on while the session runs
moat log [<session>] --json           # the lines as they are in the file, for jq
moat log prune [--older-than <days>]  # remove the logs of old sessions, default 30 days
moat ls --all                         # also the sessions that have ended and still have a log
```

`<session>` is the name or the start of it, as [everywhere](attach.md). Without one it is the only session that is
running. `prune` cannot be mistaken for a session, because names are hexadecimal digits.

```
$ moat log 4be1c0
session 4be1c0, 2026-12-26 20:14:03 UTC, claude in /home/jane/app, from commit 0e5cbc8, image 3f0c1d9a77b2, mode deny, presets anthropic, npm
20:14:09  dns     A registry.npmjs.org                                proxy
20:14:09  allow   #1 GET https://registry.npmjs.org/left-pad          npm
20:14:09          #1 200, 0 B sent, 2.1 KiB received
20:14:31  dns     A example.com                                       denied
20:15:02  deny    #2 PUT https://registry.npmjs.org/left-pad          npm
20:15:40  packet  tcp 192.168.1.10:22                                 denied
20:31:12  packet  in the whole session 1 denied, 0 with a forged source address
ended 20:31:12 with exit code 0, branch moat/4be1c0
```

- **One line for each event, in the order of the file.** Nothing is put together or left out, so it shows what the log
  shows. Requests run at the same time, so a response has the number of its request. Times are UTC, so that they match
  the file and `--json`; when a new day begins there is a line with the date.
- **`--denied`** shows what was stopped: requests, connections, DNS queries (also those that were no valid ones or too
  many) and packets, and at the end the number of packets the firewall stopped. A request that was stopped only on its
  way is there with its response. The first and the last line stay.
- **`--json`** gives out the lines unchanged, for programs. With `--denied` it gives out only those about something that
  was stopped.
- **An event this version does not know** is shown as it is in the file. `--denied` shows it as well: it could be about
  something that was stopped. Spaces in it are shown as `\u0020`, for [the reason below](#values-from-the-guest).
- **A log without an `end`** belongs to a session that is still running, was killed or has failed. The last line says
  which. What Moat itself said is shown by [`moat attach`](attach.md#the-end), also where the work is if it could not be
  taken over.
- It goes to standard output. If the reader closes the pipe (`moat log | head`), that is no error.

`moat ls --all` adds the sessions that have ended, the last one first. For all it says when they started and how large
their logs are:

```
SESSION  AGENT   STATE     SINCE  CPU   MEMORY          STARTED (UTC)        LOG       REPOSITORY
4be1c0   claude  attached  1h12m  135%  2.6 of 4.0 GiB  2026-12-26 20:14:03  12.3 KiB  /home/jane/app
a07f3e   codex   ended     -      -     -               2026-12-25 08:01:02  2.1 MiB   /home/jane/lib
```

### Values from the guest

Much of the log comes from the guest: names, paths, methods. In the file they are escaped, but reading the JSON takes
that away again. So `moat log` escapes everything once more before it prints it; otherwise a path could move the cursor,
change colors or make up a line of the log. Paths are shown as they are in a URL, with `%20` for a space: with enough
spaces, a path could go on in the next row of the terminal and look like a line of its own there. For the same reason
names of hosts, of setup scripts and of the paths of `[output]` have `\u{20}` for it, and everywhere else only the first
of several blanks in a row stays. A text is cut after 1 KiB, which `…` shows; `--json` has all of it.

The file can be large. It is read line by line, and a line that is longer than any event can be (256 KiB) is skipped. A
broken line does not end the output: `moat log` says which one it is and goes on. With `--json` that goes to standard
error, because a program could give up on such a line.

## `moat log prune`

It removes the log and the `.txt` of every session that ended longer ago than that, and says how many there were and how
much space is free now. Without `--older-than` that is 30 days. `--older-than 0` removes those of all sessions that have
ended.

- **Sessions that run are never touched.** Whether one does is said by the lock it holds as long as it lives, as in the
  clean-up of what [dead sessions leave behind](run.md#signals-and-crashes). While a session starts, `prune` waits.
- **The age** is the time of the last change of the log, so a session that was killed counts, too.
- **Nothing removes logs by itself.** A log cannot be made again, and it is what shows later what an agent tried.
  Somebody has to ask for it.
- **It is one command for all logs.** Whoever wants to remove a single one can delete the two files.
- **It deletes only in `sessions/`** in the state directory, only files that are named as a session with `.jsonl` or
  `.txt`, and follows no links. It refuses a directory that others can write to, as sessions do. A `.bundle`, which is
  [work that could not be taken over](run.md#workspace), stays.

A session's name is free again when its log is gone, but its branch can still be there. So a new session does not take a
name for which the repository has a branch `moat/<name>` or `moat/<name>-2`, also with the [user's name](attach.md#names)
in front of it, or for which there is a `.bundle`. Otherwise it could move the branch of the old one. "Name" is here
always the six digits.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| Every event can be read again and has a line; a new kind of event without one does not compile. Values that are written for a terminal, in every field that comes from the guest. Unknown events, broken, half and endless lines. Following a log. What `prune` removes and what stays. Names that are used again | nothing | `make test` |
| `moat log`, `ls --all` and `prune` with a whole session | as the others there | `make test-session` |
| `moat log` after every attack, and a path that wants to be a line of the log | the same | `make test-red-team` |
