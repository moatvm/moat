# Leaving a session and coming back

The agent does not depend on the window it was started in. If that window closes, the agent goes on, and `moat attach`
shows it again, in the same terminal or in another one. Meanwhile the user can look after the session without stopping
the agent.

```bash
moat ls                          # the user's sessions and what they take, with --all also those that have ended
moat attach [<session>]          # show the agent again
moat exec [<session>] [-- <cmd>] # run a program next to the agent, or a shell
moat pull [<session>]            # take over what the agent has committed so far
moat stop [<session>]            # end the agent and take over its work
```

Without a name, a command means the only session there is.

While the agent has the terminal, one key belongs to Moat: **Ctrl-Q**. It opens a small menu:

| Key | |
|---|---|
| `d` | leave, the agent goes on |
| `s` | stop the agent and fetch its work |
| Ctrl-Q | send Ctrl-Q to the agent |
| Esc | back to the agent |

The arrows select one of these and Enter takes it, starting at Esc.

If the agent wants to go somewhere the policy says nothing about, the menu also shows that question, and the terminal
rings: [ask.md](ask.md).

`MOAT_KEY` chooses another key, such as `ctrl-g`, or none (`none`). Without a key there is no menu, so questions can only
be answered from another terminal, with `moat attach` and a key.

## Two processes

```
moat run ──starts──▶ session process ──vsock──▶ VM (made by moat-vmd)
   │                   │  the agent's terminal and its screen
   └── socket pair ────┤
moat attach ──socket───┘
```

`moat run` at a terminal starts itself a second time, as the **session process**. That one has the VM, the proxy, the
resolver and the log. It is in a session of its own (`setsid`), so neither a closed window nor Ctrl-C reaches it. What
it shall do comes over a socket pair and not in its arguments or its environment, because that includes the API key.

What stays in the terminal is only a **view**: it shows what the session process sends and passes on keys. Views come
and go, one at a time. If a second one attaches, the first one is told so and ends.

Without a terminal (`moat run claude -- -p … | jq`, a CI job) there is nothing to leave: the session runs in the process
that was started and ends with it, as before. It can still be listed, stopped and used with `exec` and `pull`.

As long as the VM starts there is nothing to come back to: if the window closes then, the session ends. The
[setup](setup.md) has the terminal of the agent already, so from its first step on the session can be left.

There is no process that has to run all the time ([`moat-vmd`](vmd.md) runs only as long as a VM). When the session ends, so does its process.

## The screen

A terminal only knows what was printed to it, so somebody has to remember the screen for the next one. The session
process does, with the terminal emulator [avt](https://github.com/asciinema/avt). It is fed with what has passed the
[terminal filter](run.md#terminal), never with raw output, and it remembers 1000 lines above the screen. What avt does not
know Moat keeps itself: modes such as mouse reports and bracketed paste, the keyboard protocols, the shape of the cursor
and the title.

Attaching sets the size of the agent's terminal to that of the new one, draws the screen from memory and goes on with
what the agent prints. If the emulator fails on something, Moat starts it anew and makes the agent draw everything again
by changing the size.

**A terminal that takes nothing cannot stop the agent.** A slow one slows the agent down, as always. After 10 s in which
it has taken nothing at all it is detached. The other way around, 4 MiB of input can wait for an agent that reads
nothing, and Moat's menu still works.

What gets lost when the screen is drawn from memory, until the agent draws the place again: accents that are characters
of their own, colored emoji variants of characters that also exist as text, and styles of underlining.
Questions of the agent to the terminal get no answer while nobody is there.

## The socket

Every session listens at `run/<session>` in the state directory. Only the user can enter that directory, so nobody else
can connect or put another socket there. The session process also asks the kernel who is at the other end
(`SO_PEERCRED`, on macOS `getpeereid`): the user or root, nobody else.

The messages are frames as in the [guest protocol](proto.md#frames), with JSON in them. The first one names the
version of the protocol and what the connection is for:

| Operation | |
|---|---|
| `info` | name, agent, state, age and repository of the session, how many questions are open, how programs run in its VM, and [what the VM takes](housekeeping.md#cpu-and-memory-in-moat-ls) |
| `attach` | keys, sizes and answers to [questions](ask.md) in one direction, output and the open questions in the other |
| `dial` | hands over an open connection to `moat-init` in the VM. The other side confirms it with one byte, and until then the session process keeps the connection open, too: macOS closes one that is on its way otherwise |
| `stop` | ends the agent as SIGTERM does, and says how the session goes on until it is over |

A session keeps the version it was started with. A newer `moat` is told so instead of guessing.

**The session process does nothing for its clients that the user could not do anyway.** It holds the API key, which a client
never gets, and no operation takes a path, a command or an environment. `exec`, `pull` and `get` do their work in the client, as the user, over
the connection from `dial`: the session process only opens it. The size of messages, the time to send the first
one and the number of connections (64) are limited.

The agent cannot reach the socket: it is on the host, and the VM has no connection that starts there.

## `exec`

`moat exec -- git log` runs a program in the VM, `moat exec` alone a shell. It runs as the user of the image, in the
workspace, with the environment of the agent. It has a terminal if standard input and output are one, with the same
filter, and `moat` exits with its code. A program that still runs when the agent ends is killed: everything in the VM
is.

## `pull`

`moat pull` takes over the commits the agent has made so far and leaves the agent alone. What is not committed stays in
the VM, and Moat says that there is something. The way back is the one at the [end of a session](run.md#workspace), with
the same quarantine and the same checks.

The commits go to `moat/<session>`. The end of the session moves that branch on. Moat never throws away
commits: if the agent has rewritten its history, or the user has added something to the branch or has it checked out, the
new state goes to `moat/<session>-2`, and so on, and Moat says so.

The result is on its way in `~/.cache/moat`. A pull that is interrupted removes it, and what one that was killed has
left goes with the first pull a day later. If Git is interrupted while it writes into the repository, it leaves a file
`tmp_pack_*` in `.git/objects/pack`, as it does without Moat; `git gc` removes old ones.

## `get`

`moat get <session> <path>...` takes files of the workspace that are not in Git, such as a report, and leaves the agent
alone. They go to a new directory each time ([output.md](output.md#how-the-files-get-to-the-host)). As `pull`, it does its
work in the client, as the user.

## The end

If somebody is attached, they see how the work is fetched, as always. If nobody is, everything Moat says is also in
`sessions/<session>.txt`, next to the log, and `moat attach <session>` shows that for a session that has ended.
Output of the agent is not in there.

`moat run` and `moat attach` exit with the code of the agent if they are there at the end, with 0 after `d`, and with
128 plus the number of the signal if one ended them. No signal to a view ends the agent; `moat stop` does. It exits with
0 if the work is back, and with 125 if that failed. `exec`, `pull` and `get` exit with 125 for a session that has ended,
because they have not done anything.

## Limits

- **The host must stay on.** A session does not survive a restart, and neither does the VM a crash of its session
  process ([run.md](run.md#signals-and-crashes)).
- **`KillUserProcesses=yes` in systemd-logind** ends everything that belongs to a login when the user logs out. Debian,
  Ubuntu and Arch have it off; where it is on, a session ends with the login. It fetches the agent's work before.
- **The menu can be imitated.** The agent draws the whole screen, so it can also draw this menu. It does not get the
  Moat key, though: if Ctrl-Q opens a menu, it is the real one, and only in that one an answer counts.
- **`ls` shows sessions of the user only,** also with [`--all`](log.md#moat-log). Each user has a state directory of
  their own.

## How it is tested

| Test | Needs | Command |
|---|---|---|
| The screen: random output drawn from memory equals the original; keys, queues, messages | nothing | `make test` |
| Session process and view on pseudo-terminals, against the real `moat-init` server without a VM: leaving, coming back, displacing, a terminal that takes nothing, strangers at the socket | Linux | `make test` |
| `pull` during a session, history that was rewritten, a branch that is checked out | Git, Linux | `make test` |
| The program itself: `moat run claude`, leave, and everything else | Docker or Podman, on Linux also [`moat-vmd`](vmd.md#installing-it) and KVM | `make test-session` |
