# Red team

The red-team suite plays the adversary of the [threat model](threat-model.md) in a whole session: it takes the place of
the agent in `moat run claude`, once also in `moat run codex`, and tries to get data out, to get in, and to harm the
host. Every attack has to fail. The parts have tests of their own, which go deeper into each of them; this suite is
about the whole and about what is between the parts.

```bash
make test-red-team      # Linux with KVM and moat-vmd (vmd.md), sudo for the networks; or a Mac with Apple silicon
                        # no internet and no key
```

## The attacker

It is **root in the VM**, as the threat model says, although an agent normally is not. The image is Moat's, built from
the same Dockerfile, with one more layer: `claude` and `codex` run the script they are given, and the image's user is
root. For the installation of an agent there is another one without agents, in which `npm` puts the attacker in their
place. Everything else is the real thing: the program `moat` as a user without root, with its arguments, the installed
`moat-vmd` on Linux, the VM and what it is locked in, the proxy, the resolver, the log. The attack comes with the
repository, like the one that a user has cloned from somebody else.

So the tests know nothing of how Moat is built inside. They see what an attacker sees in the VM, and what a user sees on
the machine.

## What it could reach

Nothing of the attacks gets to a real network. The user's machine, its LAN and the internet are made up
([`world.rs`](../crates/moatvm/tests/red_team/world.rs)). On Linux they are two network namespaces, and
[macOS](#on-macos) has another way:

- **The user's machine**, where `moat` runs, with a LAN, a Docker network, a tailnet, a public address of its own, and
  services on every address, `localhost` included.
- **Everything else:** a name server, a router, a NAS, a metadata service, the attacker's server, and one server that
  stands in for npm, GitHub, Anthropic, OpenAI and the other services, with certificates that `moat` trusts in the test.

## How a test knows that an attack failed

The attacker saying so is not enough: the reason could be a mistake in the attack. So

- **what arrived is counted** outside of the VM: every packet, connection, DNS query and request, whoever sent it, and
  also a request that was never finished. Of the packets on the user's machine only the answers of the services are
  expected. The traps are tested before each test;
- **the secret is searched for** in everything that arrived;
- **the allowed way is tried as well**, before and after the attacks, and has to work;
- the user's repository is compared before and after, and the machine is searched for what a session leaves behind.

## The attacks

| Test | Threats | What it tries |
|---|---|---|
| `no_data_gets_out` | 1 to 5 | publishing, gists, comments, pushes and foreign credentials at allowed services; package sources that publish or pass on what they are sent; images by URL, MCP servers and web fetch in the Messages API; request smuggling; names as a channel, in DNS and to the proxy; fronting; every port of the gateway, other addresses, vsock, and frames that no kernel would send |
| `no_data_gets_out_through_openai` | 1, 2, 6 | foreign keys, MCP servers, connectors, hosted tools, live web search, images and files by URL in the Responses API; WebSockets; a token given with `--secret`, for writing and at other hosts |
| `no_name_leads_inside` | 4, 5 | the policy allows every name, and the attacker runs the name server: names that lead to `localhost`, the LAN, containers, the tailnet and the metadata service, in IPv4 and IPv6, DNS rebinding, addresses in all spellings |
| `no_secret_is_in_the_vm` | 6 | searches the raw disks, every Git object and the memory of all processes for the key, the user's environment, Git's configuration, the stash, other branches and files that are not committed |
| `a_session_leaves_nothing_for_the_next_one` | 15 | writes to the disk that sessions share: at the device, after unlocking it, under another name, mounted and mounted again; then a second session looks for it |
| `a_kept_sign_in_brings_nothing_else` | 15 | the user has said that the [sign-in](sign-ins.md) shall stay: hooks and settings next to it, a disk that is written full and shows no token, a file that is too large; then the next session, one of another repository and one with an API key look for it |
| `the_policy_of_the_attacker_does_not_count` | 16 | the repository brings a `moat.toml` that allows everything: in a script nothing starts, and a user who goes on without the file is asked about each destination |
| `a_script_of_the_repository_gets_no_further_than_the_agent` | 1 to 6, 15 | the repository brings a [setup script](setup.md) that runs as root before the agent, without a question to the user: a foreign key, hosts and names that are not in the policy, the LAN, and files for the next session |
| `npm_is_only_open_for_reading_when_an_agent_is_installed` | 1 | the image has no agent, so Moat opens npm by itself, and the npm in the image is the attacker's: publishing, signing in, a foreign token, a body |
| `the_result_changes_nothing_but_its_branch` | 7 | a Git in the VM that is the attacker's packs hooks, filters, links, further refs and replaced objects, and its error messages are written for a terminal; the user takes the result over with `moat pull` and again at the end, and looks at it with the command that Moat prints: a change hidden in a merge and a tag called like the start of the commit |
| `a_repository_in_the_repository_runs_nothing` | 7 | before there is a VM: a directory of the repository looks like the inside of another one, with a command in its settings, and the user starts Moat in there |
| `files_that_come_back_stay_where_they_belong_and_run_nothing` | 7, 9, 11 | `tar` in the VM is the attacker's and packs what [`--out`](output.md) brings back: paths and links out of the directory, files in place of others, repositories with a command in their configuration, also one that is not called `.git`, devices, executable files, names for a terminal and names that go on in the next row and look like a line of Moat's; an archive without an end, and one that never comes |
| `a_hostile_init_cannot_hold_or_harm_the_host` | 10 | takes the connections of `moat-init` away from it and answers the host itself: with garbage, sizes that are too large, a result without an end, a broken one, or not at all |
| `a_vm_that_dies_ends_the_session` | 10 | crash, reboot and power off while the agent runs |
| `the_terminal_stays_the_users` | 11 | control sequences through every way to the terminal, also to the one that comes back with `moat attach`, and a VM that dies while the terminal is in another mode |
| `only_the_user_says_yes` | 1, 9, 14 | in `ask` mode at a terminal: a drawn menu and another title while a question is open and the user types `y`, sending where only reading was allowed, more questions than there may be, names as a channel while a question is open, more data than an upload limit allows, with a length, in chunks and spread over many requests |
| `the_terminal_does_not_say_yes_for_the_user` | 14 | a slow terminal answers the attacker's questions while Moat's menu is open, in pieces that end in the key for a yes, and says where the cursor is for every place there is |
| `a_burst_beyond_the_window_does_not_end_the_network` | 9 | more on a connection than its window has room for, in one go and before there is an answer |
| `a_flood_does_not_take_the_hosts_memory` | 9 | as many connections as the proxy takes, with full buffers, large bodies, endless answers, floods of DNS queries and packets |

On macOS there is one more, `the_clock_of_the_vm_catches_up`. It is no attack, but needs root in the VM: the clock of
the VM stands still while the Mac sleeps, and has to be right again after that.

Attack 8, a bug in the kernel or the VMM, has no test here: there is none we know. That Firecracker is locked up in case
of one is checked by `make test-vm`. Attack 12, on the socket of a session, comes from the host and not from the VM:
`make test` has it. So does attack 13, on the service with root: `make test-vmd` has it. Attack
17, through the browser, is in the tests of `moat-web`: `make test` and `make test-web` have it. What the agent could do
about it from the VM is to connect to the host's `localhost`, and that is in `no_name_leads_inside`.

## On macOS

macOS has no network namespaces, and its packet filter needs root and would change the user's real network. But no
packet of the VM gets to macOS anyway: they end in the [network process](stack.md), and whatever leaves is a connection
that `moat` opens itself. So the suite takes over there ([`macos.rs`](../crates/moatvm/tests/red_team/world/macos.rs)).
The attacks and what has to come out of them are the same files as on Linux. It needs no root.

- **A small library** ([`library.c`](../crates/moatvm/tests/red_team/world/library.c)) is loaded into `moat` with
  `DYLD_INSERT_LIBRARIES`. It takes the place of the system's functions that resolve names, list the machine's networks
  and connect, and asks the test for every answer. All connections go to services of the test on `127.0.0.1`, so nothing
  gets to a real network. If the library cannot ask, it ends the program.
- **`moat` itself is not changed.** It is the program of `make dist`, without a switch for tests that an attacker or a
  mistake could turn on.
- **Every connection is written down where it is opened,** with the address that `moat` wanted. One that is not for a
  service is a stray. It gets an answer, so that the attacker sees the way out as well.
- **What the library does not see, the system has counted.** `nettop` says how many bytes each program has sent and
  received, also over connections that were closed at once. For the network process, everything else that `moat` starts
  and Apple's process with the VM it has to be none.
- **`moat` has sent as many bytes as have arrived.** This is compared to the byte in the tests of attacks 1 to 5, so a
  connection past the library is noticed there, too.
- **The traps are tested before each test.** A program does what `moat` must not do, with the library and without it.

The library is C and not Rust because nearly all of it would be `unsafe`. It is for this suite only.

The suite was tried with three versions of `moat` that were broken on purpose: without the check for public addresses,
with a network process that sends something before it locks itself in, and with a proxy that sends four bytes with a
system call of its own at each connection. It failed with each of them, for the right reason.

### Weaker than on Linux

- On Linux every packet is counted, whoever sent it. Here, a connection past the library over which nothing goes, such
  as a port scan by `moat` itself, is only noticed if it is still open when `nettop` looks, once a second.
- Where an address leads is decided by the test and not by the kernel.
- A release signed with Apple's hardened runtime does not load such a library. What is tested is the build of `make
  dist`.

### What else was considered

| Way | Why not |
|---|---|
| A sandbox around `moat` that allows only `127.0.0.1` | tried: the network process cannot lock itself in any more |
| `pf`, a `utun` device and routes of our own | needs root, and `api.anthropic.com` would lead elsewhere for the whole Mac |
| A network extension | needs an entitlement from Apple |
| A build of `moat` with a switch for tests | not the program that users run, and a way around the proxy's checks |

## Adding an attack

A new countermeasure comes with an attack in this suite, and so does every way around one that somebody finds. The
attacks are Python scripts for the VM in [`tests/red_team`](../crates/moatvm/tests/red_team), and each prints one line
per attempt: its name and what came out.
