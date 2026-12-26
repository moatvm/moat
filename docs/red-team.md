# Red team

The red-team suite plays the adversary of the [threat model](threat-model.md) in a whole session: it takes the place of
the agent in `moat run claude`, once also in `moat run codex`, and tries to get data out, to get in, and to harm the
host. Every attack has to fail. The parts have tests of their own, which go deeper into each of them; this suite is
about the whole and about what is between the parts.

```bash
make test-red-team      # Linux with KVM and moat-vmd (vmd.md), sudo for the networks; no internet and no key
```

## The attacker

It is **root in the VM**, as the threat model says, although an agent normally is not. The image is that of `moat run
claude` with one more layer: `claude` and `codex` run the script they are given, and the image's user is root.
Everything else is the real thing: the program `moat` as a user without root, with its arguments, the installed
`moat-vmd`, Firecracker, the jail, the proxy, the resolver, the log. The attack comes with the repository, like the one
that a user has cloned from somebody else.

So the tests know nothing of how Moat is built inside. They see what an attacker sees in the VM, and what a user sees on
the machine.

## What it could reach

Nothing of the attacks gets to a real network. The user's machine, its LAN and the internet are two network namespaces
([`world.rs`](../crates/moatvm/tests/red_team/world.rs)):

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
| `the_result_changes_nothing_but_its_branch` | 7 | a Git in the VM that is the attacker's packs hooks, filters, links, further refs and replaced objects, and its error messages are written for a terminal; the user takes the result over with `moat pull` and again at the end, and looks at it |
| `a_hostile_init_cannot_hold_or_harm_the_host` | 10 | takes the connections of `moat-init` away from it and answers the host itself: with garbage, sizes that are too large, a result without an end, a broken one, or not at all |
| `a_vm_that_dies_ends_the_session` | 10 | crash, reboot and power off while the agent runs |
| `the_terminal_stays_the_users` | 11 | control sequences through every way to the terminal, also to the one that comes back with `moat attach`, and a VM that dies while the terminal is in another mode |
| `only_the_user_says_yes` | 1, 9, 14 | in `ask` mode at a terminal: a drawn menu and another title while a question is open and the user types `y`, sending where only reading was allowed, more questions than there may be, names as a channel while a question is open, more data than an upload limit allows, with a length, in chunks and spread over many requests |
| `a_flood_does_not_take_the_hosts_memory` | 9 | as many connections as the proxy takes, with full buffers, large bodies, endless answers, floods of DNS queries and packets |

Attack 8, a bug in the kernel or the VMM, has no test here: there is none we know. That Firecracker is locked up in case
of one is checked by `make test-vm`. Attack 12, on the socket of a session, comes from the host and not from the VM:
`make test` has it. So does attack 13, on the service with root: `make test-vmd` has it.

## Adding an attack

A new countermeasure comes with an attack in this suite, and so does every way around one that somebody finds. The
attacks are Python scripts for the VM in [`tests/red_team`](../crates/moatvm/tests/red_team), and each prints one line
per attempt: its name and what came out.
