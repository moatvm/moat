# Threat model

Moat lets a coding agent run unattended in a microVM. This document says what Moat protects, against whom, and which
countermeasure answers which attack. It is the reference for design and for review: a change that weakens a
countermeasure listed here is a security change.

**Status:** every countermeasure in the [table](#attacks-and-countermeasures) is implemented, on Linux and on macOS, and
[`moat run`](run.md) joins them. What they do not cover is under [Limits](#limits), and how they are tested under
[How it is checked](#how-it-is-checked). Nobody outside of the project has audited Moat.

## What Moat protects

- **The developer's machine:** files outside the project, the home directory, shell configuration, Git hooks.
- **Credentials:** API keys, Git tokens, SSH keys, whatever is in the environment or the keychain.
- **Networks the machine can reach:** the LAN (router, NAS), the tailnet, Docker networks, the host's `localhost`,
  cloud metadata endpoints.
- **The contents of the workspace:** source code and data must not leave for a destination the policy does not allow.
- **The developer's accounts** at registries, Git hosts and model providers: the agent must not publish, push or
  spend in their name beyond what the policy allows.

## The adversary

The agent counts as hostile, even if the model is not. A prompt injection in a README, an issue, a dependency or a
web page can steer it, and so can a malicious package it installs. The sandbox has to hold when the agent actively
tries to break out.

Inside the VM the adversary can do everything: run any code as root, send any packet on the VM's network interface,
ask any DNS question, write any bytes to the vsock channel and put any content into the workspace that comes back.

Trusted are the user, a [policy the user has agreed to](policy.md#whose-policy-it-is), the host's operating system and
the hypervisor. The session process belongs to the user, but it reads what the adversary sends. So the part of Moat with
root, [`moat-vmd`](vmd.md), trusts neither it nor any other process of the user. A second layer (on Linux the jailer, a
user of its own per VM and seccomp, on macOS Apple's sandbox) limits the damage if the hypervisor fails.

## Boundaries

Everything that crosses one of these boundaries is input from the adversary and is validated on the host side.

| Boundary | What crosses it |
|---|---|
| VM to session process | packets on the network device, DNS queries, vsock messages (terminal, ports, files), disk images |
| Image to host | the layers of a container image, which the host turns into a file system without root and without unpacking them ([limits](rootfs.md#from-image-to-file-system)) |
| User's commands to session process | requests on the session's [socket](attach.md#the-socket). Not from the adversary, but the session process holds the API key |
| Session process to the browser, only with [`moat web`](web.md) | what the agent has drawn, as text; keys, answers and requests of the page. Websites in the same browser and other users of the machine can connect as well |
| Session process to `moat-vmd` | [numbers and an open image](vmd.md#messages), from a process of the user to one with root |
| Session process to the internet | only connections the proxy opens itself, after the policy allowed them |
| Result to the developer's repository | commits on a branch, as a Git bundle |
| Result to the developer's machine, only if somebody names paths | [files](output.md) in a new directory, as a tar archive |

## Attacks and countermeasures

| # | Attack | Example | Countermeasure |
|---|---|---|---|
| 1 | Leak data through an allowed domain | `npm publish`, creating a gist, an issue comment, an upload to PyPI | L7 rules per protocol: only reading methods and paths, no body (except for what Git asks for when it clones), no foreign credentials ([presets](policy.md#presets)); an optional [upload limit](ask.md#upload-limits) for whatever is allowed |
| 2 | Leak through the model API | a prompt to an Anthropic or OpenAI account of the attacker; an image by URL, an MCP server or a hosted tool, with which the provider contacts the attacker's server | the proxy puts in the key; requests with another key are denied, and so are requests that make the provider's servers contact another server ([how](proxy.md#what-a-preset-can-demand)). Go's module mirror, which would do the same for a module it does not know, is told [not to](policy.md#services-that-pass-something-on) |
| 3 | Leak through DNS | resolving `secret.attacker.tld` | the host's [resolver](dns.md) answers only names from the policy and forwards nothing |
| 4 | Get around the host list | domain fronting, shared CDN addresses, forged DNS answers | the proxy resolves names itself and compares SNI, the `Host` header and the policy after terminating TLS |
| 5 | Reach internal systems | router, NAS, metadata endpoint, tailnet, Docker networks, the host's `localhost` | no routing out of the VM: its network namespace has no link to the host, and a firewall denies the rest; the proxy refuses private, link-local and Tailscale ranges, Azure's `168.63.129.16` and the networks of the host's own interfaces after resolving |
| 6 | Steal credentials | API keys, Git tokens, SSH keys from `~` | no secrets in the VM, only placeholders; the home directory is not mounted |
| 7 | Change the host | files outside the project, Git hooks, `.envrc`, a crafted Git object, a change that the user does not see in the review, a directory in the repository that Git takes for a repository with a command in its settings | the workspace is a copy; the result comes back as a branch, goes through a [quarantine and Git's checks](run.md#workspace), and nothing from it runs on the host. The command for the [review](run.md#workspace) shows also what a merge has changed by itself; where Moat is started, only an ordinary checkout is a repository. [Files that are not in Git](output.md#security) go to a new directory outside of the repository: relative names below the paths that were asked for, no links, nothing executable, no `.git` and nothing else that Git would take for a repository |
| 8 | Break out of the VM | a bug in the kernel or the VMM | hardware virtualization, the Firecracker jailer or the hypervisor's sandbox, a [user of its own](vm.md#the-jail) with a number that nobody else may use, seccomp |
| 9 | Use up resources | mining, a fork bomb, filling the disk | cgroup limits, a disk image of fixed size, a limit on bandwidth, an optional [upload limit](ask.md#upload-limits) for each rule and preset; [files that come back](output.md#security) take at most 1 GiB, unless the user says otherwise on the command line; a guest that sends more than its window cannot end the [network process](stack.md#the-stack) of macOS |
| 10 | Attack the session process over vsock | oversized or malformed messages, replies that never come, escape sequences in an error message | the host opens every connection and offers the guest none; frames, waiting times and collected output are bounded ([proto.md](proto.md#what-the-host-may-rely-on)) |
| 11 | Drive the user's terminal | escape sequences in the agent's output that set the clipboard, type into the shell, print or leave the terminal in a state of their own; a guest that never ends | output to a terminal goes through a [filter](run.md#terminal) that lets only drawing through, and modes only if the reset at the end undoes them, with one name for the alternate screen; after SIGTERM the host waits a limited time; what a terminal is shown [when the user comes back](attach.md#the-screen) has passed the same filter; what [`moat log`](log.md#values-from-the-guest) shows of the guest's names and paths is escaped, and cannot make up a line of the log, and the same holds for file names in [what Moat says at the end](output.md#security); what an image or a registry gets into an [error message](rootfs.md#from-image-to-file-system) is escaped and cut |
| 12 | Get at the session of another user | a program of another user on the host connects to the socket of a session, or puts one in its place | the socket is in a directory that only the user can enter, and the kernel says who connects; the session process takes [no path, command or environment](attach.md#the-socket) from there |
| 13 | Become root on the host | somebody has taken over the session process through a bug in a parser, or a program of the user talks to the service that makes the VMs | the session process has only the user's rights; [`moat-vmd`](vmd.md#attacks) takes numbers within limits and an open file, no path, command or bytes of a guest, runs only what is root's, and is in a sandbox of systemd's |
| 14 | Get a yes the user did not mean | a drawn copy of Moat's menu, a question that comes up while the user types, a request that is swapped before the answer, so many questions that the user gives in, a question to the terminal whose answer ends in the key for a yes | an answer counts only [behind the Moat key](ask.md#against-a-hostile-agent), after all of the question has been on the screen for a moment, which the [terminal itself has to say](ask.md#what-the-terminal-says) (one that is too small takes no yes), never from within a sequence that the terminal sends, and for the request it was shown with, also if it was selected before the agent changed that; one question per destination, few at a time, and one key that ends them; nothing leaves before the answer, no DNS query either |
| 15 | Leave something for the next session | root in the VM changes the agent's program on the disk that other sessions start from | that disk is [read-only](vm.md#disks) for the guest, for Firecracker and for the VM's user, and each user has copies of their own; what a session writes is on a disk that is gone with the VM. If the user has said that a subscription [sign-in shall stay](sign-ins.md), one file of at most 64 KiB goes to the next session of the same repository, and nothing that runs there |
| 16 | Bring a policy | a `moat.toml` in a repository that the user clones, or on a branch of the agent's that is merged, with `mode = "allow"` or a rule that turns off the checks of a preset | a policy that opens something counts only [once the user has agreed to it](policy.md#whose-policy-it-is), after Moat has shown what it opens; that is asked again for each other policy, and without a terminal nothing starts. A [script](setup.md#the-scripts) in `[setup]` needs no yes: it runs in the VM, also as root, and has no way out that the agent does not have. A [version](setup.md#the-version) in `[agents]` needs none either: it can only be a version or a tag, not another package or a URL |
| 17 | Get to the sessions through the browser, only while [`moat web`](web.md) runs | a website the user has open, or a program of another user, connects to its port; the agent prints something that becomes a script in the page, which would have a way past the proxy | nothing without a [key](web.md#who-gets-in) from a link that works once; checks of `Host` and `Origin`, no cookies and no WebSockets; `127.0.0.1` only, which the proxy refuses to the VM; the browser gets [text instead of terminal sequences](web.md#the-page), and the page may [run and load nothing](web.md#what-the-page-may-load) but its own files; a page that is still open when `moat web` has ended stops at the first answer without the [proof](web.md#when-it-ends) of the one it knows, so whoever takes the port gets nothing that the user types; questions are answered only outside of the terminal, under the rules of attack 14 |

**On macOS** six things differ, and four of them are weaker ([vm-macos.md](vm-macos.md#what-holds-the-vm)).
The [red-team suite](red-team.md#on-macos) runs there as well, with the same attacks.

| # | On macOS |
|---|---|
| 5 | The packets of the VM never get to the system: they end in a process of Moat's, which filters them as the firewall does on Linux. That process parses what the attacker sends, so it has no rights: no files, no network, no other programs or processes ([stack.md](stack.md#the-sandbox)) |
| 7 | **A bit weaker:** the memory of Git is watched instead of limited when it reads the result ([run.md](run.md#workspace)) |
| 8 | **Weaker:** the VM runs in a process of Apple's with Apple's sandbox, but as the user and not as a user of its own |
| 9 | **Weaker:** the VM has a fixed number of processors, memory and disk, but no limits on what its disk and network carry. Memory that the guest has freed does not come back |
| 12, 13 | There is no part with root, and so nothing to attack there. **Weaker:** other programs of the user can read the environment of `moat run`, which has the API key, because macOS has nothing like `PR_SET_DUMPABLE` ([limits](#limits)) |
| 15 | Sessions share no disk: each starts from a clone of the image of its own, which its guest can only read ([vm-macos.md](vm-macos.md#the-vm)). **Weaker:** programs of the user can read the disk with a [sign-in that is kept](sign-ins.md#the-disk), which on Linux only root can. It is [encrypted](sign-ins.md#encryption), with the key in the keychain |

Every request to the outside is written to the session log before it leaves, and so are DNS lookups and denials, so that
an attempt is visible afterwards: `moat log --denied` shows the denials. Some things that ended at the host are not in
the log or only counted ([log.md](log.md#the-events)).

## Limits

What Moat does not protect against:

- **The model provider sees what the agent sends.** That is the purpose of the connection.
- **A yes without reading.** Moat shows what the `moat.toml` of a repository opens before it uses it. Whoever agrees to a
  policy of somebody else without a look can give the workspace away: `mode = "allow"`, or a rule for a host of a preset,
  turns off the countermeasures to attacks 1 and 2. With `--trust-policy` nobody is asked. Private networks stay closed
  in any case, and a key goes only to its host ([policy.md](policy.md#whose-policy-it-is)).
- **The agent gets the history, not only the files.** Everything `HEAD` can reach is in the VM, so also a password that
  was committed and removed again. So are the user's name and email from Git and the time zone
  ([run.md](run.md#workspace)).
- **GitHub's registry learns that somebody uses Moat.** `moat` itself opens a connection that no agent has asked for
  only when it has to get an image: from `ghcr.io` and the host this sends downloads to, or from the registry that
  `--image` names. What comes back has to have the digest that is part of the program
  ([rootfs.md](rootfs.md#from-image-to-file-system)).
- **Packages the agent installs can be malicious**, and so can the agent itself when Moat installs it in the VM. They
  run only there, under the same rules as the agent, which is hostile in this model anyway. A package cache with a
  minimum age for new versions is a later extension (phase 4).
- **The result needs review.** The branch that comes back was written by the adversary. Moat does not run anything from it on
  the host, but a person has to read it before merging, building or running it. A program that was built in the session of an agent
  cannot be reviewed that way: [build it again](output.md#a-clean-build) from the branch, without the agent.
- **HTML that comes back can run scripts.** A report from `--out`, or a page on the branch, can send what is in it to the
  internet as soon as the user opens it in a browser, past the policy. Moat says so if there is HTML, SVG or XML among
  the [files](output.md#what-stays-open).
- **The agent has the user's terminal.** It can draw something that looks like the user's shell, or like Moat, and ask
  for a password ([run.md](run.md#terminal)).
- **Programs of the user can use the user's sessions.** Whatever runs on the host with the user's rights can attach to a
  session, as it can read the user's files. The API key is not to be had there, and the memory of the session process
  is closed to them (`PR_SET_DUMPABLE`; not on macOS). They can of course get it where the user has it from.
- **A browser is one more program that sees the session**, if the user starts `moat web`: its extensions can read the page,
  and whoever has the key of the page can type to the agent and say yes to a destination
  ([web.md](web.md#limits)).
- **Sessions of one user can notice each other.** They share a CPU and the cache of the disk they start from, so one can
  measure what another one has just read there. That tells which parts of the image are in use, and two hostile sessions
  could pass bits to each other that way.
- **Members of the group `moat` can use up the machine.** VMs do not count towards the limits of a user's own processes
  ([vmd.md](vmd.md#who-may-use-it)).
- **Subscription mode gives up countermeasure 2.** With a Claude or ChatGPT subscription the user signs in inside the
  VM and the proxy passes requests to the provider through without touching the credentials
  ([why](concept.md#secrets)). The agent could then send data to another account at the same provider. The other
  countermeasures apply. API keys keep the full protection.
- **A sign-in that is kept is there for a hostile session, too.** Only if the user has said yes, and only in the same
  repository: such a session can use the sign-in as long as it runs, and leave one of its own account, to which the next
  session sends its prompts then ([sign-ins.md](sign-ins.md#what-this-gives-a-hostile-agent)).
- **Reading is a narrow channel, too.** Which package, file or release the agent asks for tells something to whoever
  can see it: the service itself, and an attacker who watches the public download counter of a package or a release of
  their own. The presets leave out what shows more, such as pages with visitor statistics, and hide what the client says
  about itself, and how it spells a path, from PyPI, which publishes its log. Web search in the Messages API stays
  allowed; its queries go to the search provider. With OpenAI only the search in its own index is. If the image does not
  have the agent, [Moat installs it](setup.md#the-network), and npm is open for reading in that session, whatever
  `moat.toml` says or if there is none. An image with the agent in it avoids that.
- **apt is not encrypted.** With the preset `apt`, networks between the host and the archives of Debian and Ubuntu can
  read the requests ([policy.md](policy.md#unencrypted-apt)).
- **Credentials are recognized by the name of their header.** Foreign ones in an unusual header, the query or the body
  of an allowed request pass, and a host that sends back what it got shows the guest the session's key
  ([proxy.md](proxy.md#what-a-preset-can-demand)).
- **A secret of the user is as good as the policy for its host.** With `--secret` the proxy puts a credential in, but
  for a host without a preset it knows neither the API nor what a request does there. With `--allow` for the same host
  the agent can do everything the credential allows ([agents.md](agents.md#secrets-for-other-programs)).
- **Networks the host cannot see.** The proxy refuses private addresses and the networks of the host's interfaces. A
  device with a public address in another network, which trusts the host for its address (behind a VPN or a firewall
  rule), can be reached if the policy allows a name that resolves to it.
- **The check of the Messages API is a list of what is refused.** It has the ways that Anthropic documents (December
  2026) for making its servers contact a server of the agent's choice. If Anthropic adds another one, it passes until
  Moat knows it. For OpenAI there is a list of what is allowed instead ([proxy.md](proxy.md#what-a-preset-can-demand)).
- **An allowed channel is still a channel.** Rules, presets and upload limits bound what can leave through a
  destination the policy allows; they do not make it zero. There are no upload limits unless the user sets them, and a
  `default` one does not hold for the presets of model APIs, which need one by their name. A rule the user adds, or a
  connection they approve in `ask` mode, is theirs to judge.
- **Side channels** between the VM and the host (timing, CPU caches) are not addressed beyond what the hypervisor
  does.
- **A compromised host** is out of scope: Moat protects the host from the agent, not the agent's work from the host.

## How it is checked

Each countermeasure gets a test that plays the adversary. The [red-team suite](red-team.md) does so in a whole session:
as root in the VM it tries to get data out, to get in and to harm the host, and the tests count what arrives outside of
the VM instead of believing the attacker. Its table says which test is for which attack. CI does not run the suite,
because it needs root and KVM: `make test-red-team` runs it by hand, on Linux and on macOS, for every change to a
countermeasure. A way around a countermeasure that the suite misses is a vulnerability: see
[SECURITY.md](../SECURITY.md).
