# Agents, commands and images

`moat run` starts more than Claude Code: Codex, a shell, or any program in an image of your own. All of them run in the
same session ([run.md](run.md)): the microVM, the policy, the workspace as a clone, the result as a branch. What differs
is the command, the environment, the image, and which credentials the proxy puts in.

```bash
moat run claude                                   # Claude Code
moat run codex                                    # Codex
moat run shell                                    # a shell, to look around or to try a policy
moat run claude --agent-version 2.1.352           # a certain version of it
moat run claude --setup ./my-setup.sh             # with a script of your own before the agent starts
moat run --policy npm -- npm test                 # any program, without an agent
moat run --image ./my-image --allow api.mistral.ai \
    --secret MISTRAL_API_KEY=api.mistral.ai -- vibe   # another agent, with its key outside of the VM
```

## What Moat knows about whom

| | `claude` | `codex` | `shell` | `-- <command>` |
|---|---|---|---|---|
| Image, unless `--image` names one | [Moat's](#images) | the same | the same | the same |
| If the image does not have it | [installed](#an-image-without-the-agent) from npm | the same | – | – |
| Command | `claude` and what follows `--` | `codex` and what follows `--` | `bash`, or `sh` if there is none | what follows `--` |
| API key, from the environment | `ANTHROPIC_API_KEY` | `OPENAI_API_KEY` | – | – |
| Preset that is always there | `anthropic` | `openai` | – | – |
| With `--subscription` | `anthropic:subscription` | `openai:subscription` | – | – |

An agent gets the preset of its own provider and only that one. If `moat.toml` names a preset of another model provider,
because several agents are used in the repository, it is left out: it would only be one more way out. Its hosts are
denied then, also in the mode `allow`. `--policy` can add it. A shell and a command get what `moat.toml` and `--policy`
say; of two presets that exclude each other, the one from `--policy` wins.

## Codex

Codex works behind the proxy, but not with its defaults (tried with 0.180). So Moat puts settings into
`/etc/codex/config.toml` in the VM, the file for the whole system. What the user of the image has in
`~/.codex/config.toml` and what follows `--` wins over it. Only the web search is in `/etc/codex/requirements.toml`,
over which nothing wins. An image that has this file keeps its own, which then needs the line
`allowed_web_search_modes = ["cached"]` as well.

| Setting | Why |
|---|---|
| a provider of its own, `moat`, for the same API, with `supports_websockets = false` | Codex tries a WebSocket first, six times. The proxy lets none through, because it could not check what is sent on it. |
| `enable_request_compression` off | With a subscription Codex compresses requests, and the proxy has to read them. |
| analytics, feature gates, tips, plugins, apps and the update check off | They contact `ab.chatgpt.com`, `chatgpt.com` and GitHub, which the policy denies. |
| `sandbox_mode = "danger-full-access"` | The VM is the sandbox. The one of Codex would forbid commands the network, also what the policy allows. |
| web search only `cached` or off | With full access Codex searches live, even if its settings say `cached`, and the proxy would refuse [every request](#the-preset-openai) with that. |
| `/work` is trusted | It is the user's own repository, and what it can start runs in the VM. |

One request cannot be turned off by a setting: at its start the terminal interface loads a tip of the day from
`raw.githubusercontent.com`. Moat adds a rule to the policy that denies exactly that.

Whether Codex asks before it does something is still up to the user (`-- --ask-for-approval never`).

### The preset `openai`

| Host | Allows |
|---|---|
| `api.openai.com` | `POST /v1/responses`, `/v1/responses/compact` and `/v1/responses/input_tokens` with a checked body, `GET /v1/models/**` |

Only the session's key gets through, as with Anthropic. Everything else of the API is closed: files, stored responses,
batches, containers, administration, and the older Chat Completions, which Codex does not use.

**The body is checked**, because OpenAI's servers can contact others for a request. That is a leak the proxy cannot see.
Here the check is a list of what is allowed, not of what is forbidden, because there are many tools and new ones come:

- **Tools** may be `function`, `custom`, `namespace`, `tool_search`, `apply_patch`, `local_shell` and
  `image_generation`, wherever in the request they are declared. These run in the VM or contact nobody. So there is no
  `mcp` (with `server_url` or a connector), no hosted shell and no code interpreter (containers that can have a
  network).
- **`web_search`** only with `external_web_access: false`, which is what Codex sends in this session. It searches
  OpenAI's index. Live search can open a page the agent names, which is the same as sending data there.
- **Images and files** only as data in the request or as the ID of an uploaded file: every field whose name ends in
  `_url` has to be a `data:` URL.
- **No stored prompt** (`prompt`): what is in it is not in the request.

### With a ChatGPT subscription

`moat run codex --subscription`: the user signs in inside the VM, as with Claude. Moat never sees, takes or keeps the
credentials. They are gone with the session, unless the user has said that Moat shall [keep them](sign-ins.md) on a
disk of the VM for the next one. The way that works without a browser in the VM is the device code
(`codex login --device-auth`, which the user has to allow once in the security settings of ChatGPT).

| Host | Allows |
|---|---|
| `chatgpt.com` | under `/backend-api/codex/`: `POST responses` and `responses/compact` with a checked body, `GET models`; `GET /backend-api/wham/accounts/check`, `/wham/settings/user` and `/wham/usage` |
| `auth.openai.com` | `POST /api/accounts/deviceauth/usercode`, `/api/accounts/deviceauth/token`, `/oauth/token` |

As with `anthropic:subscription`, the credentials pass through unread, so an agent could use another account
([threat-model.md](threat-model.md#limits)). The check of the body stays. A workspace whose data ChatGPT keeps at
another host than `chatgpt.com` does not work: the preset does not know that host.

## Secrets for other programs

`--secret NAME=HOST` takes the variable `NAME` from the environment of `moat run`. In the VM it has a placeholder,
and the proxy puts in the value, only for `HOST` and only over HTTPS. It does so in the headers that APIs use for keys:
`Authorization` (alone or as `Bearer`), `X-Api-Key`, `Api-Key` and `X-Goog-Api-Key`. `NAME=HOST:HEADER` names another
one and allows only that.

- **It allows nothing.** A key says who somebody is, not what they may do: with `--secret GITHUB_TOKEN=api.github.com`
  and the preset `github-read`, the agent reads with the token but does not write. What may be reached is said by the
  policy. If it has nothing for the host, Moat says so.
- **`--allow HOST`** allows everything at a host over HTTPS, for this session. It comes after the rules in `moat.toml`,
  so a `deny` there stays one, and before the presets. For less than everything there are
  [rules](policy.md#fields-of-a-rule).
- **Which variable goes to which host is never in `moat.toml`.** The file is part of the repository, and somebody
  else's repository could have the user's keys sent to a host of its own.
- **Other keys for that host are refused**, as everywhere where the session has a secret. The body is not checked: Moat
  does not know the API.
- **Tokens of subscriptions are refused**, by how they begin and by the hosts they are for.
- The value goes to the session process the way the API key does, never among arguments or in an environment.

A host that sends back what it got shows the guest the value ([proxy.md](proxy.md#what-a-preset-can-demand)).

## Images

Without `--image` a session starts from `ghcr.io/moatvm/base`, made from [`images/Dockerfile`](../images/Dockerfile):
Debian with Git, Node, Python and a C compiler, for x86_64 and arm64. Moat downloads it the first time, about 230 MB,
and keeps it [as long as it is used](housekeeping.md#by-themselves). Its digest is part of the program, so the registry
can only refuse to deliver it, and every version of Moat has one image. There is no agent in it.

### An image without the agent

Then Moat installs the agent in the VM, with `npm install -g`, in every session:

| Started with | Image has the agent | Image has npm | What happens |
|---|---|---|---|
| `moat run claude` or `codex` | yes | does not matter | the agent of the image runs, nothing is installed, npm stays closed |
| | no | yes | Moat installs it in the VM, in every session |
| | no | no | the session ends before the VM starts, and says that the image needs the agent or npm |
| `moat run shell`, `moat run -- <command>` | does not matter | does not matter | nothing is installed |

- **The version** is the `latest` on npm. `--agent-version 2.1.352`, or `[agents]` in `moat.toml`, says
  [another one](setup.md#the-version).
- **It costs a download at every start**, and nothing of it is kept:

  | | Download | On the VM's disk |
  |---|---|---|
  | Claude Code 2.1.352 | 162 MB | 306 MB |
  | Codex 0.180.0 | about 163 MB | 417 MB |

  With a fast connection that takes 5 s, with 100 Mbit/s about 15 s.
- **The session may read packages from npm then**, to its end and also without a `moat.toml`: the preset
  [`npm`](policy.md#presets) is on, which `moat run` says. Publishing stays closed. If a rule in `moat.toml` denies
  reading from `registry.npmjs.org`, that rule wins, and the session does not start.

To avoid all of this, use an image that has the agent. How the installation works, and how scripts of your own run after
it, is in [setup.md](setup.md).

### An image of your own

is an ordinary image. It can be based on Moat's. This one has Go and a version of the agent that you choose, so nothing
is installed when a session starts:

```dockerfile
FROM ghcr.io/moatvm/base:20261227-2
USER root
RUN apt-get update && apt-get install -y --no-install-recommends golang && npm install -g @anthropic-ai/claude-code@2.1.352
USER agent
```

```bash
docker buildx build --output type=oci,tar=false,dest=my-image .      # Docker
podman build -t my-image . && podman save --format oci-dir -o my-image my-image     # Podman
moat run claude --image ./my-image
```

`--image` takes the name of an image in a registry (`node:24`), or a directory with an image as Docker and Podman write
it. A directory begins with `.` or `/`; `oci:my-image` is the same. An image in a registry has to be public.

**Moat builds no images.** A `Dockerfile` in the repository can be changed by the agent, and a build runs on the
machine of the user, in Docker's containers with Docker's network, outside of everything Moat protects. Whoever builds
one looks at it first.

The image needs a shell with the usual tools (`find`, `sed`), Git 2.28 or newer, and the program, or npm if that is an
agent. Its user may be root, but Claude Code does not run without permission prompts then. Nothing in it has to know
about Moat. Without `fallocate` no space on the disk is set aside for the result.

## Not here yet

- More agents with a profile of their own. OpenCode and others work as a command.
- Private registries.
