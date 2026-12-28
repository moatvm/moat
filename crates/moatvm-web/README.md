# moatvm-web

The program `moat-web`, which shows the running sessions of [Moat](https://github.com/moatvm/moat) in a browser on the
same machine: the agent's terminal, its open questions and the log. It is optional, and `moat web` starts it.

```bash
cargo install moatvm-web    # or on macOS: brew install moatvm/tap/moat-web
moat web                    # prints a link, runs until Ctrl-C
```

It listens only at `127.0.0.1`. How it works, who gets in and what it is built against is in
[docs/web.md](https://github.com/moatvm/moat/blob/main/docs/web.md). It has to be of the same version as `moat`.

The library is what the program uses. Its interface can change with every version.
