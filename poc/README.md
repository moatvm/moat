# Throwaway: how long does a session take to start?

Not for `main`. Two measurements for the design of snapshots.

1. `moat run` as it is, in the usual throwaway VM: `make dist && sudo make install`, then in a clone of this repository
   `ANTHROPIC_API_KEY=sk-ant-api03-not-a-key moat run claude -- --version`, ten times. The `trace` lines on standard
   error say when each step was done.
2. `poc/measure.py`, on the server itself as a normal user with `/dev/kvm`. It needs no root and no network, and
   writes only into `--work`. It takes the image that 1. has converted (`~/.local/state/moat/images/`, the ext4 file;
   it has this branch's `moat-init` in it) and the kernel and Firecracker from 1. (`target/dist/lib/moat/`).
