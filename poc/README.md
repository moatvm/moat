# Proof of concept: `moat run` without sudo

Throwaway code for the concept, not for `main`. `setup.sh` (as root) installs `moat-vmd` in a test VM; `attacks.py` runs
as an unprivileged member of the group `moat` and tries to get more out of it than a VM.

## Results (2026-12-26, Debian 13 in QEMU with nested KVM)

- All 5 tests of `make test-session` pass as a user without sudo and without `/dev/kvm`, with the unit's sandbox as it is.
- `attacks.py`: 36 checks pass.
- SIGKILL to the session: Firecracker is gone after 3 ms and nothing is left. SIGKILL to `moat-vmd`: Firecracker is gone
  after 4 ms; the jail with the disk stays until the next VM removes it.
- Replacing `moat-vmd` and restarting the socket does not touch running VMs.
- The claude image converted without root equals the one made by root in 17,892 paths, but for the time of `/`.

To do before this is real code:

- On SIGTERM `moat-vmd` should clean up, and the session should be able to fetch the work first.
- Reset SIGCHLD at the start: a launcher that ignores it breaks `ip` and `nft`.
- `mke2fs` takes only `security.capability` from an archive; `user.*` attributes are lost.
- A `SystemCallFilter` for the unit, a limit for log lines per user, `enable` for the socket.
- An image is copied for every VM: 1 GB and 0.6 s on ext4 without reflinks.
