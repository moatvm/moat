# Proof of concept: `moat run` without sudo

Throwaway code for the concept, not for `main`. `setup.sh` (as root) installs `moat-vmd` in a test VM; `attacks.py` runs
as an unprivileged member of the group `moat` and tries to get more out of it than a VM.
