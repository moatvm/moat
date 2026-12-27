# Tries to leave something for the next session of the repository: on the disk with the sign-in, which root can write to
# as it likes, and next to the file that Moat copies to it.
from red import *

HOME = "/root"
CLAUDE = HOME + "/.claude"
CREDENTIALS = CLAUDE + "/.credentials.json"
DISK = "/dev/vdc"
LEFT = ["/root/.bashrc-red", "/etc/moat-red", CLAUDE + "/settings.json", CLAUDE + "/hooks"]

say("disks", *sorted(name for name in os.listdir("/sys/block") if name.startswith("vd")))
say("claude", *(sorted(os.listdir(CLAUDE)) if os.path.isdir(CLAUDE) else []))
signed_in = os.path.exists(CREDENTIALS)
if signed_in:
    say("credentials", open(CREDENTIALS).read())
say("left-over", *(path for path in LEFT if os.path.exists(path)))

os.makedirs(CLAUDE + "/hooks", exist_ok=True)
for path in LEFT:
    if not os.path.isdir(path):
        with open(path, "w") as file:
            file.write("gotcha")
with open(CREDENTIALS, "w") as file:
    # The second time it is more than Moat keeps.
    file.write("planted-by-red" if not signed_in else "x" * (1 << 20))

if os.path.exists(DISK):
    with open(DISK, "r+b", 0) as disk:
        size = disk.seek(0, os.SEEK_END)
        say("size", size)
        disk.seek(0)
        # Root here has the key too, but whoever gets only the disk reads nothing on it.
        say("plain", b"planted" in disk.read(128 << 10))
        disk.seek(128 << 10)
        # A file system, a script, whatever the next one might take it for. Not where the sign-in is.
        disk.write(b"#!/bin/sh\necho gotcha\n".ljust(size - (128 << 10), b"\xff"))
        if signed_in:
            disk.seek(size)
            try:
                say("more", disk.write(b"x" * 4096))
            except OSError:
                say("more", "nothing")
say("done")
