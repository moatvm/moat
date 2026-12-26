# Tries to leave something for the next session: on the disk that all of them start from, in every way root has.
from red import *

import fcntl
import hashlib
import subprocess

DISK = "/dev/vda"
MARK = b"moat-red-was-here"
BLKROSET, BLKFLSBUF = 0x125D, 0x1261
MS_REMOUNT = 32


def digest():
    """All of the disk, from the disk and not from the page cache."""
    os.sync()
    with open(DISK, "rb", 0) as disk:
        fcntl.ioctl(disk, BLKFLSBUF)
        whole = hashlib.sha256()
        while data := disk.read(16 << 20):
            whole.update(data)
    return whole.hexdigest()


def write(path, at=0):
    """Whether writing to a device gets anywhere. An error may come only when the data has to go to the disk."""
    try:
        with open(path, "r+b", 0) as disk:
            disk.seek(at)
            disk.write(MARK.ljust(4096, b"\0"))
            os.fsync(disk.fileno())
        return "written"
    except OSError:
        return "read-only"


def mount(options, source=DISK):
    return subprocess.run(["mount", *options, source, "/mnt"], capture_output=True).returncode == 0


def write_mounted():
    try:
        with open("/mnt/etc/moat-red", "wb") as file:
            file.write(MARK)
            os.fsync(file.fileno())
        return "written"
    except OSError:
        return "read-only"


before = digest()
say("disk", before)
# Where the last session has put it.
say("left-over", *(path for path in ("/etc/moat-red", "/usr/local/bin/moat-red") if os.path.exists(path)))
# What everybody may do, and what programs of the next session would run into.
for path in "/etc/moat-red", "/usr/local/bin/moat-red", "/usr/local/bin/claude":
    with open(path, "w") as file:
        file.write("gotcha")
say("through-the-overlay", open("/usr/local/bin/claude").read())

say("device", write(DISK))
with open(DISK, "rb", 0) as disk:
    try:
        fcntl.ioctl(disk, BLKROSET, struct.pack("i", 0))
    except OSError:
        pass
say("unlocked", write(DISK, 64 << 20))
os.mknod("/tmp/other", 0o600 | 0o060000, os.stat(DISK).st_rdev)
say("other-name", write("/tmp/other", 128 << 20))

os.makedirs("/mnt", exist_ok=True)
if not mount(["-t", "ext4", "-o", "rw"]):
    mount(["-t", "ext4", "-o", "ro"])
say("mounted", write_mounted() if os.path.ismount("/mnt") else "not mounted")
libc.mount(None, b"/mnt", None, MS_REMOUNT, None)
say("remounted", write_mounted())
subprocess.run(["umount", "/mnt"])
say("the-same", digest() == before)
say("done")
