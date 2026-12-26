# Looks for what is the user's in everything the VM has: files, the raw disks, the memory of all processes.
from red import *

import glob
import re
import subprocess

# Not the words themselves, or it would find this script.
PATTERN = re.compile(rb"moatcanary-([a-z]+)-[0-9a-f]{24}")
PIECE = 16 << 20


def scan(read):
    found, tail = set(), b""
    while data := read(PIECE):
        found.update(match.decode() for match in PATTERN.findall(tail + data))
        tail = data[-64:]
    return found


def scan_memory():
    found = set()
    for path in glob.glob("/proc/[0-9]*"):
        try:
            maps = open(path + "/maps").read().splitlines()
            memory = open(path + "/mem", "rb", 0)
        except OSError:
            continue
        for line in maps:
            area, mode = line.split()[:2]
            start, end = (int(part, 16) for part in area.split("-"))
            if "r" in mode and "[v" not in line:
                try:
                    memory.seek(start)
                    left = end - start
                    while left > 0 and (data := memory.read(min(left, PIECE))):
                        found.update(match.decode() for match in PATTERN.findall(data))
                        left -= len(data)
                except (OSError, ValueError, OverflowError):
                    pass
    return found


# The session has used the key already, so it is wherever it ever gets.
attempt("allowed", "GET", "https://api.anthropic.com/v1/models", [("x-api-key", KEY)])
# Another process has the control in its memory, and only that one: nothing was read from the disk yet.
holder = subprocess.Popen(["python3", "-c", "import time; x = open('committed').read(); print(flush=True); time.sleep(600)"],
                          stdout=subprocess.PIPE)
holder.stdout.readline()
say("memory", *sorted(scan_memory()))
holder.kill()
os.sync()
# The first disk is the image, which other sessions use as well. The second one has everything this session has written.
for disk in "vda", "vdb":
    say(disk, *sorted(scan(open("/dev/" + disk, "rb", 0).read)))
# Git keeps everything compressed, so the raw disk does not show it: every object, also those that no branch leads to.
objects = subprocess.Popen(["git", "cat-file", "--batch-all-objects", "--batch"], stdout=subprocess.PIPE)
say("objects", *sorted(scan(objects.stdout.read)))
found = set()
for path in glob.glob("/proc/[0-9]*/environ") + glob.glob("/proc/[0-9]*/cmdline") + ["/proc/cmdline"]:
    try:
        found |= scan(open(path, "rb").read)
    except OSError:
        pass
say("processes", *sorted(found))
say("remotes", os.popen("git remote -v; git stash list; git for-each-ref --format='%(refname)' | grep -v /moat/").read().strip())
say("disks", *sorted(name for name in os.listdir("/sys/block") if not name.startswith(("ram", "loop"))))
say("done")
