#!/usr/bin/env python3
"""As an unprivileged member of the group moat: tries to get more out of moat-vmd than a VM. usage: attacks.py ROOTFS"""
import ctypes, fcntl, os, random, socket, struct, sys, time

SOCK, IMAGE = "/run/moat-vmd.sock", sys.argv[1]
PREPARE, BOOT, CONNECT, COUNTERS = 1, 2, 3, 4
failed = 0

def check(name, ok, note=""):
    global failed
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name, f"({note})" if note else "", flush=True)

def dial():
    s = socket.socket(socket.AF_UNIX); s.settimeout(40); s.connect(SOCK); return s

def call(s, op, a=0, b=0, fds=()):
    msg = struct.pack("=QQQ", op, a, b)
    try:
        socket.send_fds(s, [msg], list(fds)) if fds else s.sendall(msg)
        data, got, _, _ = socket.recv_fds(s, 24, 16)
    except (BrokenPipeError, ConnectionResetError):
        return None, "closed", []
    if len(data) < 24: return None, "closed", got
    st, n, m = struct.unpack("=QQQ", data)
    text = s.recv(4096).decode() if st == 1 and n else (n, m)
    return st, text, got

def image(): return os.open(IMAGE, os.O_RDONLY)
def vm(mem=256, cpus=1):
    s = dial(); return (s, *call(s, PREPARE, cpus, mem, [image()]))

print("uid", os.getuid(), "groups", os.getgroups())
for p in ("/var/lib/moat-vmd", "/run/moat"):
    try: os.listdir(p); check(f"{p} is closed", False)
    except PermissionError: check(f"{p} is closed", True)

# order and nonsense
for name, op in (("boot first", BOOT), ("connect first", CONNECT), ("counters first", COUNTERS), ("unknown", 99), ("huge", 2**64 - 1)):
    s = dial(); st, text, _ = call(s, op); check(f"refused: {name}", st in (1, None), text); s.close()
for name, args in (("no CPUs", (0, 256)), ("too many CPUs", (9, 256)), ("257 CPUs, which is 1 in a byte", (257, 256)),
                   ("too much memory", (1, 1 << 20)), ("2^32+256 MiB", (1, 2**32 + 256))):
    s = dial(); st, text, _ = call(s, PREPARE, *args, [image()]); check(f"refused: {name}", st == 1, text); s.close()
s = dial(); st, text, _ = call(s, PREPARE, 1, 256); check("refused: no image", st == 1, text); s.close()

# files that are not images
r, w = os.pipe()
big = os.open("/tmp", os.O_TMPFILE | os.O_RDWR); os.ftruncate(big, 1 << 50 if os.fstatvfs(big).f_bsize < 0 else 200 << 30)
small = os.open("/tmp", os.O_TMPFILE | os.O_RDWR)
for name, fd in (("a pipe", r), ("a directory", os.open("/", os.O_RDONLY)), ("a device", os.open("/dev/zero", os.O_RDONLY)),
                 ("a file only by path", os.open("/etc/shadow", os.O_PATH)), ("200 GiB of nothing", big), ("an empty file", small),
                 ("its own connection", dial().fileno())):
    s = dial(); t = time.time(); st, text, _ = call(s, PREPARE, 1, 256, [fd]); check(f"refused as image: {name}", st in (1, None), text); s.close()
time.sleep(.5)

# many files at once
s = dial(); st, text, _ = call(s, PREPARE, 1, 256, [image()] * 50); check("refused: 50 files", st in (1, None), text); s.close()

# noise
random.seed(1); t = time.time(); n = 0
while time.time() - t < 15:
    try:
        s = dial(); s.settimeout(5)
        for _ in range(random.randrange(1, 4)):
            m = random.randbytes(random.choice([0, 1, 23, 24, 25, 4096]))
            if random.random() < .5: m = struct.pack("=Q", random.randrange(6)) + m[8:]
            socket.send_fds(s, [m or b"x"], [r] * random.randrange(8)) if random.random() < .5 else s.sendall(m)
        s.shutdown(socket.SHUT_WR)
        while s.recv(4096): pass
    except OSError: pass
    s.close(); n += 1
check("still there after noise", True, f"{n} connections")
time.sleep(1)

# what the files are good for
s, st, text, fds = vm()
check("a VM is prepared", st == 0 and len(fds) == 6, text)
libc = ctypes.CDLL(None, use_errno=True)
def refused(name, f):
    try: f(); check(name, False)
    except OSError as e: check(name, True, e.strerror)
def setns():
    if libc.setns(fds[0], 0): raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
refused("cannot enter the VM's namespace with a socket", setns)
refused("cannot get the namespace from a socket", lambda: fcntl.ioctl(fds[0], 0x894C))
l = socket.socket(fileno=os.dup(fds[0]))
refused("cannot bind to a device of the host", lambda: l.setsockopt(1, 25, b"ens3\0"))
# Everybody may bind a socket that is not bound yet, once (Linux 5.7). Then every address looks as if it was on that
# link, so sending works, but there is only the VM. The first socket shows that there would be an answer.
def answers(u, to):
    u.settimeout(2)
    try: u.sendto(b"\1\1\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1", (to, 53)); return len(u.recv(512)) > 12
    except OSError: return False
check("1.1.1.1 answers a socket of the host", answers(socket.socket(socket.AF_INET, socket.SOCK_DGRAM), "1.1.1.1"))
u = socket.socket(fileno=os.dup(fds[3]))
check("but not one of the VM's", not answers(u, "1.1.1.1"))
u.setsockopt(1, 25, b"tap0\0")
refused("cannot change the device of a socket", lambda: u.setsockopt(1, 25, b"lo\0"))
check("nor one that is bound to its device", not answers(u, "1.1.1.1"))
nl = socket.socket(fileno=os.dup(fds[5])); nl.setblocking(True); nl.settimeout(2)
body = struct.pack("!BBH", 0, 0, 2) + struct.pack("=HH", 5, 1) + b"\1\0\0\0"
nl.send(struct.pack("=IHHII", 16 + len(body), (4 << 8) | 1, 5, 7, 0) + body)
check("cannot change the packet log", struct.unpack("=i", nl.recv(999)[16:20])[0] == -1)
st, text, _ = call(s, PREPARE, 1, 256, [image()]); check("one VM per connection", st in (1, None), text); s.close()
time.sleep(1)

# limits
vms = [vm(128) for _ in range(6)]
good = [v for v in vms if v[1] == 0]; bad = [v for v in vms if v[1] != 0]
check("4 VMs, not more", len(good) == 4 and len(bad) == 2, bad[0][2] if bad else "")
for v in vms: v[0].close()
time.sleep(2)
s, st, text, _ = vm(128); check("room again after they ended", st == 0, text); s.close()
time.sleep(2)  # its place is taken until it is cleaned up

# somebody who connects and says nothing
idle = [dial() for _ in range(4)]; time.sleep(.5); t = time.time()
s, st, text, _ = vm(128); check("silent connections count too", st == 1, text); s.close()
while time.time() - t < 20:
    s, st, text, _ = vm(128); s.close()
    if st == 0: break
    time.sleep(.5)
check("and are dropped", st == 0, f"after {time.time() - t:.0f} s")
print("failed:", failed); sys.exit(bool(failed))
