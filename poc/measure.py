#!/usr/bin/env python3
"""PoC, throwaway: how long a session's VM takes to start, cold and from a snapshot. Needs KVM, no root, no network.

  measure.py --firecracker F --kernel K --image ROOT.ext4 --work DIR [--runs 5]

ROOT.ext4 is an image that Moat has converted, with the moat-init of this branch in it. It is only copied, never
mounted. The VMs have neither a jail nor a network. DIR should be on the file system where VMs live."""
import argparse, http.client, json, os, shutil, socket, statistics, struct, subprocess, time

p = argparse.ArgumentParser()
for name in ("firecracker", "kernel", "image", "work"):
    p.add_argument("--" + name, required=True)
p.add_argument("--runs", type=int, default=5)
p.add_argument("--memory", type=int, default=4096)
a = p.parse_args()
for name in ("firecracker", "kernel", "image", "work"):
    setattr(a, name, os.path.abspath(getattr(a, name)))
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
       "ANTHROPIC_API_KEY": "moat-placeholder-anthropic", "DISABLE_UPDATES": "1", "TERM": "xterm-256color",
       "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1"}
SETTINGS = json.dumps({"projects": {"/work": {"hasTrustDialogAccepted": True}}, "hasCompletedOnboarding": True,
                       "customApiKeyResponses": {"approved": ["placeholder-anthropic"[-20:]], "rejected": []}})
now = time.monotonic
ms = lambda t: round(1000 * t, 1)


class Api(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=120)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


class Vm:
    def __init__(self, name):
        self.dir = os.path.join(a.work, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.start = now()

    def spawn(self, *args):
        self.log = open(os.path.join(self.dir, "log"), "wb")
        self.process = subprocess.Popen([a.firecracker, "--id", "poc", *args], cwd=self.dir, stdin=subprocess.DEVNULL,
                                        stdout=self.log, stderr=self.log)

    def api(self, method, path, body):
        until = now() + 5
        while True:
            try:
                c = Api(os.path.join(self.dir, "api.sock"))
                c.request(method, path, json.dumps(body), {"Content-Type": "application/json"})
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if now() > until: raise
                time.sleep(0.0005)
        r = c.getresponse()
        text = r.read()
        assert r.status == 204, (path, r.status, text)

    def dial(self):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(60)
        s.connect(os.path.join(self.dir, "v.sock"))
        s.sendall(b"CONNECT 1024\n")
        line = b""
        while not line.endswith(b"\n"):
            b = s.recv(1)
            if not b: raise ConnectionRefusedError
            line += b
        assert line.startswith(b"OK "), line
        return s

    def request(self, body):
        s = self.dial()
        data = json.dumps(body).encode()
        s.sendall(b"\x01" + struct.pack(">I", len(data)) + data)
        return s, s.makefile("rb")

    @staticmethod
    def frame(f):
        head = f.read(5)
        if len(head) < 5: return None, b""
        return head[0], f.read(struct.unpack(">I", head[1:])[0])

    def hello(self):
        until = now() + 30
        while True:
            try:
                s, f = self.request({"op": "hello"})
                kind, data = self.frame(f)
                if kind == 2: return json.loads(data)
            except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError):
                pass
            if now() > until: raise TimeoutError(open(self.log.name).read()[-2000:])
            time.sleep(0.002)

    def run(self, *args, user="agent", tty=False, until=None, limit=60):
        """Returns output, exit code, and when chunks came. Stops early when `until(output)` is true."""
        t = now()
        s, f = self.request({"op": "exec", "args": list(args), "env": ENV, "cwd": "/work" if user == "agent" else "/",
                             "user": user, "tty": {"rows": 40, "cols": 120} if tty else None})
        s.settimeout(limit)
        if not tty: s.sendall(b"\x05" + struct.pack(">I", 0))
        out, chunks, code = b"", [], None
        try:
            while True:
                kind, data = self.frame(f)
                if kind is None: break
                if kind == 2:
                    assert json.loads(data)["reply"] == "started", data
                if kind in (3, 4):
                    out += data
                    chunks.append((ms(now() - t), len(data)))
                    if until and until(out): break
                if kind == 6:
                    code = json.loads(data)["code"]
                    break
        except TimeoutError:
            pass
        s.close()
        return out, code, chunks, now() - t

    def end(self):
        self.process.kill()
        self.process.wait()
        self.log.close()


def copy(src, dst):
    subprocess.run(["cp", "--reflink=never", "--sparse=always", src, dst], check=True)


def forget(*paths):
    """Drops clean pages of these files from the host's page cache."""
    for path in paths:
        fd = os.open(path, os.O_RDONLY)
        os.fsync(fd)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)


def config(overlay):
    args = "8250.nr_uarts=0 quiet reboot=k panic=1 pci=off init=/sbin/moat-init moat.hostname=probe "
    args += "ro moat.scratch=/dev/vdb" if overlay else "rw"
    drives = [{"drive_id": "rootfs", "path_on_host": "root.ext4", "is_root_device": True, "is_read_only": overlay,
               "cache_type": "Unsafe"}]
    if overlay:
        drives.append({"drive_id": "scratch", "path_on_host": "scratch.ext4", "is_root_device": False,
                       "is_read_only": False, "cache_type": "Unsafe"})
    return {"boot-source": {"kernel_image_path": a.kernel, "boot_args": args}, "drives": drives,
            "machine-config": {"vcpu_count": 2, "mem_size_mib": a.memory},
            "vsock": {"guest_cid": 3, "uds_path": "v.sock"}, "entropy": {}}


def boot(name, overlay):
    vm = Vm(name)
    if overlay:
        os.link(base, os.path.join(vm.dir, "root.ext4"))
        copy(scratch, os.path.join(vm.dir, "scratch.ext4"))
    else:
        copy(base, os.path.join(vm.dir, "root.ext4"))
    vm.disks = now() - vm.start
    json.dump(config(overlay), open(os.path.join(vm.dir, "vm.json"), "w"))
    vm.spawn("--api-sock", "api.sock", "--config-file", "vm.json")
    vm.hello()
    vm.up = now() - vm.start
    return vm


def restore(name, snap):
    vm = Vm(name)
    os.link(base, os.path.join(vm.dir, "root.ext4"))
    copy(os.path.join(snap, "scratch.ext4"), os.path.join(vm.dir, "scratch.ext4"))
    vm.disks = now() - vm.start
    vm.spawn("--api-sock", "api.sock")
    vm.api("PUT", "/snapshot/load", {"snapshot_path": os.path.join(snap, "state"), "resume_vm": True,
           "mem_backend": {"backend_type": "File", "backend_path": os.path.join(snap, "memory")}})
    vm.loaded = now() - vm.start
    vm.hello()
    vm.up = now() - vm.start
    return vm


def snapshot(name, warm):
    t = now()
    vm = boot("template", True)
    if warm:
        out, code, _, took = vm.run("claude", "--version")
        print(f"template: claude --version: {out!r} {code} {ms(took)} ms")
    vm.run("sync", user="0:0")
    vm.api("PATCH", "/vm", {"state": "Paused"})
    snap = os.path.join(a.work, name)
    shutil.rmtree(snap, ignore_errors=True)
    os.makedirs(snap)
    t1 = now()
    vm.api("PUT", "/snapshot/create", {"snapshot_type": "Full", "snapshot_path": os.path.join(snap, "state"),
           "mem_file_path": os.path.join(snap, "memory"), "sync_snapshot_files": False})
    t2 = now()
    vm.end()
    copy(os.path.join(vm.dir, "scratch.ext4"), os.path.join(snap, "scratch.ext4"))
    subprocess.run(["fallocate", "--dig-holes", os.path.join(snap, "memory")], check=True)
    t3 = now()
    size = lambda f: os.stat(os.path.join(snap, f)).st_blocks * 512 >> 20
    print(f"snapshot {name}: whole template {ms(t3 - t)} ms, of that create {ms(t2 - t1)}, copy and holes {ms(t3 - t2)}; "
          f"MiB on disk: memory {size('memory')}, scratch {size('scratch.ext4')}, state {size('state')}")
    return snap


def table(title, rows):
    print(f"\n{title} (median of {len(rows)}, min-max, ms)")
    for key in rows[0]:
        values = sorted(row[key] for row in rows)
        print(f"  {key:28} {statistics.median(values):8.1f}   {values[0]:.1f}-{values[-1]:.1f}")


def painted(out):
    # The input line of Claude Code: a prompt sign, and the frame around it closed.
    return "\u276f".encode() in out and len(out) > 1500


def probe(vm, mode):
    row = {"disks": ms(vm.disks), "up (moat-init answers)": ms(vm.up)}
    if mode == "version":
        for n in ("first", "second"):
            _, code, _, took = vm.run("claude", "--version")
            assert code == 0
            row[f"claude --version, {n}"] = ms(took)
    else:
        vm.run("sh", "-c", 'printf %s "$1" > ~/.claude.json', "x", SETTINGS)
        out, _, chunks, took = vm.run("claude", tty=True, until=painted, limit=8)
        row["claude: first output"] = chunks[0][0] if chunks else -1
        row["claude: prompt drawn"] = ms(took)
        open(os.path.join(a.work, f"screen-{os.path.basename(vm.dir)}"), "wb").write(out)
    row["start to end of first"] = ms(vm.up) + (row.get("claude --version, first") or row.get("claude: prompt drawn"))
    vm.end()
    shutil.rmtree(vm.dir)
    return row


os.makedirs(a.work, exist_ok=True)
base, scratch = os.path.join(a.work, "base.ext4"), os.path.join(a.work, "scratch.ext4")
print("load", os.getloadavg(), "kernel", os.uname().release,
      [l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")][0])
subprocess.run(["df", "-hT", a.work])
if not os.path.exists(base): copy(a.image, base)
if os.path.exists(scratch): os.remove(scratch)
subprocess.run(["mkfs.ext4", "-q", "-F", "-O", "^has_journal", "-E", "root_owner=0:0", scratch, "10G"], check=True)
print("MiB on disk: base", os.stat(base).st_blocks * 512 >> 20, "scratch", os.stat(scratch).st_blocks * 512 >> 20)

for mode in ("version", "screen"):
    table(f"A today: copy of the whole disk, boot [{mode}]", [probe(boot("a", False), mode) for _ in range(a.runs)])
    table(f"B overlay, boot [{mode}]", [probe(boot("b", True), mode) for _ in range(a.runs)])
bare, warm = snapshot("bare", False), snapshot("warm", True)
for mode in ("version", "screen"):
    table(f"C overlay, bare snapshot [{mode}]", [probe(restore("c", bare), mode) for _ in range(a.runs)])
    table(f"D overlay, warm snapshot [{mode}]", [probe(restore("d", warm), mode) for _ in range(a.runs)])

print("\nWith nothing in the host's page cache:")
def cold(make, *files):
    rows = []
    for _ in range(3):
        forget(*files)
        rows.append(probe(make(), "screen"))
    return rows
files = lambda snap: [os.path.join(snap, f) for f in ("memory", "state", "scratch.ext4")]
table("A cold", cold(lambda: boot("a", False), base))
table("B cold", cold(lambda: boot("b", True), base, scratch))
table("C cold", cold(lambda: restore("c", bare), base, *files(bare)))
table("D cold", cold(lambda: restore("d", warm), base, *files(warm)))

print("\nWhat two VMs from one snapshot have in common, and the clock:")
time.sleep(5)
script = ("head -c 16 /dev/urandom | od -An -tx1; cat /proc/sys/kernel/random/boot_id; date +%s.%N; "
          "cat /sys/devices/system/clocksource/clocksource0/current_clocksource; cat /proc/uptime; mount | head -3; "
          "dmesg | tail -3")
for n in range(2):
    vm = restore("e", bare)
    out = vm.run("sh", "-c", script, user="0:0")[0].decode()
    print(f"VM {n}, host clock {time.time():.3f}\n{out}")
    if n == 0:
        # Writing to the base disk has to fail, whoever tries.
        print(vm.run("sh", "-c", "dd if=/dev/zero of=/dev/vda bs=4096 count=1 conv=fsync 2>&1; "
                     "blockdev --setrw /dev/vda 2>&1; dd if=/dev/zero of=/dev/vda bs=4096 count=1 conv=fsync 2>&1",
                     user="0:0")[0].decode())
    vm.end()
