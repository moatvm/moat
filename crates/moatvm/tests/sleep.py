"""Runs in the VM while the Mac sleeps, and says every two seconds what works. Each line: which of the three, the outcome,
and the clocks of the VM."""

import http.client
import socket
import ssl
import subprocess
import threading
import time

HOST = "registry.npmjs.org"
# Large enough to take a while at this speed. When it is through, it starts again.
FILE = "/next/-/next-14.2.3.tgz"
SPEED = 100_000
lock = threading.Lock()


def say(what, *outcome):
    with lock:
        print(what, *outcome, f"(clock {time.time():.1f}, up {time.clock_gettime(time.CLOCK_BOOTTIME):.1f})", flush=True)


def new():
    """A new connection each time, as most programs do it."""
    command = ["curl", "-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", f"https://{HOST}/is-number"]
    while True:
        done = subprocess.run(command, capture_output=True, text=True)
        say("new", "ok" if done.stdout == "200" else f"error {done.stdout} {done.stderr.strip()}")
        time.sleep(2)


def connect(timeout, buffer=None):
    raw = socket.socket()
    raw.settimeout(timeout)
    if buffer:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
    raw.connect((socket.gethostbyname(HOST), 443))
    connection = http.client.HTTPSConnection(HOST, timeout=timeout)
    connection.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=HOST)
    return connection


def kept():
    """One connection for all requests, as Claude Code does it. If it breaks, a new one."""
    connection = None
    while True:
        try:
            connection = connection or connect(20)
            connection.request("GET", "/is-number")
            answer = connection.getresponse()
            answer.read()
            say("kept", "ok" if answer.status == 200 else f"error {answer.status}")
        except (OSError, http.client.HTTPException) as error:
            say("kept", "error", repr(error))
            connection = None
        time.sleep(2)


def download():
    """A long answer, like that of a model. Little of it is in buffers, so it stops when nothing more comes."""
    while True:
        try:
            connection = connect(60, 65536)
            connection.request("GET", FILE)
            answer = connection.getresponse()
            assert answer.status == 200, answer.status
            total, count, last = int(answer.headers["content-length"]), 0, time.monotonic()
            while count < total:
                more = answer.read(min(SPEED // 10, total - count))
                if not more:
                    raise OSError(f"ended after {count} of {total} bytes")
                count += len(more)
                if time.monotonic() - last > 2:
                    say("download", "ok", count, "of", total)
                    last = time.monotonic()
                time.sleep(0.1)
        except (OSError, AssertionError, http.client.HTTPException) as error:
            say("download", "error", repr(error))
            time.sleep(2)


for work in (kept, download):
    threading.Thread(target=work, daemon=True).start()
new()
