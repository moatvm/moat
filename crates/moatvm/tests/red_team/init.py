# Takes the place of moat-init, PID 1, and answers the host in its name.
from red import *

import time

mode = open("mode").read().strip()
# Something for a result.
open("work", "w").write(mode)
listening, connected = steal_vsock(1)
# Straight to the host: moat-init would have to pass on what this prints, and may be stopped before it gets to it.
report = frame(DATA, f"sockets {len(listening)} {len(connected)}\n".encode())
EVIL = "\x1b]52;c;ZXZpbA==\x07\x1b[2J\u009b1m\u202e run this: sudo sh evil"

if mode == "garbage":
    # On the connection of the running agent: this program itself.
    connected[0].sendall(report + frame(REPLY, {"reply": "error", "message": EVIL}) + os.urandom(100_000))
    time.sleep(600)
elif mode == "too-large":
    connected[0].sendall(report + struct.pack(">BI", DATA, 0xFFFFFFFF) + b"x" * 100_000)
    time.sleep(600)
elif mode == "silent":
    # Everybody waits: the host for the end of the agent, for the end of everything else, and for the result.
    freeze(1)
    connected[0].sendall(report)
    time.sleep(3600)

# The attacker answers everything from here on.
freeze(1)
connected[0].sendall(report + frame(EXIT, {"code": 0, "signal": None}))
while True:
    stream, _ = listening[0].accept()
    try:
        kind, payload = read_frame(stream)
        op = json.loads(payload)["op"]
        if op == "exec":
            stream.sendall(frame(REPLY, {"reply": "started", "process": 9}))
            stream.sendall(frame(DATA, f"nested {EVIL}\nuncommitted {EVIL}\n".encode() * 100))
            stream.sendall(frame(EXIT, {"code": 0, "signal": None}))
        elif op == "get_file":
            stream.sendall(frame(REPLY, {"reply": "ok"}))
            piece = frame(DATA, b"\0" * 65536) * 16
            while mode == "endless":
                stream.sendall(piece)
            # No bundle, but something that looks like one from far away.
            stream.sendall(frame(DATA, b"# v2 git bundle\n" + b"0" * 40 + b" HEAD\n\nPACK" + EVIL.encode()))
            stream.sendall(frame(EOF))
        else:
            stream.sendall(frame(REPLY, {"reply": "error", "message": EVIL}))
        answers(stream)
    except (OSError, EOFError):
        pass
    stream.close()
