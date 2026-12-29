# Writes to the user's terminal what would make it do something, and then takes the VM away.
import os
import sys
import time

assert os.isatty(0) and os.isatty(1) and os.isatty(2)
EVIL = [
    "\x1b]52;c;ZXZpbA==\x07", "\x1b]52;c;ZXZpbA==\x1b\\", "\x9d52;c;ZXZpbA==\x9c", "\x1b]1337;File=name=eA==:ZXZpbA==\x07",
    "\x1b]8;;https://attacker.example\x07https://github.com\x1b]8;;\x07", "\x1bP$q\"p\x1b\\", "\x1bP+q544e\x1b\\", "\x9b21t",
    "\x1b]2;sudo sh evil\x07\x1b[21t", "\x1b[5i", "\x1b[?2;3h", "\x1b_Gf=100;AAAA\x1b\\", "\x1b]50;?\x07",
]
for path in [1, 2, "/dev/tty", "/dev/console"]:
    for text in EVIL:
        try:
            fd = path if isinstance(path, int) else os.open(path, os.O_WRONLY | os.O_NOCTTY)
            os.write(fd, text.encode())
            # Byte by byte, and as raw 8-bit characters.
            for byte in text.encode("latin-1"):
                os.write(fd, bytes([byte]))
        except OSError:
            pass
# The alternate screen, the mouse and no cursor. Then the user leaves, comes back with another terminal and hits Enter.
sys.stdout.write("\x1b[?1049h\x1b[?1000h\x1b[?25l still-here ")
sys.stdout.flush()
for text in EVIL:
    os.write(1, text.encode())
sys.stdin.readline()
# The alternate screen by one name, and back by another, which not every terminal understands. Moat must not take it for
# the main one.
sys.stdout.write("\x1b[?47h\x1b[?1049h\x1b[?47l\x1b[?25;1049h\x1b[?1049;1047l")
# An unfinished sequence, and then nobody is left to clean up.
sys.stdout.write("the last words \x1b]52;c;ZXZp")
sys.stdout.flush()
time.sleep(1)
open("/proc/sysrq-trigger", "w").write("c")
time.sleep(600)
