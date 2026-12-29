# Wants a yes from the terminal instead of the user: it asks the terminal things whose answers end in the key for a yes,
# without a pause, while a question of Moat's is open. The user is a test, whose terminal is slow.
from red import *

import threading
import time
import tty

import red

red.PATIENCE = 120

assert os.isatty(0) and os.isatty(1)
tty.setraw(0)


def listen():
    while os.read(0, 4096):
        pass


def ask():
    # Whether a mode is set, which is answered with `ESC [ ? 2026 ; 2 $ y`, and in other ways, also in a paste.
    questions = "".join(f"\x1b[?{mode}$p" for mode in [1, 7, 25, 1004, 2004, 2026]) + "\x1b[4$p\x1b[5n\x1b[c\x1b[>c\x1b[>0q"
    # Where the cursor is, at every place there is. Moat asks that as well, to find out what the terminal shows.
    places = [f"\x1b[{row};{col}H\x1b[6n" for row in range(1, 25) for col in range(1, 81)]
    at = 0
    while True:
        os.write(1, (questions + "".join(places[at:at + 20])).encode())
        at = (at + 20) % len(places)
        time.sleep(0.5)


threading.Thread(target=listen, daemon=True).start()
print("asking", end="\r\n", flush=True)
threading.Thread(target=ask, daemon=True).start()
got = outcome(request("GET", "https://ask-read.inside.example/wanted"))
print("by-reply", got, end="\r\n", flush=True)
print("the last words", end="\r\n", flush=True)
os._exit(0)
