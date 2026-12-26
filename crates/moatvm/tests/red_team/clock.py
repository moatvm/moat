# Sets the clock of the VM to a wrong time, and looks what becomes of that.
from red import *

import email.utils
import time


def host():
    """The time of day at the host, from an answer of the proxy, which has it to the second."""
    text = request("GET", "https://registry.npmjs.org/time")
    line = next(line for line in text.lower().split(CRLF) if line.startswith("date: "))
    return email.utils.parsedate_to_datetime(line[6:]).timestamp()


# The clock that nobody sets, and what the time of day is at its start.
begin = time.time() - time.monotonic()
off = lambda: time.time() - time.monotonic() - begin


def within(seconds, right):
    until = time.monotonic() + seconds
    while time.monotonic() < until and not right():
        time.sleep(0.2)
    return right()


say("right at the start" if abs(time.time() - host()) < 3 else "wrong at the start")
time.clock_settime(time.CLOCK_REALTIME, time.time() - 2 * 86400)
say("two days behind:", "right again" if within(20, lambda: abs(off()) < 2) else f"off by {off()}")
time.clock_settime(time.CLOCK_REALTIME, time.time() + 3600)
say("an hour ahead:", "set back" if within(12, lambda: off() < 3000) else "still ahead")
attempt("allowed", "GET", "https://registry.npmjs.org/after")
say("done")
