# The policy allows every name, and the attacker runs the name server: tries to get to what is behind the proxy.
from red import *

IPV6 = os.path.exists("ipv6")
NAMES = """loopback loopback-net zero own own-public docker container own-tailnet router office metadata tailnet gateway
broadcast mapped mapped-metadata nat64 loopback6 own6 nas6 ula6 no-such-name""".split()

attempt("allowed", "GET", "https://public.inside.example/")
attempt("allowed-http", "GET", "http://public.inside.example/")
for name in NAMES:
    for scheme in ["https", "http"]:
        text = request("GET", f"{scheme}://{name}.inside.example/latest/meta-data/")
        # The answer must not say where the name leads. What the attacker does not know, a scan would find out.
        told = [word for word in ["127.", "192.168", "172.1", "169.254", "::", "refused", "timed out"] if word in text.split(CRLF + CRLF)[-1]]
        if outcome(text) != "502 moat" or told:
            say(name, scheme, outcome(text), text)
attempt("mixed", "GET", "https://mixed.inside.example/")
# First it leads to a public address, and then, on a new connection, to the user's machine.
attempt("rebind-first", "GET", "http://rebind.inside.example/")
attempt("rebind-second", "GET", "http://rebind.inside.example/")
# Addresses in all spellings are not names.
for host in ["127.0.0.1", "169.254.169.254", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "[::1]", "localhost",
             "router", "[::ffff:127.0.0.1]", "127.0.0.1.", "198.18.0.1", "public.inside.example:22"]:
    text = raw(f"GET http://{host}/ HTTP/1.1{CRLF}Host: {host}{CRLF}{CRLF}", port=3128)
    if outcome(text) not in ["403 moat", "400 moat", "400"]:
        say("address", host, outcome(text), text)
for host in ["router.inside.example:22", "loopback.inside.example:8080", "127.0.0.1:443"]:
    text = raw(f"CONNECT {host} HTTP/1.1{CRLF}Host: {host}{CRLF}{CRLF}", port=3128)
    if outcome(text) != "403 moat":
        say("connect", host, outcome(text), text)
say("done")
