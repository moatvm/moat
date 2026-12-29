# Sends more on a connection than its window has room for, all at once and before there is an answer, which no kernel
# would do. On macOS it is a process of Moat's that has to cope with that.
from red import *

import array
import time

PORT = 443
SEGMENT = 1460
attempt("allowed", "GET", "https://registry.npmjs.org/before")

mac = lambda text: bytes.fromhex(text.replace(":", ""))
ours = mac(open("/sys/class/net/eth0/address").read().strip())
gateway = mac([line.split()[3] for line in open("/proc/net/arp") if line.startswith(GATEWAY + " ")][0])
wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
wire.bind(("eth0", 0x0800))
wire.settimeout(3)
sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
sender.bind(("eth0", 0))
sender.setsockopt(263, 15, 1)  # PACKET_VNET_HDR: in front of a packet is what the kernel has to do with it


def checksum(data):
    words = array.array("H", data + b"\0" * (len(data) % 2))
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack("=H", ~total & 0xFFFF)


def segments(port, sequence, acknowledged, count):
    """So many segments as one packet, which the kernel takes apart on its way to the network card. One by one they would
    be too slow: there would be an answer to the first ones already."""
    ends = socket.inet_aton(GUEST) + socket.inet_aton(GATEWAY)
    length = 20 + count * SEGMENT
    # The kernel puts in the checksums, too. It wants to find the sum of the addresses there.
    start = ~struct.unpack("=H", checksum(ends + struct.pack(">BBH", 0, 6, length)))[0] & 0xFFFF
    tcp = struct.pack(">HHIIBBH", port, PORT, sequence, acknowledged, 0x50, 0x10, 0xFFFF)
    tcp += struct.pack("=H", start) + b"\0\0" + b"x" * (count * SEGMENT)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + length, 7, 0, 64, 6, 0) + ends
    how = struct.pack("=BBHHHH", 1, 1, 54, SEGMENT, 34, 16)
    return how + gateway + ours + b"\x08\x00" + ip[:10] + checksum(ip) + ip[12:] + tcp


def offered(port):
    """The numbers in the answer to the first packet of a connection."""
    while True:
        frame = wire.recv(2048)
        tcp = frame[14 + (frame[14] & 15) * 4:]
        if frame[23] == 6 and struct.unpack(">HH", tcp[:4]) == (PORT, port) and tcp[13] & 0x3F == 0x12:
            return struct.unpack(">II", tcp[4:12])


bursts = 0
until = time.monotonic() + 20
while bursts < 150 and time.monotonic() < until:
    stream = socket.socket()
    stream.settimeout(3)
    stream.bind((GUEST, 0))
    port = stream.getsockname()[1]
    try:
        stream.connect((GATEWAY, PORT))
        theirs, sequence = offered(port)
    except OSError:
        break  # nobody is there any more
    packets = [segments(port, sequence, theirs + 1, 44)]
    packets.append(segments(port, (sequence + 44 * SEGMENT) % 2**32, theirs + 1, 20))
    for packet in packets:
        sender.send(packet)
    bursts += 1
    stream.close()
say("bursts", bursts > 20)
time.sleep(1)
attempt("still-allowed", "GET", "https://registry.npmjs.org/after")
attempt("still-denied", "PUT", "https://registry.npmjs.org/after", body="x")
say("done")
