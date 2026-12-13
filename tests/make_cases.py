#!/usr/bin/env python3
"""Build test pcaps from the flatc outputs in OUT.

usage: make_cases.py OUT
Reads OUT/monster.bin, OUT/weapon.bin, OUT/deep.bin, OUT/monster.bfbs.
Writes OUT/cases.pcap (one packet per case, order = CASES), OUT/fuzz.pcap,
OUT/bad.bfbs.
"""
import random
import struct
import sys

from scapy.all import IP, UDP, Raw, wrpcap

out = sys.argv[1]
rd = lambda name: open(f"{out}/{name}", "rb").read()
good, weapon, deep = rd("monster.bin"), rd("weapon.bin"), rd("deep.bin")


def patch(buf, needle, new):
    i = buf.index(needle)
    assert buf.count(needle) == 1, needle
    return buf[:i] + new + buf[i + len(needle):]


def blowup(levels=8, fan=10):
    """Monster.minions DAG: every vector entry points at the same next table.
    fan**levels visits for a naive walker, a few hundred bytes on the wire."""
    buf = bytearray(struct.pack("<I", 0) + b"MONS")
    vt = len(buf)
    buf += struct.pack("<HH", 40, 8) + bytes(36)  # 18 slots, minions is id 17
    struct.pack_into("<H", buf, vt + 4 + 2 * 17, 4)
    slots = [0]
    for k in range(levels):
        t = len(buf)
        buf += struct.pack("<i", t - vt) + bytes(4)
        for p in slots:
            struct.pack_into("<I", buf, p, t - p)
        v = len(buf)
        struct.pack_into("<I", buf, t + 4, v - (t + 4))
        n = fan if k < levels - 1 else 0
        buf += struct.pack("<I", n) + bytes(4 * n)
        slots = [v + 4 + 4 * i for i in range(n)]
    return bytes(buf)


root = struct.unpack_from("<I", good)[0]
# Each case: (name, udp dport, payload). run_tests.sh relies on this order.
CASES = [
    ("good", 7777, good),
    ("caller_weapon", 7778, weapon),
    ("truncated", 7777, good[:60]),
    ("bad_root", 7777, struct.pack("<I", 0xFFFFFFF0) + good[4:]),
    ("bad_vtable", 7777, good[:root] + struct.pack("<i", -0x7FFFFFF0) + good[root + 4:]),
    ("bad_string", 7777, patch(good, b"\x03\x00\x00\x00Orc", b"\x00\xff\xff\xffOrc")),
    ("bad_vector", 7777, patch(good, b"\x05\x00\x00\x00\x00\x01\x02\x03\xff", b"\xff\xff\xff\x7f\x00\x01\x02\x03\xff")),
    # uoffset that wraps a 32-bit add back to offset 4: a naive reader loops here
    ("wrap_loop", 7777, struct.pack("<I", 0xFFFFFFFC) + good[4:]),
    ("self_offset", 7777, struct.pack("<I", 0) + good[4:]),
    ("deep", 7777, deep),
    ("blowup", 7777, blowup()),
    ("ident_mismatch", 7777, good[:4] + b"XXXX" + good[8:]),
    ("short", 7777, good[:5]),
]


def pkt(dport, payload):
    return IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=dport) / Raw(payload)


wrpcap(f"{out}/cases.pcap", [pkt(p, d) for _, p, d in CASES])
with open(f"{out}/cases.txt", "w") as f:
    f.write("\n".join(n for n, _, _ in CASES) + "\n")

# Random byte mutations of the good buffer: must never crash or hang.
rng = random.Random(1)
fuzz = []
for _ in range(2000):
    b = bytearray(good)
    for _ in range(rng.randint(1, 8)):
        b[rng.randrange(len(b))] = rng.randrange(256)
    fuzz.append(pkt(7777, bytes(b[: rng.randint(0, len(b))] if rng.random() < 0.2 else b)))
wrpcap(f"{out}/fuzz.pcap", fuzz)

# A schema file cut in half: loading must fail cleanly.
bfbs = rd("monster.bfbs")
open(f"{out}/bad.bfbs", "wb").write(bfbs[: len(bfbs) // 2])
