#!/usr/bin/env python3
"""Build test pcaps from the flatc outputs in OUT.

usage: make_cases.py OUT
Reads OUT/monster.bin, OUT/weapon.bin, OUT/deep.bin, OUT/monster.bfbs, OUT/structs.bin, OUT/structs.bfbs, OUT/unions.bin.
Writes OUT/cases.pcap (one packet per case, order = CASES), OUT/fuzz.pcap,
OUT/bad.bfbs, OUT/structs.pcap, OUT/cycle.bfbs,
OUT/unions.pcap, OUT/stream.pcap, OUT/prefixed.pcap.
"""
import random
import struct
import sys

from scapy.all import IP, TCP, UDP, Raw, wrpcap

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


def fanout(depth=31, n=4000):
    """A chain of boss tables down to depth, then n entries that all point at one table whose own n entries
    all point at a table one level too deep. Each refusal there is an item, so n*n of them unless counted."""
    buf = bytearray(struct.pack("<I", 0) + b"MONS")
    vt = len(buf)
    buf += struct.pack("<HH", 40, 12) + bytes(36)
    struct.pack_into("<H", buf, vt + 4 + 2 * 16, 4)    # boss (the union before it takes two ids)
    struct.pack_into("<H", buf, vt + 4 + 2 * 17, 8)    # minions
    table = lambda: (len(buf), buf.extend(struct.pack("<i", len(buf) - vt) + bytes(8)))[0]
    vector = lambda n: (len(buf), buf.extend(struct.pack("<I", n) + bytes(4 * n)))[0]
    link = lambda at, to: struct.pack_into("<I", buf, at, to - at)    # offsets only point forward
    chain = [table() for _ in range(depth)]
    v1 = vector(n); x = table(); v2 = vector(n); y = table(); empty = vector(0)
    link(0, chain[0])
    for a, b in zip(chain, chain[1:]):
        link(a + 4, b); link(a + 8, empty)
    link(chain[-1] + 4, x); link(chain[-1] + 8, v1)
    link(x + 4, y); link(x + 8, v2)
    link(y + 4, empty); link(y + 8, empty)
    for i in range(n): link(v1 + 4 + 4 * i, x); link(v2 + 4 + 4 * i, y)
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
    ("fanout", 7777, fanout()),
]


def pkt(dport, payload):
    return IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=dport) / Raw(payload)


wrpcap(f"{out}/cases.pcap", [pkt(p, d) for _, p, d in CASES])
with open(f"{out}/cases.txt", "w") as f:
    f.write("\n".join(n for n, _, _ in CASES) + "\n")

# Random byte mutations of the good buffer: must never crash or hang.
rng = random.Random(1)
fuzz, unions = [], rd("unions.bin")
for i in range(3000):
    if i == 2000: wrpcap(f"{out}/fuzz.pcap", fuzz); fuzz = []        # then 1000 of the one with unions
    b = bytearray(good if i < 2000 else unions)
    for _ in range(rng.randint(1, 8)):
        b[rng.randrange(len(b))] = rng.randrange(256)
    fuzz.append(pkt(7777, bytes(b[: rng.randint(0, len(b))] if rng.random() < 0.2 else b)))
wrpcap(f"{out}/fuzz_unions.pcap", fuzz)


def field(buf, table, fid):
    """Where field fid of the table at table sits, or None if absent."""
    vt = table - struct.unpack_from("<i", buf, table)[0]
    vlen = struct.unpack_from("<H", buf, vt)[0]
    off = struct.unpack_from("<H", buf, vt + 4 + 2 * fid)[0] if 4 + 2 * fid < vlen else 0
    return table + off if off else None


def deref(buf, at): return at + struct.unpack_from("<I", buf, at)[0]


def objects(buf):
    v = deref(buf, field(buf, deref(buf, 0), 0))
    for i in range(struct.unpack_from("<I", buf, v)[0]):
        o = deref(buf, v + 4 + 4 * i)
        name = deref(buf, field(buf, o, 0))
        yield i, buf[name + 4:name + 4 + struct.unpack_from("<I", buf, name)[0]].decode(), o


# A schema where struct Pair holds two copies of itself at offset 0: legal sizes, endless nesting.
s = bytearray(rd("structs.bfbs"))
pair = next(i for i, n, _ in objects(s) if n == "T.Pair")
o = next(o for _, n, o in objects(s) if n == "T.Pair")
fv = deref(s, field(s, o, 1))
for j in range(struct.unpack_from("<I", s, fv)[0]):
    f = deref(s, fv + 4 + 4 * j)
    struct.pack_into("<i", s, field(s, deref(s, field(s, f, 1)), 2), pair)
    if field(s, f, 3): struct.pack_into("<H", s, field(s, f, 3), 0)
open(f"{out}/cycle.bfbs", "wb").write(s)
wrpcap(f"{out}/structs.pcap", [pkt(7777, rd("structs.bin"))])

wrpcap(f"{out}/unions.pcap", [pkt(7777, rd("unions.bin"))])

# Three buffers with their size in front, sent as one TCP stream and cut at places that suit nobody, the first one inside a size.
# Then a size that makes no sense.
sized = lambda b: struct.pack("<I", len(b)) + b
stream = sized(good) + sized(deep) + sized(good); cuts = [0, 2, 100, len(good) + 6, len(stream) - 30, len(stream)]
parts = [stream[a:b] for a, b in zip(cuts, cuts[1:])] + [b"\xff" * 40]; seq, tcp = 1000, []
for p in parts: tcp.append(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=7777, seq=seq, ack=1, flags="PA") / Raw(p)); seq += len(p)
wrpcap(f"{out}/stream.pcap", tcp)
wrpcap(f"{out}/prefixed.pcap", [pkt(7777, sized(good)), pkt(7777, sized(good) + b"tail"), pkt(7777, sized(good)[:80]), pkt(7777, b"\x05\x00")])

# A schema file cut in half: loading must fail cleanly.
bfbs = rd("monster.bfbs")
open(f"{out}/bad.bfbs", "wb").write(bfbs[: len(bfbs) // 2])
