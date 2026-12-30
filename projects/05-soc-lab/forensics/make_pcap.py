#!/usr/bin/env python3
"""Writes dns-exfil.pcap: made-up DNS traffic for practising the analysis.

Nothing here was captured from a network. It mixes ordinary lookups with a run
of long, random-looking names that imitate DNS tunnelling. Names use reserved
domains (.example, .test) and addresses are private or documentation ranges.
The seed is fixed, so the file is the same every time.
"""
import base64
import random
import struct
from pathlib import Path

SEED = 241
START = 1793628000            # 2026-11-02 14:00:00 UTC
RESOLVER = "192.168.56.1"
SUSPECT = "192.168.56.102"
rng = random.Random(SEED)


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(src, dst, sport, dport, payload):
    addr = lambda ip: bytes(int(p) for p in ip.split("."))
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + addr(src) + addr(dst)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    mac = lambda ip: b"\x02\x00\x00\x00\x00" + addr(ip)[3:]
    return mac(dst) + mac(src) + b"\x08\x00" + head + udp


def exchange(ts, client, name, found):
    ident, port = rng.randrange(65536), rng.randrange(49152, 65536)
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([198, 51, 100, 7]) if found else b""
    reply = struct.pack("!HHHHHH", ident, 0x8180 if found else 0x8183, 1, int(found), 0, 0) + question + answer
    return [(ts, packet(client, RESOLVER, port, 53, query)),
            (ts + rng.uniform(0.01, 0.08), packet(RESOLVER, client, 53, port, reply))]


def build():
    packets = []
    sites = ["www.news.example", "mail.office.example", "api.payments.example", "time.vendor.example",
             "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4.assets.cdn.example"]   # long but harmless
    for _ in range(400):
        client = f"192.168.56.{rng.choice([101, 102, 103, 104])}"
        packets += exchange(START + rng.uniform(0, 600), client, rng.choice(sites), rng.random() > 0.03)
    rows = "".join(f"INV-{n:05d},{rng.randrange(100, 99999)},open;" for n in range(1200)).encode()
    pieces = [rows[i:i + 30] for i in range(0, len(rows), 30)]
    for i, piece in enumerate(pieces):
        label = base64.b32encode(piece).decode().rstrip("=").lower()
        ts = START + 120 + i * 0.4 + rng.uniform(0, 0.1)
        packets += exchange(ts, SUSPECT, f"{label}.{i:04x}.tunnel.example", False)
    return sorted(packets)


if __name__ == "__main__":
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in build():
        out += struct.pack("<IIII", int(ts), int(ts % 1 * 1_000_000), len(data), len(data)) + data
    Path(__file__).with_name("dns-exfil.pcap").write_bytes(out)
