#!/usr/bin/env python3
"""Finds tunnelling-like DNS traffic in dns-exfil.pcap. Standard library only."""
import base64
import math
import struct
from collections import Counter, defaultdict
from pathlib import Path


def read_dns(path):
    """Yields (time, client, name, is_response, rcode) for each DNS packet."""
    data, pos = Path(path).read_bytes(), 24
    while pos < len(data):
        sec, usec, size, _ = struct.unpack_from("<IIII", data, pos)
        frame = data[pos + 16:pos + 16 + size]
        pos += 16 + size
        dns = frame[42:]
        flags = struct.unpack_from("!H", dns, 2)[0]
        labels, i = [], 12
        while dns[i]:
            labels.append(dns[i + 1:i + 1 + dns[i]].decode())
            i += dns[i] + 1
        response = bool(flags & 0x8000)
        address = frame[30:34] if response else frame[26:30]
        yield sec + usec / 1e6, ".".join(map(str, address)), ".".join(labels), response, flags & 15


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


if __name__ == "__main__":
    records = list(read_dns(Path(__file__).with_name("dns-exfil.pcap")))
    queries = [r for r in records if not r[3]]
    missing = sum(r[3] and r[4] == 3 for r in records)
    span = max(r[0] for r in records) - min(r[0] for r in records)
    print(f"{len(records)} packets, {len(queries)} queries, {missing} NXDOMAIN, {span / 60:.1f} minutes\n")

    groups = defaultdict(list)
    for ts, client, name, _, _ in queries:
        groups[(client, ".".join(name.split(".")[-2:]))].append((ts, name))
    print(f"{'client':<16}{'domain':<18}{'queries':>8}{'unique':>8}{'peak/min':>10}{'longest':>9}{'entropy':>9}")
    flagged = []
    for (client, domain), hits in sorted(groups.items(), key=lambda g: -len(g[1])):
        firsts = [n.split(".")[0] for _, n in hits]
        unique = len({n for _, n in hits})
        peak = max(Counter(int(ts // 60) for ts, _ in hits).values())
        bits = sum(map(entropy, firsts)) / len(firsts)
        suspicious = peak >= 100 and unique / len(hits) > 0.9 and max(map(len, firsts)) >= 40
        if suspicious:
            flagged.append((client, domain, hits))
        print(f"{client:<16}{domain:<18}{len(hits):>8}{unique:>8}{peak:>10}{max(map(len, firsts)):>9}"
              f"{bits:>9.2f}{'  <-- suspicious' if suspicious else ''}")
    for client, domain, hits in flagged:
        first = sorted(hits, key=lambda h: h[1].split(".")[1])
        text = b"".join(base64.b32decode(n.split(".")[0].upper() + "=" * (-len(n.split(".")[0]) % 8))
                        for _, n in first)
        print(f"\n{client} -> {domain}: {len(text)} bytes decoded")
        print(f"starts with: {text[:60].decode()}")
