# DNS Tunnelling Analysis

| Field | Value |
|---|---|
| **Capture** | [`dns-exfil.pcap`](dns-exfil.pcap), 2,472 packets over 10 minutes |
| **Source** | Synthetic. Made by [`make_pcap.py`](make_pcap.py), not recorded from a real network |
| **Tools** | [`analyze_dns.py`](analyze_dns.py) (Python standard library). The file also opens in Wireshark |
| **Finding** | One host, 192.168.56.102, sends data out inside DNS lookups for `tunnel.example` |

## The question

DNS is almost always allowed out of a network, so attackers can hide data in the names they look up. Can you find that traffic among ordinary lookups, and show what left?

## What the capture shows

Run `python3 analyze_dns.py`. The full output is in [`dns-exfil-results.txt`](dns-exfil-results.txt).

- 1,236 queries, and 848 of them got a "no such domain" answer (NXDOMAIN).
- One client and domain pair stands out:

| | Suspicious pair | Busiest ordinary pair |
|---|---|---|
| Client | 192.168.56.102 | 192.168.56.101 |
| Domain | `tunnel.example` | `news.example` |
| Queries | 836 | 32 |
| Different names | 836 (never repeats) | 1 |
| Busiest minute | 150 | 7 |
| Longest first label | 48 characters | 3 characters |

## Why one signal is not enough

The capture includes a harmless content-delivery name with a 40-character random-looking label. A rule based on length or randomness alone would flag it. It repeats the same name and is rarely looked up, so the script needs all three signs together:

1. 100 or more queries a minute from one client to one domain
2. More than 90% of the names are different
3. A first label of 40 characters or more

Only the tunnel meets all three.

## What left

The first label of each name is Base32 text, and the second is a counter. Put back in order, they decode to 25,072 bytes of invoice records:

```
INV-00000,79756,open;INV-00001,21869,open;INV-00002,97569,op
```

The invoices are made up. In a real case, this step tells you which data to report as exposed.

## Response

1. Isolate 192.168.56.102 and keep a copy of its memory and disk.
2. Block `tunnel.example` at the DNS resolver, and check whether any other host has looked it up.
3. Make all hosts use the internal resolver, and log every query there.
4. Alert on the three signs above. The limits fit this capture, so test them on your own traffic first.
