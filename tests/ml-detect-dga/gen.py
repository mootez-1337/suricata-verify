#!/usr/bin/env python3
"""Write input.pcap for the ml-detect dga test (synthetic traffic, no scapy).

10.0.0.30 (a DGA client) looks up 15 distinct random-looking domains, one A
query each over one UDP socket, 1 per second. Each second-level label is 12-16
characters of high-entropy base32, e.g. "kq3v9z7xw1m8.com": the shape a domain
generation algorithm produces.

10.0.0.31 (benign) looks up 15 ordinary names (www.google.com, ...), which share
no random second-level label and must not trip the detector.

The dga detector counts distinct registrable domains per client and 60 s window
whose second-level label is >= 10 chars and entropy >= 3.2, and fires from the
10th distinct one on: domains 10 to 15 from .30 are annotated. sid 9000013 then
alerts once (threshold) on the DGA host; .31 raises nothing.
"""
import collections
import math
import random
import struct
import sys

random.seed(13)
B32 = "abcdefghijklmnopqrstuvwxyz234567"
TLDS = ["com", "net", "org", "info", "biz"]
BENIGN = ["www.google.com", "mail.google.com", "www.youtube.com", "www.facebook.com",
          "www.wikipedia.org", "www.amazon.com", "login.microsoftonline.com", "www.apple.com",
          "www.reddit.com", "www.github.com", "cdn.cloudflare.com", "www.netflix.com",
          "www.bing.com", "outlook.office365.com", "www.linkedin.com"]


def entropy(s):  # Shannon bits per character, as the detector computes it
    c = collections.Counter(s)
    return -sum((k / len(s)) * math.log2(k / len(s)) for k in c.values())


def dga_domain():
    # a random second-level label that clears the detector's own bar
    # (>= 10 chars, entropy >= 3.2), so every emitted domain qualifies
    while True:
        n = random.randint(12, 16)
        sld = "".join(random.choice(B32) for _ in range(n))
        if len(sld) >= 10 and entropy(sld) >= 3.2:
            return sld + "." + random.choice(TLDS)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return ~s & 0xffff


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def qname(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(txid, name):
    # one question, A/IN, standard query, recursion desired
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)


def udp(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = csum(ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 17, len(u)) + u)
    u = u[:6] + struct.pack("!H", c or 0xffff) + u[8:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), random.randint(0, 65535), 0, 64, 17, 0,
                    ip4(src), ip4(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + h + u


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "input.pcap"
    pkts = []  # (t, bytes)
    txid = 0x1000
    # DGA client: 15 distinct random domains, one A query each, 1/s, one socket (sport 40000)
    seen = set()
    t = 0.0
    while len(seen) < 15:
        d = dga_domain()
        if d in seen:
            continue
        seen.add(d)
        pkts.append((t, udp("10.0.0.30", "10.0.0.53", 40000, 53, dns_query(txid, d))))
        txid += 1
        t += 1.0
    # benign client: 15 ordinary names, 1/s, interleaved in time
    t = 0.5
    for name in BENIGN:
        pkts.append((t, udp("10.0.0.31", "10.0.0.53", 41000, 53, dns_query(txid, name))))
        txid += 1
        t += 1.0
    pkts.sort(key=lambda x: x[0])

    with open(out, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))  # pcap global header (BE, Ethernet)
        for ts, raw in pkts:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack("!IIII", sec, usec, len(raw), len(raw)) + raw)


if __name__ == "__main__":
    main()
