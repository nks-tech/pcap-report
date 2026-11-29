#!/usr/bin/python3
"""Generate synthetic capture files for testing pcap-report (stdlib only).

Usage: python3 tests/make_test_pcap.py [output-dir]
Creates test.pcap, test-sll2.pcap and test.pcapng.
"""
import os
import socket
import struct
import sys

MAC_A, MAC_B, MAC_C = "aa:00:00:00:00:01", "bb:00:00:00:00:02", "cc:00:00:00:00:03"


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def eth(dst, src, etype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, payload, ttl=64):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000,
                      ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def ipv6(src, dst, nh, payload):
    return (struct.pack("!IHBB", 6 << 28, len(payload), nh, 64)
            + socket.inet_pton(socket.AF_INET6, src)
            + socket.inet_pton(socket.AF_INET6, dst) + payload)


def tcp(sport, dport, seq, ack, flags, payload=b"", win=64240):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags,
                       win, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns_query(name, qtype=1):
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", qtype, 1)


def dns_response(name, rcode, answers, qtype=1):
    msg = struct.pack("!HHHHHH", 0x1234, 0x8180 | rcode, 1, answers, 0, 0)
    msg += qname(name) + struct.pack("!HH", qtype, 1)
    for _ in range(answers):   # compressed-name A record
        msg += b"\xc0\x0c" + struct.pack("!HHIH4s", 1, 1, 60, 4, bytes([93, 184, 216, 34]))
    return msg


def arp(op, smac, sip, tmac, tip):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac(smac),
                       socket.inet_aton(sip), mac(tmac), socket.inet_aton(tip))


def client_hello(sni):
    n = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    body = (b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01"
            + b"\x01\x00" + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build_packets():
    pk = []
    E = lambda src, dst, l3, etype=0x0800: eth(dst, src, etype, l3)  # noqa
    cli, srv, web, tls = "10.0.0.5", "10.0.0.1", "10.0.0.9", "10.0.0.10"
    get = b"GET /index.html HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: t\r\n\r\n"
    # HTTP session with a retransmission and a reset
    pk.append(E(MAC_A, MAC_B, ipv4(cli, web, 6, tcp(40000, 80, 100, 0, 0x02))))
    pk.append(E(MAC_B, MAC_A, ipv4(web, cli, 6, tcp(80, 40000, 500, 101, 0x12))))
    pk.append(E(MAC_A, MAC_B, ipv4(cli, web, 6, tcp(40000, 80, 101, 501, 0x10))))
    pk.append(E(MAC_A, MAC_B, ipv4(cli, web, 6, tcp(40000, 80, 101, 501, 0x18, get))))
    pk.append(E(MAC_A, MAC_B, ipv4(cli, web, 6, tcp(40000, 80, 101, 501, 0x18, get))))
    pk.append(E(MAC_B, MAC_A, ipv4(web, cli, 6, tcp(80, 40000, 501, 101 + len(get), 0x04))))
    # TLS handshake start with SNI
    pk.append(E(MAC_A, MAC_B, ipv4(cli, tls, 6, tcp(40001, 443, 1000, 0, 0x02))))
    pk.append(E(MAC_B, MAC_A, ipv4(tls, cli, 6, tcp(443, 40001, 9000, 1001, 0x12))))
    pk.append(E(MAC_A, MAC_B, ipv4(cli, tls, 6, tcp(40001, 443, 1001, 9001, 0x18, client_hello("example.org")))))
    # zero window
    pk.append(E(MAC_B, MAC_A, ipv4(tls, cli, 6, tcp(443, 40001, 9001, 1100, 0x10, win=0))))
    # ethernet-padded pure ACK (6 padding bytes must not count as payload)
    pk.append(E(MAC_A, MAC_B, ipv4(cli, tls, 6, tcp(40001, 443, 1100, 9001, 0x10))) + b"\0" * 6)
    # unanswered SYNs
    for sp in (41000, 41001):
        pk.append(E(MAC_A, MAC_B, ipv4(cli, "10.0.0.77", 6, tcp(sp, 22, 5, 0, 0x02))))
    # port scan: 25 ports
    for port in range(1, 26):
        pk.append(E(MAC_C, MAC_A, ipv4("10.0.0.66", cli, 6, tcp(55555, port, 7, 0, 0x02))))
    # DNS
    pk.append(E(MAC_A, MAC_B, ipv4(cli, srv, 17, udp(50000, 53, dns_query("example.com")))))
    pk.append(E(MAC_B, MAC_A, ipv4(srv, cli, 17, udp(53, 50000, dns_response("example.com", 0, 1)))))
    pk.append(E(MAC_A, MAC_B, ipv4(cli, srv, 17, udp(50001, 53, dns_query("nonexist.invalid", 28)))))
    pk.append(E(MAC_B, MAC_A, ipv4(srv, cli, 17, udp(53, 50001, dns_response("nonexist.invalid", 3, 0, 28)))))
    # ARP, including a conflicting claim for 10.0.0.1
    bc = "ff:ff:ff:ff:ff:ff"
    pk.append(eth(bc, MAC_A, 0x0806, arp(1, MAC_A, cli, "00:00:00:00:00:00", srv)))
    pk.append(eth(MAC_A, MAC_B, 0x0806, arp(2, MAC_B, srv, MAC_A, cli)))
    pk.append(eth(MAC_A, MAC_C, 0x0806, arp(2, MAC_C, srv, MAC_A, cli)))
    # ICMP echo
    pk.append(E(MAC_A, MAC_B, ipv4(cli, srv, 1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"x" * 16)))
    pk.append(E(MAC_B, MAC_A, ipv4(srv, cli, 1, struct.pack("!BBHHH", 0, 0, 0, 1, 1) + b"x" * 16)))
    # IPv6 TCP SYN
    pk.append(eth(MAC_B, MAC_A, 0x86DD, ipv6("fe80::1", "fe80::2", 6, tcp(45000, 8080, 1, 0, 0x02))))
    # VLAN-tagged UDP
    vl = struct.pack("!HH", 100, 0x0800) + ipv4(cli, srv, 17, udp(6000, 6001, b"hi"))
    pk.append(eth(MAC_B, MAC_A, 0x8100, vl))
    # truncated garbage (should be flagged malformed, not crash)
    pk.append(eth(MAC_B, MAC_A, 0x0800, b"\x45\x00\x00\x28\x00"))
    return pk


def write_pcap(path, linktype, frames, wrap=None):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for i, fr in enumerate(frames):
            fr = wrap(fr) if wrap else fr
            f.write(struct.pack("<IIII", 1795000000 + i // 100, (i % 100) * 10000, len(fr), len(fr)) + fr)


def write_pcapng(path, frames):
    def block(btype, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", btype, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)       # nanosecond resolution
    out += block(1, struct.pack("<HHI", 1, 0, 65535) + opts)
    for i, fr in enumerate(frames):
        ns = (1795000000 + i // 100) * 10**9 + (i % 100) * 10000 * 1000
        out += block(6, struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, len(fr), len(fr)) + fr)
    with open(path, "wb") as f:
        f.write(out)


def sll2(frame):
    """Rewrap an Ethernet frame as Linux cooked v2 (what 'tcpdump -i any' writes)."""
    etype = struct.unpack("!H", frame[12:14])[0]
    if etype in (0x8100,):
        return None
    hdr = struct.pack("!HHIHBB8s", etype, 0, 2, 1, 0, 6, frame[6:12] + b"\0\0")
    return hdr + frame[14:]


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(outdir, exist_ok=True)
    frames = build_packets()
    write_pcap(os.path.join(outdir, "test.pcap"), 1, frames)
    write_pcapng(os.path.join(outdir, "test.pcapng"), frames)
    cooked = [x for x in (sll2(fr) for fr in frames) if x is not None]
    write_pcap(os.path.join(outdir, "test-sll2.pcap"), 276, cooked)
    print("wrote %d packets to %s" % (len(frames), outdir))
