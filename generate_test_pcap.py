#!/usr/bin/env python3
"""
Generate a realistic, reproducible test capture for the DPI engine.

Every TCP connection is complete and bidirectional (3-way handshake, client
request, server response, FIN teardown) with correct sequence numbers and
valid IPv4/TCP/UDP checksums, so the file opens cleanly in Wireshark.

Included traffic:
  * 16 TLS connections with SNI (YouTube, Facebook, TikTok, GitHub, ...)
  * 1 TLS Client Hello split across two TCP segments (tests reassembly)
  * 1 TLS connection on 802.1Q VLAN 10
  * 2 plain HTTP connections
  * 4 DNS queries + responses
  * 1 QUIC Initial (UDP/443)
  * traffic from 192.168.1.50 (TCP + ICMP) for IP-blocking tests
  * 1 ARP frame (non-IP, must be forwarded untouched)

Usage:
  python3 generate_test_pcap.py                     # -> test_dpi.pcap
  python3 generate_test_pcap.py -o big.pcap --scale 2000   # benchmark file
"""

import argparse
import random
import struct

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

CLIENT_MAC = "00:11:22:33:44:55"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"

TLS_SITES = [
    ("142.250.185.206", "www.google.com"),
    ("142.250.185.110", "www.youtube.com"),
    ("157.240.1.35", "www.facebook.com"),
    ("157.240.1.174", "www.instagram.com"),
    ("104.244.42.65", "twitter.com"),
    ("52.94.236.248", "www.amazon.com"),
    ("23.52.167.61", "www.netflix.com"),
    ("140.82.114.4", "github.com"),
    ("35.186.224.25", "zoom.us"),
    ("149.154.167.99", "web.telegram.org"),
    ("99.86.0.100", "www.tiktok.com"),
    ("35.186.224.47", "open.spotify.com"),
    ("104.16.124.96", "www.cloudflare.com"),
    ("13.107.42.14", "www.microsoft.com"),
    ("17.253.144.10", "www.apple.com"),
    ("142.250.185.99", "rr3---sn-a5mekn6s.googlevideo.com"),
]
HTTP_SITES = [("93.184.216.34", "example.com"), ("54.208.105.16", "httpbin.org")]
DNS_QUERIES = ["www.google.com", "www.youtube.com", "www.facebook.com", "api.twitter.com"]


# --------------------------------------------------------------------------
# Low-level encoders
# --------------------------------------------------------------------------
def ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ethernet(src_mac, dst_mac, ethertype, vlan=None):
    hdr = bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", ""))
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan & 0x0FFF)
    return hdr + struct.pack("!H", ethertype)


def ipv4(src, dst, proto, payload, rng):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), rng.randint(1, 65535), 0x4000, 64, proto, 0,
                      ip_bytes(src), ip_bytes(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + payload


def tcp_segment(src, dst, sport, dport, seq, ack, flags, payload=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0)
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    csum = checksum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", csum) + hdr[18:] + payload


def udp_datagram(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 17, len(hdr) + len(payload))
    csum = checksum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", csum) + payload


def tls_client_hello(sni, rng):
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0x0000, len(name) + 5, len(name) + 3, 0, len(name)) + name
    groups = struct.pack("!HHHHH", 0x000A, 6, 4, 0x001D, 0x0017)
    versions = struct.pack("!HHBHH", 0x002B, 5, 4, 0x0304, 0x0303)
    alpn = struct.pack("!HHHB", 0x0010, 5, 3, 2) + b"h2"
    extensions = sni_ext + groups + versions + alpn
    body = (struct.pack("!H", 0x0303) + bytes(rng.getrandbits(8) for _ in range(32)) + b"\x20" +
            bytes(rng.getrandbits(8) for _ in range(32)) + struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303) +
            b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16" + struct.pack("!HH", 0x0301, len(handshake)) + handshake


def tls_server_flight(rng, size=180):
    """Opaque bytes shaped like ServerHello + encrypted records."""
    hello = b"\x16\x03\x03" + struct.pack("!H", 90) + bytes(rng.getrandbits(8) for _ in range(90))
    data = b"\x17\x03\x03" + struct.pack("!H", size) + bytes(rng.getrandbits(8) for _ in range(size))
    return hello + data


def tls_app_data(rng, size):
    return b"\x17\x03\x03" + struct.pack("!H", size) + bytes(rng.getrandbits(8) for _ in range(size))


def dns_message(domain, txid, response=False, answer_ip=None):
    flags = 0x8180 if response else 0x0100
    q = b"".join(bytes([len(l)]) + l.encode() for l in domain.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
    msg = struct.pack("!HHHHHH", txid, flags, 1, 1 if response else 0, 0, 0) + q
    if response:
        msg += struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ip_bytes(answer_ip)
    return msg


def quic_initial(rng):
    dcid = bytes(rng.getrandbits(8) for _ in range(8))
    head = bytes([0xC3]) + struct.pack("!I", 1) + bytes([8]) + dcid + b"\x00" + b"\x00"
    return head + bytes(rng.getrandbits(8) for _ in range(1200 - len(head)))


# --------------------------------------------------------------------------
# Capture writer with simple connection helpers
# --------------------------------------------------------------------------
class Capture:
    def __init__(self, path, rng, start_time=1700000000.0):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.rng = rng
        self.t = start_time
        self.count = 0

    def frame(self, data):
        self.t += self.rng.uniform(0.0002, 0.004)
        sec = int(self.t)
        usec = int((self.t - sec) * 1e6)
        self.f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        self.f.write(data)
        self.count += 1

    def ip_frame(self, src, dst, proto, l4, to_server=True, vlan=None):
        smac, dmac = (CLIENT_MAC, GATEWAY_MAC) if to_server else (GATEWAY_MAC, CLIENT_MAC)
        self.frame(ethernet(smac, dmac, 0x0800, vlan) + ipv4(src, dst, proto, l4, self.rng))

    def close(self):
        self.f.close()


class TcpConnection:
    """Tracks sequence numbers for both sides of one TCP connection."""

    def __init__(self, cap, client, server, sport, dport, vlan=None):
        self.cap, self.c, self.s, self.sp, self.dp, self.vlan = cap, client, server, sport, dport, vlan
        self.cseq = cap.rng.randint(0, 2**32 - 1)
        self.sseq = cap.rng.randint(0, 2**32 - 1)

    def _send(self, from_client, flags, payload=b""):
        if from_client:
            seg = tcp_segment(self.c, self.s, self.sp, self.dp, self.cseq, self.sseq, flags, payload)
            self.cap.ip_frame(self.c, self.s, 6, seg, True, self.vlan)
            self.cseq += len(payload) + (1 if flags & (TCP_SYN | TCP_FIN) else 0)
        else:
            seg = tcp_segment(self.s, self.c, self.dp, self.sp, self.sseq, self.cseq, flags, payload)
            self.cap.ip_frame(self.s, self.c, 6, seg, False, self.vlan)
            self.sseq += len(payload) + (1 if flags & (TCP_SYN | TCP_FIN) else 0)

    def handshake(self):
        seg = tcp_segment(self.c, self.s, self.sp, self.dp, self.cseq, 0, TCP_SYN)
        self.cap.ip_frame(self.c, self.s, 6, seg, True, self.vlan)
        self.cseq += 1
        self._send(False, TCP_SYN | TCP_ACK)
        self._send(True, TCP_ACK)

    def client(self, payload):
        self._send(True, TCP_PSH | TCP_ACK, payload)

    def server(self, payload):
        self._send(False, TCP_PSH | TCP_ACK, payload)

    def ack_from_client(self):
        self._send(True, TCP_ACK)

    def close(self):
        self._send(True, TCP_FIN | TCP_ACK)
        self._send(False, TCP_FIN | TCP_ACK)
        self._send(True, TCP_ACK)


def tls_session(cap, client, server, sni, split_at=None, vlan=None):
    rng = cap.rng
    conn = TcpConnection(cap, client, server, rng.randint(49152, 65535), 443, vlan)
    conn.handshake()
    hello = tls_client_hello(sni, rng)
    if split_at:
        conn.client(hello[:split_at])
        conn.client(hello[split_at:])
    else:
        conn.client(hello)
    conn.server(tls_server_flight(rng))
    conn.client(tls_app_data(rng, rng.randint(60, 400)))
    conn.server(tls_app_data(rng, rng.randint(400, 1300)))
    conn.ack_from_client()
    conn.close()


def http_session(cap, client, server, host):
    conn = TcpConnection(cap, client, server, cap.rng.randint(49152, 65535), 80)
    conn.handshake()
    conn.client(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: DPI-Test/3.0\r\nAccept: */*\r\n\r\n".encode())
    body = b"<html><body>hello</body></html>"
    conn.server(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(body)).encode() +
                b"\r\n\r\n" + body)
    conn.ack_from_client()
    conn.close()


def generate(cap, client_ip, dns_server="8.8.8.8"):
    rng = cap.rng
    for i, domain in enumerate(DNS_QUERIES):
        sport, txid = rng.randint(49152, 65535), rng.randint(1, 65535)
        cap.ip_frame(client_ip, dns_server, 17, udp_datagram(client_ip, dns_server, sport, 53, dns_message(domain, txid)))
        resp = dns_message(domain, txid, True, TLS_SITES[i][0])
        cap.ip_frame(dns_server, client_ip, 17, udp_datagram(dns_server, client_ip, 53, sport, resp), False)

    for server, sni in TLS_SITES:
        tls_session(cap, client_ip, server, sni)
    tls_session(cap, client_ip, "162.159.135.232", "discord.com", split_at=60)  # split Client Hello
    tls_session(cap, client_ip, "140.82.112.3", "api.github.com", vlan=10)      # VLAN-tagged

    for server, host in HTTP_SITES:
        http_session(cap, client_ip, server, host)

    quic_port = rng.randint(49152, 65535)
    cap.ip_frame(client_ip, "142.250.185.110", 17, udp_datagram(client_ip, "142.250.185.110", quic_port, 443,
                                                               quic_initial(rng)))


def generate_blocked_host(cap, blocked_ip="192.168.1.50"):
    tls_session(cap, blocked_ip, "172.217.0.100", "www.wikipedia.org")
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping-payload"
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    cap.ip_frame(blocked_ip, "1.1.1.1", 1, icmp)


def arp_frame(cap):
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes.fromhex(CLIENT_MAC.replace(":", "")) + \
        ip_bytes("192.168.1.100") + b"\x00" * 6 + ip_bytes("192.168.1.1")
    cap.frame(ethernet(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", 0x0806) + arp)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", default="test_dpi.pcap")
    ap.add_argument("--scale", type=int, default=1, help="repeat the traffic N times from N different clients")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    cap = Capture(args.output, rng)
    arp_frame(cap)
    for i in range(args.scale):
        client_ip = "192.168.1.100" if i == 0 else f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
        generate(cap, client_ip)
    generate_blocked_host(cap)
    cap.close()
    print(f"Wrote {cap.count} packets to {args.output} "
          f"({len(TLS_SITES) + 2} TLS, {len(HTTP_SITES)} HTTP, {len(DNS_QUERIES)} DNS flows per client, "
          f"{args.scale} client(s))")


if __name__ == "__main__":
    main()
