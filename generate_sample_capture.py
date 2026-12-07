"""
Network-Call - sample capture generator

Builds a fake (but realistic) pcap file so Network-Call can be tried without
real traffic. Everything in it is invented: documentation IP ranges
(RFC 5737), *.example.test domains and a made-up password.

The story inside demo_incident.pcap:

  * the capture starts while a TLS connection is already running
    (no handshake -> "mid-connection" support)
  * DNS lookups: normal, NXDOMAIN, no answer, and one very long
    random-looking name (looks like DNS tunneling)
  * a plain HTTP GET, then a login POST with the password in cleartext,
    where one segment is lost and sent again and two segments arrive out
    of order
  * a request whose TCP sequence numbers wrap around 2**32
  * HTTP on a non-standard port (8081)
  * a refused connection (RST)
  * a port scan from 203.0.113.66 against 192.168.56.20
  * short frames padded to 60 bytes, like a real network card does

Usage:
    python generate_sample_capture.py
    python generate_sample_capture.py -o captures/my_test.pcap
    python generate_sample_capture.py --extra-sessions 50 --seed 7
"""

import argparse
import os
import random
from datetime import datetime, timezone

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap


START_TIME = datetime(
    2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc
).timestamp()

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:01"

WORKSTATION = "192.168.56.10"
DNS_SERVER = "192.168.56.1"
INTERNAL_APP = "192.168.56.50"
SCAN_TARGET = "192.168.56.20"
SCANNER = "203.0.113.66"
WEB_SERVER = "198.51.100.20"
TLS_SERVER = "198.51.100.30"


class Capture:
    """Collects packets, gives them timestamps and pads short frames."""

    def __init__(self):
        self.frames = []

    def add(self, packet, timestamp):

        raw = bytes(packet)

        # Real Ethernet cards pad frames to the 60 byte minimum.
        if len(raw) < 60:
            raw += b"\x00" * (60 - len(raw))

        frame = Ether(raw)
        frame.time = timestamp

        self.frames.append(frame)

    def save(self, path):

        self.frames.sort(key=lambda frame: float(frame.time))

        directory = os.path.dirname(path)

        if directory:
            os.makedirs(directory, exist_ok=True)

        wrpcap(path, self.frames)


class TcpFlow:
    """Builds one TCP conversation packet by packet."""

    def __init__(self, capture, start, client, client_port,
                 server, server_port, client_isn, server_isn):

        self.capture = capture
        self.time = start

        self.client = client
        self.client_port = client_port
        self.server = server
        self.server_port = server_port

        self.seq = {"client": client_isn, "server": server_isn}

    # ---- low level -------------------------------------------------

    def _packet(self, side, flags, seq, ack, data=b""):

        if side == "client":
            src, sport = self.client, self.client_port
            dst, dport = self.server, self.server_port
            src_mac, dst_mac = CLIENT_MAC, SERVER_MAC
        else:
            src, sport = self.server, self.server_port
            dst, dport = self.client, self.client_port
            src_mac, dst_mac = SERVER_MAC, CLIENT_MAC

        packet = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, flags=flags,
                  seq=seq & 0xFFFFFFFF, ack=ack & 0xFFFFFFFF)
        )

        if data:
            packet = packet / Raw(load=data)

        return packet

    def _emit(self, side, flags, seq, ack, data=b"", delay=0.01, at=None):

        self.time += delay

        self.capture.add(
            self._packet(side, flags, seq, ack, data),
            self.time if at is None else at
        )

    @staticmethod
    def _other(side):
        return "server" if side == "client" else "client"

    # ---- high level ------------------------------------------------

    def handshake(self):

        self._emit("client", "S", self.seq["client"], 0)
        self.seq["client"] += 1

        self._emit("server", "SA", self.seq["server"], self.seq["client"])
        self.seq["server"] += 1

        self._emit("client", "A", self.seq["client"], self.seq["server"])

    def send(self, side, data, delay=0.01, ack_it=True):
        """Send data and (optionally) let the other side acknowledge it."""

        other = self._other(side)

        self._emit(side, "PA", self.seq[side], self.seq[other],
                   data, delay)

        self.seq[side] += len(data)

        if ack_it:
            self._emit(other, "A", self.seq[other], self.seq[side])

    def send_segment_at(self, side, seq, data, at):
        """Send a segment with an explicit sequence number and time."""

        other = self._other(side)

        self.capture.add(
            self._packet(side, "PA", seq, self.seq[other], data),
            at
        )

    def close(self):

        self._emit("client", "FA", self.seq["client"], self.seq["server"])
        self.seq["client"] += 1

        self._emit("server", "FA", self.seq["server"], self.seq["client"])
        self.seq["server"] += 1

        self._emit("client", "A", self.seq["client"], self.seq["server"])


# ======================================================================
# DNS
# ======================================================================

def dns_lookup(capture, when, domain, record_type="A", answer=None,
               rcode=0, respond=True, client_port=40000, txid=0x1000):

    qtype = {"A": 1, "TXT": 16}[record_type]

    base = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=WORKSTATION, dst=DNS_SERVER)
        / UDP(sport=client_port, dport=53)
        / DNS(id=txid, rd=1, qd=DNSQR(qname=domain, qtype=qtype))
    )

    capture.add(base, when)

    if not respond:
        return

    answers = None

    if answer is not None:
        answers = DNSRR(rrname=domain, type=qtype, ttl=300, rdata=answer)

    reply = (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=DNS_SERVER, dst=WORKSTATION)
        / UDP(sport=53, dport=client_port)
        / DNS(id=txid, qr=1, aa=0, rd=1, ra=1, rcode=rcode,
              qd=DNSQR(qname=domain, qtype=qtype),
              an=answers,
              ancount=1 if answers else 0)
    )

    capture.add(reply, when + 0.02)


# ======================================================================
# SCENARIO
# ======================================================================

def build_scenario(capture, rng):

    t = START_TIME

    # --- 1. capture starts in the middle of a TLS session -------------
    tls = TcpFlow(capture, t, WORKSTATION, 51234, TLS_SERVER, 443,
                  client_isn=700000, server_isn=900000)

    tls.send("server", bytes(rng.randrange(256) for _ in range(120)))
    tls.send("client", bytes(rng.randrange(256) for _ in range(60)))

    # --- 2. DNS --------------------------------------------------------
    dns_lookup(capture, t + 1.0, "web.example.test.", "A",
               WEB_SERVER, txid=0x1001, client_port=40001)

    dns_lookup(capture, t + 1.5, "update-check.example.test.", "A",
               rcode=3, txid=0x1002, client_port=40002)

    dns_lookup(capture, t + 2.0, "www.example.test.", "A",
               respond=False, txid=0x1003, client_port=40003)

    tunnel_label = "".join(
        rng.choice("0123456789abcdefghijklmnopqrstuvwxyz")
        for _ in range(52)
    )

    dns_lookup(capture, t + 2.5, f"{tunnel_label}.t.example.test.", "TXT",
               rcode=3, txid=0x1004, client_port=40004)

    # --- 3. plain HTTP GET --------------------------------------------
    web = TcpFlow(capture, t + 3.0, WORKSTATION, 50001, WEB_SERVER, 80,
                  client_isn=1000, server_isn=5000)

    web.handshake()

    web.send("client", (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: web.example.test\r\n"
        b"User-Agent: Mozilla/5.0 (DemoBrowser)\r\n"
        b"\r\n"
    ))

    web.send("server", (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 13\r\n\r\n"
        b"<h1>Hello</h1>"
    ))

    # --- 4. login POST: loss, retransmission and reordering ------------
    login_body = b"user=alice&password=demo123&remember=1"

    post_headers = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: web.example.test\r\n"
        b"User-Agent: Mozilla/5.0 (DemoBrowser)\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(login_body)}\r\n\r\n".encode()
    )

    post = post_headers + login_body

    first, second, third = post[:70], post[70:140], post[140:]

    base_seq = web.seq["client"]

    t_post = web.time + 0.5

    # segment 1 and 3 arrive first, 2 arrives late (out-of-order)
    web.send_segment_at("client", base_seq, first, t_post)

    web.send_segment_at("client", base_seq + len(first) + len(second),
                        third, t_post + 0.010)

    web.send_segment_at("client", base_seq + len(first),
                        second, t_post + 0.050)

    # the first segment is sent again (the ACK was lost)
    web.send_segment_at("client", base_seq, first, t_post + 0.300)

    web.seq["client"] = base_seq + len(post)

    web.time = t_post + 0.4

    web._emit("server", "A", web.seq["server"], web.seq["client"])

    web.send("server", (
        b"HTTP/1.1 302 Found\r\n"
        b"Content-Length: 0\r\n\r\n"
    ))

    web.close()

    # --- 5. request that crosses the 32-bit sequence wrap -------------
    wrap = TcpFlow(capture, t + 6.0, WORKSTATION, 50002, WEB_SERVER, 80,
                   client_isn=0xFFFFFFF0, server_isn=7000)

    wrap.handshake()

    request = (
        b"GET /wraparound HTTP/1.1\r\n"
        b"Host: web.example.test\r\n"
        b"User-Agent: Mozilla/5.0 (DemoBrowser)\r\n\r\n"
    )

    wrap.send("client", request[:20])
    wrap.send("client", request[20:])

    wrap.send("server", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    wrap.close()

    # --- 6. HTTP on a non-standard port --------------------------------
    app = TcpFlow(capture, t + 7.0, WORKSTATION, 50003, INTERNAL_APP, 8081,
                  client_isn=20000, server_isn=30000)

    app.handshake()

    app.send("client", (
        b"GET /admin HTTP/1.1\r\n"
        b"Host: 192.168.56.50:8081\r\n"
        b"User-Agent: curl/8.4.0\r\n\r\n"
    ))

    app.send("server", b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")

    app.close()

    # --- 7. refused connection -----------------------------------------
    refused = TcpFlow(capture, t + 8.0, WORKSTATION, 50004, INTERNAL_APP,
                      9999, client_isn=40000, server_isn=0)

    refused._emit("client", "S", 40000, 0)
    refused._emit("server", "RA", 0, 40001)

    # --- 8. port scan ----------------------------------------------------
    scan_time = t + 10.0

    for index, port in enumerate(range(20, 35)):

        scan = TcpFlow(capture, scan_time + index * 0.02, SCANNER,
                       44000 + index, SCAN_TARGET, port,
                       client_isn=90000 + index, server_isn=60000 + index)

        scan._emit("client", "S", scan.seq["client"], 0)

        if port == 22:
            # an open port: SYN-ACK, then the scanner resets
            scan._emit("server", "SA", scan.seq["server"],
                       scan.seq["client"] + 1)
            scan._emit("client", "R", scan.seq["client"] + 1, 0)
        else:
            scan._emit("server", "RA", 0, scan.seq["client"] + 1)


def add_background_traffic(capture, rng, sessions):
    """Random harmless browsing so bigger captures can be generated."""

    names = ["news", "shop", "mail", "docs", "cdn", "blog", "wiki", "maps"]

    for index in range(sessions):

        when = START_TIME + 20 + index * rng.uniform(0.3, 1.2)

        name = f"{rng.choice(names)}{index}.example.test."

        address = f"198.51.100.{rng.randrange(40, 250)}"

        dns_lookup(capture, when, name, "A", address,
                   txid=0x2000 + index, client_port=41000 + index)

        flow = TcpFlow(capture, when + 0.1, WORKSTATION, 52000 + index,
                       address, 80, client_isn=rng.randrange(2 ** 32),
                       server_isn=rng.randrange(2 ** 32))

        flow.handshake()

        flow.send("client", (
            f"GET /{rng.choice(['', 'a', 'b/c', 'img.png'])} HTTP/1.1\r\n"
            f"Host: {name.rstrip('.')}\r\n"
            "User-Agent: Mozilla/5.0 (DemoBrowser)\r\n\r\n"
        ).encode())

        flow.send("server", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        flow.close()


def main():

    parser = argparse.ArgumentParser(
        description="Generate a fake pcap file for testing Network-Call."
    )

    parser.add_argument("-o", "--output",
                        default="captures/demo_incident.pcap")

    parser.add_argument("--extra-sessions", type=int, default=0,
                        help="add N random background browsing sessions")

    parser.add_argument("--seed", type=int, default=1234)

    args = parser.parse_args()

    rng = random.Random(args.seed)

    capture = Capture()

    build_scenario(capture, rng)

    if args.extra_sessions > 0:
        add_background_traffic(capture, rng, args.extra_sessions)

    capture.save(args.output)

    print(f"Wrote {len(capture.frames)} packets to {args.output}")


if __name__ == "__main__":
    main()
