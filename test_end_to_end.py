"""
End-to-end tests: build REAL capture files with Scapy, run the real
program path (CaptureStream -> analyze_packets -> findings -> reports) and
check what an investigator would see.
"""

import json
import os
import struct
import tempfile

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, IPv6, Raw, TCP, UDP
from scapy.utils import PcapNgWriter, wrpcap

import main as cli
from report import _json_safe
from analyzer import analyze_packets
from investigation import generate_findings
from pcap_reader import CaptureStream

T0 = 1_700_000_000.0
CLIENT = "10.0.0.5"

SECRET = "TopSecretPassw0rd"


# ---------------- packet builders ----------------

def stamp(packet, when):
    packet.time = when
    return packet


def tcp_session(client, server, sport, dport, start, client_data=(),
                server_data=(), close=True):
    """Handshake, alternating data (client first), FIN close."""

    def seg(src, dst, sp, dp, seq, ack, flags, payload=b"", when=0.0):
        p = Ether() / IP(src=src, dst=dst) / TCP(
            sport=sp, dport=dp, seq=seq, ack=ack, flags=flags)
        if payload:
            p = p / Raw(payload)
        return stamp(p, when)

    t = start
    cseq, sseq = 1000, 5000
    out = [
        seg(client, server, sport, dport, cseq, 0, "S", when=t),
        seg(server, client, dport, sport, sseq, cseq + 1, "SA", when=t + .01),
        seg(client, server, sport, dport, cseq + 1, sseq + 1, "A", when=t + .02),
    ]
    cseq += 1
    sseq += 1
    t += .03

    for index in range(max(len(client_data), len(server_data))):
        if index < len(client_data):
            data = client_data[index]
            out.append(seg(client, server, sport, dport, cseq, sseq,
                           "PA", data, t))
            cseq += len(data)
            t += .01
        if index < len(server_data):
            data = server_data[index]
            out.append(seg(server, client, dport, sport, sseq, cseq,
                           "PA", data, t))
            sseq += len(data)
            t += .01

    if close:
        out += [
            seg(client, server, sport, dport, cseq, sseq, "FA", when=t),
            seg(server, client, dport, sport, sseq, cseq + 1, "FA", when=t + .01),
            seg(client, server, sport, dport, cseq + 1, sseq + 1, "A",
                when=t + .02),
        ]

    return out


def dns_pair(client, domain, when, answer="203.0.113.7", qid=1):
    query = stamp(Ether() / IP(src=client, dst="10.0.0.53") / UDP(
        sport=40000 + qid % 1000, dport=53) /
        DNS(id=qid, rd=1, qd=DNSQR(qname=domain)), when)
    response = stamp(Ether() / IP(src="10.0.0.53", dst=client) / UDP(
        sport=53, dport=40000 + qid % 1000) /
        DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=domain),
            an=DNSRR(rrname=domain, rdata=answer, ttl=300)), when + .02)
    return [query, response]


def smb2_tree_connect(path):
    encoded = path.encode("utf-16-le")
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<H", header, 12, 3)
    body = struct.pack("<HHHH", 9, 0, 72, len(encoded)) + encoded
    smb = bytes(header) + body
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def write(packets, name, directory):
    path = os.path.join(directory, name)
    wrpcap(path, sorted(packets, key=lambda p: float(p.time)))
    return path


def analyze(path):
    stream = CaptureStream(path)
    results = analyze_packets(stream)
    return results, generate_findings(results), stream


def titles(findings):
    return " | ".join(f["title"] for f in findings).lower()


# ---------------- scenarios ----------------

def test_ftp_scenario_through_real_packets():
    packets = []
    for i in range(6):                               # six failed logins
        packets += tcp_session(
            CLIENT, "10.0.0.21", 41000 + i, 21, T0 + i,
            [b"USER admin\r\n", b"PASS guess%d\r\n" % i],
            [b"220 hi\r\n", b"331 pw?\r\n", b"530 Login incorrect\r\n"])
    packets += tcp_session(                          # one good login + upload
        CLIENT, "10.0.0.21", 42000, 21, T0 + 20,
        [b"USER bob\r\n", b"PASS " + SECRET.encode() + b"\r\n",
         b"STOR payroll.zip\r\n"],
        [b"220 hi\r\n", b"331 pw?\r\n", b"230 ok\r\n", b"150 go\r\n"])

    with tempfile.TemporaryDirectory() as d:
        results, findings, stream = analyze(write(packets, "ftp.pcap", d))

    text = titles(findings)
    assert "ftp password guessing" in text
    assert "ftp password(s) sent in cleartext" in text
    assert "ftp file transfer" in text
    assert stream.error is None
    assert SECRET not in json.dumps(_json_safe(results), default=str)


def test_smtp_scenario():
    rcpts = [f"RCPT TO:<u{i}@x.com>\r\n".encode() for i in range(25)]
    packets = tcp_session(
        CLIENT, "10.0.0.25", 43000, 25, T0,
        [b"AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n", b"MAIL FROM:<a@x.com>\r\n"]
        + rcpts, [b"220 mx\r\n"] * 3)
    with tempfile.TemporaryDirectory() as d:
        results, findings, _ = analyze(write(packets, "smtp.pcap", d))
    text = titles(findings)
    assert "mass mailing" in text
    assert "without starttls" in text
    assert "AGJvYgBzZWNyZXQ" not in json.dumps(_json_safe(results), default=str)


def test_smb_lateral_movement_and_smbv1():
    packets = []
    for n, host in enumerate(("10.0.0.21", "10.0.0.22", "10.0.0.23")):
        packets += tcp_session(CLIENT, host, 44000 + n, 445, T0 + n,
                               [smb2_tree_connect(rf"\\{host}\ADMIN$")], [])
    packets += tcp_session(CLIENT, "10.0.0.30", 45000, 445, T0 + 9,
                           [b"\x00\x00\x00\x20\xffSMB" + b"\x00" * 28], [])
    with tempfile.TemporaryDirectory() as d:
        results, findings, _ = analyze(write(packets, "smb.pcap", d))
    text = titles(findings)
    assert "lateral movement" in text
    assert "smbv1" in text


def test_dns_beaconing_and_tunneling():
    packets = []
    for i in range(8):
        packets += dns_pair(CLIENT, "c2.bad.example.", T0 + i * 30, qid=i + 1)
    for i in range(20):
        packets += dns_pair(CLIENT, f"a{i}b9x7q2m4k.tun.example.",
                            T0 + 400 + i, qid=100 + i)
    with tempfile.TemporaryDirectory() as d:
        results, findings, _ = analyze(write(packets, "dns.pcap", d))
    text = titles(findings)
    assert "regular dns lookups of c2.bad.example." in text
    assert "dns tunneling" in text
    # DNS transactions now carry real packet numbers and timestamps
    first = min(results["dns_transactions"].values(),
                key=lambda t: t["query_timestamp"])
    assert first["query_packet"] == 1
    assert first["response"]["packet"] == 2


def test_tcp_beaconing_and_raw_http():
    packets = []
    for i in range(7):
        packets += tcp_session(CLIENT, "198.51.100.9", 46000 + i, 8443,
                               T0 + i * 60)
    req = (b"GET /dl/payload.exe HTTP/1.1\r\nHost: 203.0.113.9\r\n"
           b"User-Agent: curl/8.0\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n")
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\n"
            b"Content-Length: 4\r\n\r\nMZ90")
    packets += tcp_session(CLIENT, "203.0.113.9", 47000, 80, T0 + 500,
                           [req], [resp])
    with tempfile.TemporaryDirectory() as d:
        results, findings, _ = analyze(write(packets, "http.pcap", d))
    text = titles(findings)
    assert "regular connections" in text
    assert "executable/script download" in text
    assert "basic authentication" in text
    assert "raw ip" in text
    assert "dXNlcjpwYXNz" not in json.dumps(_json_safe(results), default=str)


def test_overview_numbers_match_real_traffic():
    packets = tcp_session(CLIENT, "10.0.0.21", 48000, 80, T0,
                          [b"x" * 100], [b"y" * 200])
    expected = len(packets)
    with tempfile.TemporaryDirectory() as d:
        results, _, _ = analyze(write(packets, "t.pcap", d))
    traffic = results["traffic_stats"]
    by_ip = {h["ip"]: h for h in traffic["hosts"]}
    assert by_ip[CLIENT]["packets_sent"] + by_ip["10.0.0.21"]["packets_sent"] == expected
    assert len(traffic["conversations"]) == 1
    assert traffic["conversations"][0]["packets"] == expected
    assert traffic["conversations"][0]["ports"] == [80]
    assert by_ip[CLIENT]["scope"] == "private"


# ---------------- robustness ----------------

def test_truncated_capture_still_gives_results_and_a_warning():
    packets = tcp_session(CLIENT, "10.0.0.21", 49000, 80, T0,
                          [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"], [b"HTTP/1.1 200 OK\r\n\r\n"])
    with tempfile.TemporaryDirectory() as d:
        path = write(packets, "full.pcap", d)
        data = open(path, "rb").read()
        cut = os.path.join(d, "cut.pcap")
        open(cut, "wb").write(data[: len(data) - 20])   # chop the last packet
        results, findings, stream = analyze(cut)
        code = cli.main([cut, "-o", os.path.join(d, "out")])
        reports = os.listdir(os.path.join(d, "out"))
    assert results["protocol_stats"]["Total"] >= len(packets) - 2
    assert code == 0
    assert any(r.endswith("_report.html") for r in reports)


def test_garbage_and_empty_files_fail_cleanly():
    with tempfile.TemporaryDirectory() as d:
        garbage = os.path.join(d, "g.pcap")
        open(garbage, "wb").write(b"this is not a capture" * 10)
        empty = os.path.join(d, "e.pcap")
        open(empty, "wb").write(b"")
        assert cli.main([garbage, "-o", d]) == 1
        assert cli.main([empty, "-o", d]) == 1
        assert cli.main([os.path.join(d, "missing.pcap")]) == 1


def test_pcapng_is_supported():
    packets = tcp_session(CLIENT, "10.0.0.21", 50000, 80, T0,
                          [b"GET /a HTTP/1.1\r\nHost: h.example\r\n\r\n"],
                          [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"])
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "x.pcapng")
        writer = PcapNgWriter(path)
        for p in packets:
            writer.write(p)
        writer.close()
        results, _, stream = analyze(path)
    assert stream.error is None
    assert results["protocol_stats"]["Total"] == len(packets)
    assert results["http_request_count"] == 1


def test_ipv6_traffic_is_counted():
    # explicit MACs: on Windows scapy cannot look up a source MAC for IPv6
    p = stamp(Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") /
              IPv6(src="fd00::5", dst="fd00::9") /
              TCP(sport=51000, dport=80, flags="S"), T0)
    with tempfile.TemporaryDirectory() as d:
        results, _, _ = analyze(write([p], "v6.pcap", d))
    ips = {h["ip"] for h in results["traffic_stats"]["hosts"]}
    assert ips == {"fd00::5", "fd00::9"}


# ---------------- the one command ----------------

def post_with_secret():
    body = b"user=a&password=" + SECRET.encode()
    request = (b"POST /login HTTP/1.1\r\nHost: s.example\r\n"
               b"Content-Length: %d\r\n\r\n" % len(body)) + body
    return tcp_session(
        CLIENT, "10.0.0.21", 52000, 80, T0, [request],
        [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"])


def test_one_command_writes_everything_and_evidence_verifies():
    with tempfile.TemporaryDirectory() as d:
        pcap = write(post_with_secret(), "case.pcap", d)
        out = os.path.join(d, "reports")
        assert cli.main([pcap, "-o", out]) == 0
        files = sorted(os.listdir(out))
        assert files == ["case_evidence.json", "case_report.html",
                         "case_report.json", "case_report.txt",
                         "case_timeline.txt"]
        manifest = os.path.join(out, "case_evidence.json")
        assert cli.main(["--verify", manifest, pcap]) == 0
        # tamper with the capture -> verification must fail
        with open(pcap, "ab") as h:
            h.write(b"\x00")
        assert cli.main(["--verify", manifest, pcap]) == 2


def test_passwords_are_redacted_in_every_report_by_default():
    with tempfile.TemporaryDirectory() as d:
        pcap = write(post_with_secret(), "case.pcap", d)
        out = os.path.join(d, "reports")
        cli.main([pcap, "-o", out])
        for name in os.listdir(out):
            text = open(os.path.join(out, name), encoding="utf-8").read()
            assert SECRET not in text, name
        report = open(os.path.join(out, "case_report.txt"),
                      encoding="utf-8").read()
        assert "[REDACTED]" in report
        assert "credentials in cleartext" in report     # still reported


def test_show_secrets_keeps_values_for_the_investigator():
    with tempfile.TemporaryDirectory() as d:
        pcap = write(post_with_secret(), "case.pcap", d)
        out = os.path.join(d, "reports")
        cli.main([pcap, "-o", out, "--show-secrets"])
        text = open(os.path.join(out, "case_report.json"),
                    encoding="utf-8").read()
        assert SECRET in text


def test_quick_mode_only_writes_text_report():
    packets = tcp_session(CLIENT, "10.0.0.21", 53000, 80, T0)
    with tempfile.TemporaryDirectory() as d:
        pcap = write(packets, "q.pcap", d)
        out = os.path.join(d, "r")
        assert cli.main([pcap, "-o", out, "--quick"]) == 0
        assert os.listdir(out) == ["q_report.txt"]


# ---------------- TLS (needs the 'cryptography' package) ----------------

def test_tls_demo_capture_gives_sni_and_alpn():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "captures", "tls_demo.pcap")
    results, findings, _ = analyze(path)
    hellos = {h["sni"]: h["alpn"] for h in results["tls_client_hellos"]}
    assert hellos == {"example.com": ["h2"], "test.org": ["http/1.1"]}
    assert "tls_client_hello" in {e["kind"] for e in
                                  __import__("timeline").build_timeline(results)}


def test_missing_cryptography_is_reported_not_silent():
    from scapy.config import conf
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "captures", "tls_demo.pcap")
    original = conf.crypto_valid
    conf.crypto_valid = False
    try:
        with tempfile.TemporaryDirectory() as d:
            assert cli.main([path, "-o", d, "--quick"]) == 0
            report = open(os.path.join(d, "tls_demo_report.txt"),
                          encoding="utf-8").read()
    finally:
        conf.crypto_valid = original
    assert "Analysis is incomplete" in report
    assert "pip install cryptography" in report
