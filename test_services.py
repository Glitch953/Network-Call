import struct

from detection import run_detectors
from services import ServiceScanner, is_admin_share
from synthetic_results import empty_results
from timeline import build_timeline

C, S = "10.0.0.5", "10.0.0.21"


def feed(scanner, number, payload, sport, dport, src=C, dst=S):
    scanner.add_record(number, 100.0 + number, src, dst, sport, dport, payload)


def kinds(scanner):
    return [(e["protocol"], e["kind"]) for e in scanner.events]


def smb2_tree_connect(path):
    encoded = path.encode("utf-16-le")
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)       # header size
    struct.pack_into("<H", header, 12, 3)       # command TREE_CONNECT
    struct.pack_into("<I", header, 16, 0)       # request
    body = struct.pack("<HHHH", 9, 0, 72, len(encoded)) + encoded
    smb = bytes(header) + body
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def with_events(scanner):
    r = empty_results()
    r["service_activity"] = scanner.summary()
    return r


# ---------------- FTP ----------------

def test_ftp_login_never_stores_password():
    s = ServiceScanner()
    feed(s, 1, b"USER alice\r\n", 40000, 21)
    feed(s, 2, b"PASS hunter2\r\n", 40000, 21)
    feed(s, 3, b"230 Login ok\r\n", 21, 40000, src=S, dst=C)
    assert kinds(s) == [("FTP", "login_attempt"), ("FTP", "password_sent"),
                        ("FTP", "login_ok")]
    assert "hunter2" not in repr(s.summary())
    assert s.events[0]["detail"]["user"] == "alice"


def test_ftp_transfers_are_recorded():
    s = ServiceScanner()
    feed(s, 1, b"STOR secrets.zip\r\nRETR backup.tar\r\n", 40000, 21)
    assert [e["detail"]["file"] for e in s.events] == [
        "secrets.zip", "backup.tar"]


def test_ftp_brute_force_detected():
    s = ServiceScanner()
    for i in range(6):
        feed(s, i, b"530 Login incorrect\r\n", 21, 40000, src=S, dst=C)
    hit = next(f for f in run_detectors(with_events(s))
               if f["category"] == "ftp")
    assert hit["severity"] == "HIGH" and len(hit["packets"]) == 6


def test_ftp_password_finding_lists_user_and_packet():
    s = ServiceScanner()
    feed(s, 4, b"USER bob\r\n", 40000, 21)
    feed(s, 5, b"PASS x\r\n", 40000, 21)
    hit = next(f for f in run_detectors(with_events(s))
               if "FTP password" in f["title"])
    assert "bob" in hit["details"] and hit["packets"] == [5]


# ---------------- SMTP ----------------

def test_smtp_commands():
    s = ServiceScanner()
    feed(s, 1, b"MAIL FROM:<a@x.com>\r\nRCPT TO:<b@y.com>\r\n", 50000, 25)
    feed(s, 2, b"AUTH PLAIN AGFiYwBzZWNyZXQ=\r\n", 50000, 25)
    assert kinds(s) == [("SMTP", "mail_from"), ("SMTP", "rcpt_to"),
                        ("SMTP", "auth")]
    assert s.events[1]["detail"]["address"] == "b@y.com"
    assert "AGFiYwBzZWNyZXQ" not in repr(s.summary())


def test_smtp_auth_without_starttls_flagged_but_not_with_it():
    s = ServiceScanner()
    feed(s, 1, b"AUTH LOGIN\r\n", 50000, 587)
    assert any("without STARTTLS" in f["title"]
               for f in run_detectors(with_events(s)))
    feed(s, 2, b"STARTTLS\r\n", 50000, 587)
    assert not any("without STARTTLS" in f["title"]
                   for f in run_detectors(with_events(s)))


def test_smtp_mass_mailing():
    s = ServiceScanner()
    for i in range(25):
        feed(s, i, f"RCPT TO:<u{i}@x.com>\r\n".encode(), 50000, 25)
    assert any("Mass mailing" in f["title"]
               for f in run_detectors(with_events(s)))


# ---------------- SMB ----------------

def test_smb1_detected():
    s = ServiceScanner()
    feed(s, 1, b"\x00\x00\x00\x20\xffSMB" + b"\x00" * 28, 50000, 445)
    assert kinds(s) == [("SMB", "smb1")]
    assert any("SMBv1" in f["title"] for f in run_detectors(with_events(s)))


def test_smb2_tree_connect_path_parsed():
    s = ServiceScanner()
    feed(s, 1, smb2_tree_connect(r"\\10.0.0.21\ADMIN$"), 50000, 445)
    assert s.events[0]["detail"]["share"] == r"\\10.0.0.21\ADMIN$"


def test_single_admin_share_is_medium_three_hosts_is_high():
    s = ServiceScanner()
    feed(s, 1, smb2_tree_connect(r"\\h1\C$"), 50000, 445, dst="10.0.0.21")
    found = run_detectors(with_events(s))
    assert [f["severity"] for f in found if f["category"] == "smb"] == ["MEDIUM"]

    for n, host in enumerate(("10.0.0.22", "10.0.0.23"), start=2):
        feed(s, n, smb2_tree_connect(r"\\h\ADMIN$"), 50000 + n, 445, dst=host)
    found = run_detectors(with_events(s))
    assert [f["severity"] for f in found if f["category"] == "smb"] == ["HIGH"]


def test_normal_share_is_not_flagged():
    s = ServiceScanner()
    feed(s, 1, smb2_tree_connect(r"\\fileserver\Public"), 50000, 445)
    assert run_detectors(with_events(s)) == []


def test_smb_server_responses_are_ignored():
    s = ServiceScanner()
    payload = bytearray(smb2_tree_connect(r"\\h\C$"))
    struct.pack_into("<I", payload, 4 + 16, 1)      # response flag
    feed(s, 1, bytes(payload), 445, 50000)
    assert s.events == []


def test_truncated_and_garbage_payloads_never_crash():
    s = ServiceScanner()
    feed(s, 1, b"\x00\x00\x00\x08\xfeSMB", 50000, 445)
    feed(s, 2, b"\xff\xfe\x00garbage", 50000, 21)
    feed(s, 3, b"", 50000, 25)
    s.add(object(), 4)
    assert is_admin_share(None) is False


def test_service_events_reach_the_timeline():
    s = ServiceScanner()
    feed(s, 7, b"USER carol\r\n", 40000, 21)
    events = build_timeline(with_events(s))
    assert events[0]["protocol"] == "FTP" and events[0]["packet"] == 7
