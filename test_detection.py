from synthetic_results import (
    T0, connection, dns, empty_results, http_request, http_response,
    sample_incident,
)
from detection import run_detectors
from investigation import generate_findings


def titles(findings):
    return " | ".join(f["title"] for f in findings).lower()


def test_cleartext_credentials_detected_with_packets():
    findings = run_detectors(sample_incident())
    hit = next(f for f in findings if f["category"] == "credentials")
    assert hit["severity"] == "HIGH"
    assert hit["packets"] == [5]
    assert "hunter2" not in hit["details"]        # secret is never repeated
    assert hit["why"]


def test_basic_auth_detected():
    r = empty_results()
    r["http_requests"] = [http_request("GET", "a.com", "/", 3, T0, auth="Basic")]
    assert "basic authentication" in titles(run_detectors(r))


def test_dns_beaconing_detected():
    r = empty_results()
    for i in range(8):
        r["dns_transactions"][i] = dns(
            "c2.example.", "10.0.0.5", T0 + i * 30.0, 10 + i * 2
        )
    findings = run_detectors(r)
    beacon = next(f for f in findings if f["category"] == "beaconing")
    assert "c2.example." in beacon["title"]
    assert len(beacon["packets"]) == 8


def test_irregular_lookups_are_not_beaconing():
    r = empty_results()
    for i, offset in enumerate([0, 3, 50, 52, 200, 203, 900, 1500]):
        r["dns_transactions"][i] = dns("news.example.", "10.0.0.5", T0 + offset, i)
    assert not [f for f in run_detectors(r) if f["category"] == "beaconing"]


def test_fast_connections_are_not_beaconing():
    r = empty_results()
    for i in range(20):
        r["tcp_connections"][i] = connection(
            "10.0.0.5", 40000 + i, "1.2.3.4", 443, T0 + i * 0.1)
    assert not [f for f in run_detectors(r) if f["category"] == "beaconing"]


def test_tcp_beaconing_detected():
    r = empty_results()
    for i in range(7):
        r["tcp_connections"][i] = connection(
            "10.0.0.5", 40000 + i, "198.51.100.1", 8443, T0 + i * 60.0)
    assert "regular connections" in titles(run_detectors(r))


def test_dns_tunneling_detected():
    r = empty_results()
    for i in range(20):
        r["dns_transactions"][i] = dns(
            f"x{i}abcdef.tunnel.example.", "10.0.0.5", T0 + i, i * 2)
    findings = run_detectors(r)
    hit = next(f for f in findings if "tunneling" in f["title"].lower())
    assert hit["severity"] == "HIGH"


def test_fast_flux_detected():
    r = empty_results()
    ips = [f"203.0.113.{n}" for n in range(1, 7)]
    r["dns_transactions"][0] = dns("flux.example.", "10.0.0.5", T0, 1,
                                   answers=ips, ttl=30)
    r["dns_ip_mapping"] = {"flux.example.": ips}
    assert "fast-flux" in titles(run_detectors(r))


def test_scanner_user_agent_and_executable_download():
    r = empty_results()
    req = http_request("GET", "files.example", "/payload.exe", 4, T0,
                       user_agent="sqlmap/1.7")
    resp = http_response(200, 6, T0 + 1)
    r["http_requests"] = [req]
    r["http_transactions"] = [{"request": req, "response": resp,
                               "informational_responses": [],
                               "connection_key": None, "status": "matched"}]
    t = titles(run_detectors(r))
    assert "sqlmap" in t
    assert "executable" in t


def test_raw_ip_host_detected():
    r = empty_results()
    r["http_requests"] = [http_request("GET", "203.0.113.9", "/", 2, T0)]
    assert "raw ip" in titles(run_detectors(r))


def test_tls_without_sni_detected():
    findings = run_detectors(sample_incident())
    hit = next(f for f in findings if "without sni" in f["title"].lower())
    assert hit["packets"] == [12]


def test_random_looking_sni_detected():
    r = empty_results()
    r["tls_client_hellos"] = [{
        "source_ip": "10.0.0.5", "destination_ip": "1.2.3.4",
        "source_port": 5, "destination_port": 443,
        "sni": "xk3j9qpz7vm2wl8rtn4.com", "alpn": [],
        "timestamp": T0, "packet_number": 3, "connection_key": None}]
    assert "randomly" in titles(run_detectors(r))


def test_normal_sni_is_quiet():
    r = empty_results()
    r["tls_client_hellos"] = [{
        "source_ip": "10.0.0.5", "destination_ip": "1.2.3.4",
        "source_port": 5, "destination_port": 443,
        "sni": "www.example.com", "alpn": ["h2"],
        "timestamp": T0, "packet_number": 3, "connection_key": None}]
    assert run_detectors(r) == []


def test_host_sweep_detected():
    r = empty_results()
    for i in range(12):
        r["tcp_connections"][i] = connection(
            "10.0.0.9", 40000 + i, f"10.0.1.{i}", 445, T0 + i,
            established=False, termination="RST")
    assert "host sweep" in titles(run_detectors(r))


def test_suspicious_and_cleartext_ports():
    r = empty_results()
    r["tcp_connections"][0] = connection("10.0.0.5", 4000, "9.9.9.9", 4444, T0)
    r["tcp_connections"][1] = connection("10.0.0.5", 4001, "9.9.9.8", 23, T0)
    t = titles(run_detectors(r))
    assert "port 4444" in t
    assert "telnet" in t


def test_retransmission_storm():
    r = empty_results()
    r["tcp_sequence_events"] = [
        {"packet": i, "type": "FULL RETRANSMISSION", "connection": "c",
         "length": 5} for i in range(1, 13)]
    assert "retransmissions on one connection" in titles(run_detectors(r))


def test_quiet_capture_has_no_findings():
    assert run_detectors(empty_results()) == []


def test_one_broken_detector_does_not_hide_others(monkeypatch=None):
    import detection
    original = detection.DETECTORS

    def broken(results):
        raise RuntimeError("boom")

    detection.DETECTORS = (broken,) + original
    try:
        findings = run_detectors(sample_incident())
    finally:
        detection.DETECTORS = original

    assert any(f["category"] == "internal" for f in findings)
    assert any(f["category"] == "credentials" for f in findings)


def test_generate_findings_includes_detectors_and_is_sorted():
    findings = generate_findings(sample_incident())
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    ranks = [order[f["severity"]] for f in findings]
    assert ranks == sorted(ranks)
    assert any(f.get("why") for f in findings)
