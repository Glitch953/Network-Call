import os
import re
import tempfile

from html_report import render_html, save_html_report
from investigation import generate_findings
from synthetic_results import T0, dns, http_request, sample_incident
from test_overview import sample_counter

EVIL = "<script>alert(1)</script>"


def full_results():
    r = sample_incident()
    r["protocol_stats"] = {"Total": 12, "TCP": 10, "UDP": 2, "ICMP": 0, "Other": 0}
    r["tcp_connection_stats"] = {"total_connections": 1}
    r["traffic_stats"] = sample_counter()
    return r


def page(results=None):
    results = results or full_results()
    return render_html(results, generate_findings(results), "case.pcap")


def test_page_contains_main_sections():
    html = page()
    for text in ("Findings (", "Top IP addresses", "Conversations",
                 "Timeline", "10.0.0.5", "93.184.216.34", "evil.example"):
        assert text in html
    assert html.startswith("<!DOCTYPE html>")


def test_severity_badges_present():
    html = page()
    assert 'badge HIGH' in html


def test_attacker_controlled_text_is_escaped_everywhere():
    r = full_results()
    r["http_requests"] = [http_request(
        "GET", EVIL, "/" + EVIL, 3, T0, user_agent="sqlmap " + EVIL)]
    r["dns_transactions"][("x",)] = dns(EVIL + ".", "10.0.0.5", T0, 20,
                                        answers=["1.2.3.4"])
    r["tls_client_hellos"][0]["sni"] = EVIL
    r["traffic_stats"]["hosts"][0]["ip"] = EVIL
    html = page(r)
    assert "<script>" not in html.lower().replace(
        '<meta http-equiv="content-security-policy"', "")
    assert "&lt;script&gt;" in html


def test_page_is_self_contained_and_forbids_scripts():
    html = page()
    assert "default-src 'none'" in html
    assert not re.search(r'(src|href)\s*=\s*["\']https?://', html)
    assert "<script" not in html.lower()
    assert "<link" not in html.lower()


def test_empty_results_render():
    from synthetic_results import empty_results
    r = empty_results()
    r["protocol_stats"] = {"Total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
    html = render_html(r, [], "empty.pcap")
    assert "Nothing notable was found." in html


def test_evidence_block_shown_when_manifest_given():
    from evidence import build_manifest
    r = full_results()
    with tempfile.TemporaryDirectory() as d:
        pcap = os.path.join(d, "c.pcap")
        open(pcap, "wb").write(b"abc")
        manifest = build_manifest(r, generate_findings(r), pcap, 12)
        html = render_html(r, generate_findings(r), "c.pcap", manifest)
    assert manifest["source"]["sha256"] in html
    assert manifest["manifest_sha256"] in html


def test_save_never_overwrites():
    r = full_results()
    findings = generate_findings(r)
    with tempfile.TemporaryDirectory() as d:
        first = save_html_report(r, findings, os.path.join(d, "a.html"))
        second = save_html_report(r, findings, os.path.join(d, "a.html"))
    assert first != second
