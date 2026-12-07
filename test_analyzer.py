"""
Smoke test: run the whole pipeline (read -> analyze -> report) on the
DNS capture that ships with the project.

(This file used to be a copy of main.py that waited for keyboard input.
The command line tool now lives in main.py.)
"""

import os
import tempfile

from analyzer import analyze_packets
from pcap_reader import load_capture
from report import generate_report


def test_full_pipeline_on_dns_capture():

    packets = load_capture("captures/dns.cap")

    assert len(packets) > 0

    results = analyze_packets(packets)

    assert results["protocol_stats"]["Total"] == len(packets)
    assert results["dns_query_count"] > 0

    with tempfile.TemporaryDirectory() as folder:

        report_path = generate_report(
            results,
            os.path.join(folder, "dns_report.txt")
        )

        with open(report_path, encoding="utf-8") as file:
            report = file.read()

    assert "Network-Call - Network Analyzer" in report
    assert "DNS Summary" in report


if __name__ == "__main__":
    test_full_pipeline_on_dns_capture()
    print("Full pipeline test passed!")
