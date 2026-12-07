"""
Network-Call - command line entry point

Examples:
    python main.py captures/demo_incident.pcap          (everything, one run)
    python main.py captures/demo_incident.pcap --quick  (text report only)
    python main.py --verify reports/demo_incident_evidence.json captures/demo_incident.pcap
    python main.py                      (asks for the file path)
"""

import argparse
import os
import sys

from version import __version__


def build_parser():

    parser = argparse.ArgumentParser(
        prog="network-call",
        description=(
            "Analyze a pcap/pcapng file and write an investigation report."
        )
    )

    parser.add_argument(
        "pcap",
        nargs="?",
        help="path to the capture file (asked interactively if omitted)"
    )

    parser.add_argument(
        "-o", "--output-dir",
        default="reports",
        help="folder for the generated reports (default: reports)"
    )

    parser.add_argument(
        "--quick",
        action="store_true",
        help=(
            "only write the text report (by default Network-Call also "
            "writes the JSON report, the timeline and the evidence manifest)"
        )
    )

    # Old options still work; everything is on by default now.
    for flag in ("--json", "--timeline", "--evidence", "--all"):
        parser.add_argument(flag, action="store_true", help=argparse.SUPPRESS)

    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help=(
            "keep passwords/tokens found in the traffic visible in the "
            "reports (by default their values are replaced with [REDACTED])"
        )
    )

    parser.add_argument(
        "--verify",
        metavar="MANIFEST",
        help=(
            "check an evidence manifest; pass the capture path as the "
            "normal argument to also re-check the capture hash"
        )
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"Network-Call {__version__}"
    )

    return parser


def print_summary(results, findings):

    stats = results["protocol_stats"]
    tcp = results["tcp_connection_stats"]

    print("\n========== Summary ==========")

    print(
        f"Packets: {stats['Total']} "
        f"(TCP {stats['TCP']}, UDP {stats['UDP']}, "
        f"ICMP {stats['ICMP']}, Other {stats['Other']})"
    )

    print(f"TCP connections: {tcp['total_connections']}")
    print(f"HTTP requests:   {results['http_request_count']}")
    print(
        f"DNS queries:     {results['dns_query_count']} "
        f"({len(results['dns_queries'])} unique domains)"
    )
    print(f"TLS handshakes:  {len(results.get('tls_client_hellos', []))}")

    print("\nTop talkers (packets):")

    for host in results.get("traffic_stats", {}).get("hosts", [])[:5]:
        print(
            f"  {host['ip']:<40} {host['packets_total']:>7} packets "
            f"({host['scope']})"
        )

    print(f"\nFindings: {len(findings)}")

    for finding in findings:
        print(f"  [{finding['severity']}] {finding['title']}")


def _safe_stdout():
    """Windows consoles may not be UTF-8; never crash while printing."""

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def _environment_warnings():
    """Things missing on this machine that silently reduce the analysis."""

    warnings = []

    try:
        from scapy.config import conf

        if not getattr(conf, "crypto_valid", True):
            warnings.append(
                "The 'cryptography' package is not installed, so TLS "
                "handshakes (SNI/ALPN) cannot be read and are reported as "
                "zero. Fix: pip install cryptography"
            )
    except ImportError:
        pass

    return warnings


def run_verify(args):

    from evidence import verify_manifest

    ok, messages = verify_manifest(args.verify, args.pcap)

    for message in messages:
        print(message)

    print("\nRESULT: " + ("VERIFIED" if ok else "NOT VERIFIED"))

    return 0 if ok else 2


def main(argv=None):

    _safe_stdout()

    args = build_parser().parse_args(argv)

    if args.verify:
        return run_verify(args)

    full = not args.quick
    args.json = args.timeline = args.evidence = full

    from pcap_reader import CaptureStream

    pcap_path = args.pcap or input("Enter the path to the pcap file: ")

    stream = CaptureStream(pcap_path)
    pcap_path = stream.path

    problem = stream.problem()

    if problem:
        print(problem)
        return 1

    # Imported here so --version / --verify work without Scapy installed.
    from analyzer import analyze_packets
    from investigation import generate_findings
    from report import generate_report, save_json_report

    results = analyze_packets(stream)

    warnings = _environment_warnings()

    if warnings:
        results["analysis_warnings"] = warnings

        for warning in warnings:
            print(f"WARNING: {warning}")

    total_packets = results["protocol_stats"]["Total"]

    if total_packets == 0:
        print(
            "No packets could be read"
            + (f" ({stream.error})" if stream.error else "")
            + ". Report was not generated."
        )
        return 1

    if stream.error:
        results["capture_warnings"] = [
            f"Reading stopped early after {total_packets} packet(s): "
            f"{stream.error}"
        ]
        print(f"WARNING: {results['capture_warnings'][0]}")

    findings = generate_findings(results)

    if not args.show_secrets:
        from redact import redact_in_place

        redact_in_place(results)
        redact_in_place(findings)

    print_summary(results, findings)

    pcap_name = os.path.splitext(os.path.basename(pcap_path))[0]

    def out(suffix):
        return os.path.join(args.output_dir, f"{pcap_name}_{suffix}")

    print()

    generate_report(results, out("report.txt"))

    if args.json:
        save_json_report(results, out("report.json"))

    if args.timeline:
        from timeline import build_timeline, render_timeline

        os.makedirs(args.output_dir, exist_ok=True)

        timeline_path = out("timeline.txt")

        with open(timeline_path, "w", encoding="utf-8") as handle:
            handle.write(render_timeline(build_timeline(results)))

        print(f"Timeline saved successfully: {timeline_path}")

    manifest = None

    if args.evidence:
        from evidence import build_manifest, save_manifest

        manifest = build_manifest(
            results, findings, pcap_path, packet_count=total_packets
        )

        manifest_path = save_manifest(manifest, out("evidence.json"))

        print(f"Evidence manifest saved successfully: {manifest_path}")
        print(f"Capture SHA-256: {manifest['source']['sha256']}")

    if full:
        from html_report import save_html_report

        save_html_report(
            results, findings, out("report.html"),
            source_name=os.path.basename(pcap_path), manifest=manifest,
        )

    return 0


def _pause_if_double_clicked():
    """The packaged Windows program closes its window when it finishes;
    when it was started by double-click, wait so the output can be read."""

    if getattr(sys, "frozen", False) and os.name == "nt" and len(sys.argv) == 1:
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass


if __name__ == "__main__":
    code = main()
    _pause_if_double_clicked()
    raise SystemExit(code)
