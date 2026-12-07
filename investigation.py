"""
Network-Call - Investigation Findings

Turns the raw analysis results into a short list of things an investigator
should look at first. These are leads, not verdicts: every finding explains
what was seen so it can be verified in the packets themselves.
"""

import math
from collections import Counter, defaultdict

from detection import run_detectors


SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

STANDARD_HTTP_PORTS = {80, 8080, 8000, 8888}

# A source that tries this many different ports without ever completing a
# handshake is reported as a possible port scan.
PORT_SCAN_THRESHOLD = 10

# DNS labels this long are unusual for normal browsing and are typical of
# data hidden inside DNS names (DNS tunneling).
LONG_DNS_LABEL = 40


def _finding(severity, title, details):

    return {
        "severity": severity,
        "title": title,
        "details": details
    }


def _shannon_entropy(text):

    if not text:
        return 0.0

    counts = Counter(text)

    return -sum(
        (n / len(text)) * math.log2(n / len(text))
        for n in counts.values()
    )


def _connection_label(connection):

    endpoints = connection["endpoints"]

    return (
        f"{endpoints['client_ip']}:{endpoints['client_port']} -> "
        f"{endpoints['server_ip']}:{endpoints['server_port']}"
    )


# ==========================================
# DNS
# ==========================================

def _dns_findings(results):

    findings = []

    transactions = results.get("dns_transactions", {}).values()

    nxdomain = sorted({
        t["domain"]
        for t in transactions
        if t["response"] is not None
        and t["response"]["response_code"] == 3
    })

    if nxdomain:
        findings.append(_finding(
            "LOW",
            f"{len(nxdomain)} domain(s) returned NXDOMAIN",
            "Lookups for names that do not exist can indicate typos, "
            "malware using generated domains, or stale configuration: "
            + ", ".join(nxdomain[:10])
        ))

    no_response = sorted({
        t["domain"]
        for t in results.get("dns_transactions", {}).values()
        if t["response"] is None
    })

    if no_response:
        findings.append(_finding(
            "LOW",
            f"{len(no_response)} DNS query(ies) never got a response",
            "Possible blocked DNS, packet loss, or a capture that ended "
            "early: " + ", ".join(no_response[:10])
        ))

    unmatched = results.get("dns_transaction_stats", {}).get(
        "unmatched_responses", 0
    )

    if unmatched:
        findings.append(_finding(
            "MEDIUM",
            f"{unmatched} DNS response(s) without a matching query",
            "Either the capture started after the query was sent, or the "
            "response was unsolicited (a sign of DNS spoofing attempts)."
        ))

    suspicious = []

    for domain in results.get("dns_queries", {}):

        labels = domain.rstrip(".").split(".")

        longest = max(labels, key=len)

        if (
            len(longest) >= LONG_DNS_LABEL
            and _shannon_entropy(longest) > 3.0
        ):
            suspicious.append(domain)

    if suspicious:
        findings.append(_finding(
            "MEDIUM",
            f"{len(suspicious)} DNS name(s) with a very long random-looking label",
            "Long, high-entropy labels are a common sign of DNS tunneling "
            "or data exfiltration. Example: " + suspicious[0]
        ))

    return findings


# ==========================================
# TCP
# ==========================================

def _tcp_findings(results):

    findings = []

    connections = list(results.get("tcp_connections", {}).values())

    # ---- port scan heuristic
    unanswered = defaultdict(set)

    for connection in connections:

        if connection.get("midstream"):
            continue

        never_established = (
            connection["states"]["client"] != "ESTABLISHED"
            and connection["states"]["server"] != "ESTABLISHED"
            and connection["termination"] in (None, "RST")
        )

        if never_established:
            endpoints = connection["endpoints"]

            unanswered[
                (endpoints["client_ip"], endpoints["server_ip"])
            ].add(endpoints["server_port"])

    for (source, target), ports in unanswered.items():

        if len(ports) >= PORT_SCAN_THRESHOLD:
            findings.append(_finding(
                "HIGH",
                f"Possible port scan: {source} -> {target}",
                f"{len(ports)} different ports were probed without a "
                f"completed handshake (ports {min(ports)}-{max(ports)})."
            ))

    # ---- connections that never completed
    incomplete = [
        c for c in connections
        if not c.get("midstream")
        and c["states"]["client"] in ("SYN_SENT", "SYN_RECEIVED")
        and c["termination"] is None
    ]

    if incomplete:
        findings.append(_finding(
            "LOW",
            f"{len(incomplete)} connection(s) never completed the handshake",
            "Could be filtered ports, an offline host, or the capture "
            "ending mid-handshake: "
            + "; ".join(_connection_label(c) for c in incomplete[:5])
        ))

    # ---- resets
    resets = [c for c in connections if c["termination"] == "RST"]

    if resets:
        findings.append(_finding(
            "INFO",
            f"{len(resets)} connection(s) ended with a RST",
            "Resets mean a connection was refused or aborted: "
            + "; ".join(_connection_label(c) for c in resets[:5])
        ))

    # ---- capture started in the middle
    midstream = [c for c in connections if c.get("midstream")]

    if midstream:
        findings.append(_finding(
            "INFO",
            f"{len(midstream)} connection(s) started before the capture",
            "No handshake was seen, so client/server roles were guessed "
            "from the port numbers: "
            + "; ".join(_connection_label(c) for c in midstream[:5])
        ))

    # ---- retransmissions
    stats = results.get("tcp_sequence_stats", {})

    retransmissions = (
        stats.get("full_retransmissions", 0)
        + stats.get("partial_retransmissions", 0)
    )

    if retransmissions:
        findings.append(_finding(
            "LOW",
            f"{retransmissions} TCP retransmission(s) detected",
            f"{stats.get('retransmitted_bytes', 0)} bytes were sent more "
            "than once. Packet loss or congestion on the path is likely; "
            "see the TCP Retransmissions section for packet numbers."
        ))

    return findings


# ==========================================
# HTTP
# ==========================================

def _http_findings(results):

    findings = []

    requests = results.get("http_requests", [])

    if not requests:
        return findings

    hosts = sorted({r["host"] for r in requests if r.get("host")})

    findings.append(_finding(
        "MEDIUM",
        f"{len(requests)} unencrypted HTTP request(s) found",
        "Cleartext HTTP exposes URLs, headers and content to anyone on "
        "the path. Hosts: " + ", ".join(hosts[:10])
    ))

    posts = [r for r in requests if r["method"] in ("POST", "PUT")]

    if posts:
        findings.append(_finding(
            "MEDIUM",
            f"{len(posts)} HTTP POST/PUT request(s) in cleartext",
            "Data was sent to the server without encryption: "
            + "; ".join(
                f"{r['method']} {r.get('host') or r['destination_ip']}"
                f"{r['path']}"
                for r in posts[:5]
            )
        ))

    unusual = [
        r for r in requests
        if r["destination_port"] not in STANDARD_HTTP_PORTS
    ]

    if unusual:
        ports = sorted({r["destination_port"] for r in unusual})

        findings.append(_finding(
            "LOW",
            f"HTTP seen on non-standard port(s): "
            + ", ".join(str(p) for p in ports),
            "Services running HTTP on unusual ports are worth checking "
            "(admin panels, proxies, command-and-control)."
        ))

    return findings


# ==========================================
# PUBLIC API
# ==========================================

def generate_findings(results):
    """
    Return a list of findings sorted from most to least important.

    Each finding is a dict with: severity, title, details.
    """

    findings = []

    findings.extend(_tcp_findings(results))
    findings.extend(_dns_findings(results))
    findings.extend(_http_findings(results))

    for warning in results.get("capture_warnings", []):
        findings.append(_finding(
            "INFO",
            "Capture file is incomplete or damaged",
            warning + " Results cover only the packets that were read."
        ))

    for warning in results.get("analysis_warnings", []):
        findings.append(_finding("MEDIUM", "Analysis is incomplete", warning))

    # Advanced detectors add "why" and supporting packet numbers.
    findings.extend(run_detectors(results))

    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])

    return findings
