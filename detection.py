"""
Network-Call - Advanced Detection

Rule based detectors that run on the analysis results. Every finding says
WHY it was raised ("why") and which packets support it ("packets"), so the
investigator can verify it. These are indicators, not verdicts.

Finding format (same as investigation.py, with extra keys):
    severity, title, details, why, packets, category
"""

import math
import re
import statistics
from collections import Counter, defaultdict

from services import is_admin_share


# ==========================================
# THRESHOLDS (kept in one place on purpose)
# ==========================================

BEACON_MIN_EVENTS = 6          # at least this many repeats
BEACON_MAX_JITTER = 0.20       # interval std-dev / mean must be below this
BEACON_MIN_INTERVAL = 1.0      # seconds; faster than this is just traffic

TUNNEL_MIN_SUBDOMAINS = 15     # unique subdomains under one parent domain
FTP_BRUTE_FORCE_FAILURES = 5   # failed FTP logins from one client
SMTP_MASS_RECIPIENTS = 20      # RCPT TO commands from one client
ADMIN_SHARE_HOSTS = 3          # hosts one client opens admin shares on
FAST_FLUX_MIN_IPS = 5
FAST_FLUX_MAX_TTL = 60

HOST_SCAN_MIN_TARGETS = 10     # distinct hosts probed on the same port
RETRANSMISSION_STORM = 10      # retransmissions on one connection

SUSPICIOUS_USER_AGENTS = (
    "sqlmap", "nikto", "nmap", "masscan", "hydra", "gobuster", "dirbuster",
    "wpscan", "zgrab", "python-requests", "python-urllib", "curl/", "wget/",
    "powershell", "go-http-client",
)

# Ports that are rarely used by normal software.
SUSPICIOUS_PORTS = {
    4444: "default Metasploit listener",
    1337: "common backdoor/hacker port",
    31337: "classic backdoor port",
    6667: "IRC (used by old botnets)",
    5555: "ADB / common reverse-shell port",
    9001: "Tor relay default port",
}

CLEARTEXT_SERVICES = {
    21: "FTP",
    23: "Telnet",
    110: "POP3",
    143: "IMAP",
}

CREDENTIAL_KEYS = re.compile(
    r"(?:^|[?&;\s{,\"'])"
    r"(password|passwd|pwd|pass|token|api[_-]?key|secret|auth)"
    r"[\"']?\s*[=:]",
    re.IGNORECASE,
)

RISKY_EXTENSIONS = (
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".msi", ".sh", ".elf", ".apk", ".hta",
)

RISKY_CONTENT_TYPES = (
    "application/x-msdownload", "application/x-dosexec",
    "application/x-executable", "application/x-sh",
    "application/x-msdos-program", "application/java-archive",
)

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _finding(severity, category, title, details, why, packets=None):

    return {
        "severity": severity,
        "category": category,
        "title": title,
        "details": details,
        "why": why,
        "packets": sorted({p for p in (packets or []) if p is not None}),
    }


def _entropy(text):

    if not text:
        return 0.0

    counts = Counter(text)

    return -sum(
        (n / len(text)) * math.log2(n / len(text)) for n in counts.values()
    )


def _short(items, count=5):

    items = list(items)
    text = ", ".join(str(i) for i in items[:count])

    if len(items) > count:
        text += f" (+{len(items) - count} more)"

    return text


# ==========================================
# BEACONING
# ==========================================

def _intervals(times):

    times = sorted(times)

    return [b - a for a, b in zip(times, times[1:])]


def _beacon_check(times):
    """Return (mean_interval, jitter) when the times look automatic."""

    if len(times) < BEACON_MIN_EVENTS:
        return None

    gaps = _intervals(times)
    mean = statistics.mean(gaps)

    if mean < BEACON_MIN_INTERVAL:
        return None

    jitter = statistics.pstdev(gaps) / mean

    if jitter > BEACON_MAX_JITTER:
        return None

    return mean, jitter


def detect_beaconing(results):

    findings = []

    # --- repeated TCP connections from one client to one service
    groups = defaultdict(list)

    for connection in results.get("tcp_connections", {}).values():

        if connection.get("midstream") or connection.get("first_seen") is None:
            continue

        endpoints = connection["endpoints"]

        groups[(
            endpoints["client_ip"],
            endpoints["server_ip"],
            endpoints["server_port"],
        )].append(float(connection["first_seen"]))

    for (client, server, port), times in groups.items():

        check = _beacon_check(times)

        if check:
            mean, jitter = check

            findings.append(_finding(
                "MEDIUM", "beaconing",
                f"Regular connections: {client} -> {server}:{port}",
                f"{len(times)} connections about every {mean:.1f}s "
                f"(timing variation {jitter * 100:.0f}%).",
                "Software that calls home on a timer (malware beacons, "
                "agents, scheduled jobs) connects at near-constant "
                "intervals, while people do not. Check what this host is.",
            ))

    # --- repeated DNS lookups of the same name by one client
    dns_groups = defaultdict(list)

    for transaction in results.get("dns_transactions", {}).values():

        if transaction.get("query_timestamp") is None:
            continue

        dns_groups[(
            transaction.get("client_ip"), transaction["domain"]
        )].append((
            float(transaction["query_timestamp"]),
            transaction.get("query_packet"),
        ))

    for (client, domain), items in dns_groups.items():

        check = _beacon_check([t for t, _ in items])

        if check:
            mean, jitter = check

            findings.append(_finding(
                "MEDIUM", "beaconing",
                f"Regular DNS lookups of {domain} by {client}",
                f"{len(items)} lookups about every {mean:.1f}s "
                f"(timing variation {jitter * 100:.0f}%).",
                "Looking up the same name at fixed intervals is typical "
                "of command-and-control polling.",
                packets=[p for _, p in items],
            ))

    return findings


# ==========================================
# DNS
# ==========================================

def _parent_domain(domain):

    labels = domain.rstrip(".").split(".")

    return ".".join(labels[-2:]) if len(labels) >= 2 else domain


def detect_dns_anomalies(results):

    findings = []
    transactions = list(results.get("dns_transactions", {}).values())

    # --- many unique subdomains of one parent (tunneling)
    subdomains = defaultdict(set)
    packets = defaultdict(list)

    for t in transactions:

        domain = t["domain"].rstrip(".")
        parent = _parent_domain(domain)

        if domain != parent:
            subdomains[parent].add(domain)
            packets[parent].append(t.get("query_packet"))

    for parent, names in subdomains.items():

        if len(names) >= TUNNEL_MIN_SUBDOMAINS:
            findings.append(_finding(
                "HIGH", "dns",
                f"Possible DNS tunneling through {parent}",
                f"{len(names)} different subdomains were queried. "
                f"Example: {sorted(names)[0]}",
                "Tunneling tools hide data inside many unique subdomain "
                "names. Normal sites use few distinct subdomains.",
                packets=packets[parent][:50],
            ))

    # --- TXT / NULL queries (common for tunnels and C2)
    odd = Counter(
        t["domain"] for t in transactions
        if t.get("query_type") in (10, 16, "TXT", "NULL")
    )

    for domain, count in odd.items():

        if count >= 5:
            findings.append(_finding(
                "LOW", "dns",
                f"Many TXT/NULL queries for {domain}",
                f"{count} queries of type TXT or NULL.",
                "TXT and NULL records can carry arbitrary data and are "
                "favoured by DNS tunnels, but mail checks also use TXT.",
            ))

    # --- fast flux: many IPs with very short TTL
    ttl_by_domain = defaultdict(lambda: 10 ** 9)

    for t in transactions:

        response = t.get("response") or {}

        for answer in response.get("answers", []):

            if answer.get("type") in ("A", "AAAA"):
                ttl_by_domain[t["domain"]] = min(
                    ttl_by_domain[t["domain"]], answer.get("ttl", 10 ** 9)
                )

    for domain, ips in results.get("dns_ip_mapping", {}).items():

        if (
            len(ips) >= FAST_FLUX_MIN_IPS
            and ttl_by_domain.get(domain, 10 ** 9) <= FAST_FLUX_MAX_TTL
        ):
            findings.append(_finding(
                "MEDIUM", "dns",
                f"Possible fast-flux domain: {domain}",
                f"{len(ips)} different IPs with TTL "
                f"{ttl_by_domain[domain]}s or less.",
                "Botnets rotate many IPs behind one name with tiny TTLs. "
                "Some CDNs behave the same way, so confirm the owner.",
            ))

    return findings


# ==========================================
# HTTP
# ==========================================

def detect_http_anomalies(results):

    findings = []

    requests = results.get("http_requests", [])

    # --- credentials in cleartext
    leaked = []
    basic = []

    for r in requests:

        text = f"{r.get('path', '')} {r.get('body') or ''}"

        if CREDENTIAL_KEYS.search(text):
            leaked.append(r)

        if (r.get("authorization_scheme") or "").lower() == "basic":
            basic.append(r)

    if leaked:
        findings.append(_finding(
            "HIGH", "credentials",
            f"{len(leaked)} HTTP request(s) appear to send credentials "
            "in cleartext",
            "Fields such as password/token/api_key were found in: "
            + _short(
                f"{r['method']} {r.get('host') or r['destination_ip']}"
                f"{r['path'].split('?')[0]}" for r in leaked
            ),
            "Anyone on the network path can read these values because "
            "HTTP is not encrypted. The values themselves are not "
            "repeated here; read them in the packets.",
            packets=[p for r in leaked for p in r.get("packet_numbers", [])],
        ))

    if basic:
        findings.append(_finding(
            "HIGH", "credentials",
            f"{len(basic)} HTTP request(s) use Basic authentication "
            "over cleartext",
            "Hosts: " + _short(sorted({
                r.get("host") or r["destination_ip"] for r in basic
            })),
            "Basic authentication only base64-encodes the password, so "
            "it can be decoded by anyone who captured the traffic.",
            packets=[p for r in basic for p in r.get("packet_numbers", [])],
        ))

    # --- suspicious tools / missing user agent
    tools = defaultdict(list)

    for r in requests:

        agent = (r.get("user_agent") or "").lower()

        for token in SUSPICIOUS_USER_AGENTS:
            if token in agent:
                tools[token].append(r)
                break

    for token, items in tools.items():

        scanner = token in (
            "sqlmap", "nikto", "nmap", "masscan", "hydra", "gobuster",
            "dirbuster", "wpscan", "zgrab",
        )

        findings.append(_finding(
            "HIGH" if scanner else "LOW", "http",
            f"HTTP client identifies as '{token.strip('/')}' "
            f"({len(items)} request(s))",
            "Targets: " + _short(sorted({
                i.get("host") or i["destination_ip"] for i in items
            })),
            "Attack and scanning tools announce themselves in the "
            "User-Agent header; scripting tools (curl, python) are also "
            "used by malware but are common for admins too."
            if scanner else
            "Scripting clients are normal for admins and developers, but "
            "they are also what malware downloaders use.",
            packets=[p for i in items for p in i.get("packet_numbers", [])],
        ))

    # --- risky downloads
    risky = []

    for transaction in results.get("http_transactions", []):

        request = transaction.get("request")
        response = transaction.get("response")

        if not request or not response:
            continue

        path = request["path"].split("?")[0].lower()
        content_type = (
            (response.get("headers") or {}).get("content-type", "").lower()
        )

        if (
            response.get("status_code") == 200
            and (
                path.endswith(RISKY_EXTENSIONS)
                or any(c in content_type for c in RISKY_CONTENT_TYPES)
            )
        ):
            risky.append(transaction)

    if risky:
        findings.append(_finding(
            "HIGH", "http",
            f"{len(risky)} executable/script download(s) over HTTP",
            "Files: " + _short(
                f"{t['request'].get('host') or t['request']['destination_ip']}"
                f"{t['request']['path'].split('?')[0]}" for t in risky
            ),
            "Executables fetched over unencrypted HTTP can be swapped "
            "by an attacker on the path and are a classic malware "
            "delivery step.",
            packets=[
                p for t in risky
                for p in (t["request"].get("packet_numbers", [])
                          + t["response"].get("packet_numbers", []))
            ],
        ))

    # --- direct-to-IP HTTP (Host header is an IP address)
    direct = [
        r for r in requests
        if r.get("host") and IPV4_RE.match(r["host"].split(":")[0])
    ]

    if direct:
        findings.append(_finding(
            "LOW", "http",
            f"{len(direct)} HTTP request(s) addressed to a raw IP",
            "Hosts: " + _short(sorted({r["host"] for r in direct})),
            "Legitimate sites are almost always requested by name. "
            "Requests to bare IPs are common for malware and internal "
            "tools.",
            packets=[p for r in direct for p in r.get("packet_numbers", [])],
        ))

    return findings


# ==========================================
# TLS
# ==========================================

def detect_tls_anomalies(results):

    findings = []

    hellos = results.get("tls_client_hellos", [])
    known_names = {d.rstrip(".").lower() for d in results.get(
        "dns_ip_mapping", {}
    )}
    known_ips = {
        str(ip) for ips in results.get("dns_ip_mapping", {}).values()
        for ip in ips
    }

    no_sni = [h for h in hellos if not h.get("sni")]

    if no_sni:
        findings.append(_finding(
            "LOW", "tls",
            f"{len(no_sni)} TLS connection(s) without SNI",
            "Servers: " + _short(sorted({
                f"{h['destination_ip']}:{h['destination_port']}"
                for h in no_sni
            })),
            "Browsers always send a server name. Clients that omit it "
            "are often scripts, scanners or malware talking to an IP.",
            packets=[h.get("packet_number") for h in no_sni],
        ))

    ip_sni = [
        h for h in hellos
        if h.get("sni") and IPV4_RE.match(h["sni"])
    ]

    if ip_sni:
        findings.append(_finding(
            "LOW", "tls",
            f"{len(ip_sni)} TLS connection(s) with an IP address as SNI",
            "SNI values: " + _short(sorted({h["sni"] for h in ip_sni})),
            "A server name that is a bare IP is not valid for normal "
            "websites and suggests a custom client.",
            packets=[h.get("packet_number") for h in ip_sni],
        ))

    random_looking = []

    for h in hellos:

        sni = h.get("sni")

        if not sni or IPV4_RE.match(sni):
            continue

        label = sni.split(".")[0]

        if len(label) >= 16 and _entropy(label) > 3.5:
            random_looking.append(h)

    if random_looking:
        findings.append(_finding(
            "MEDIUM", "tls",
            f"{len(random_looking)} TLS server name(s) look randomly "
            "generated",
            "Names: " + _short(sorted({h["sni"] for h in random_looking})),
            "Domain generation algorithms used by malware produce long "
            "random-looking names. Some CDN hostnames look similar.",
            packets=[h.get("packet_number") for h in random_looking],
        ))

    # --- TLS to a server whose name or IP was never looked up in DNS
    if results.get("dns_transactions"):

        unresolved = [
            h for h in hellos
            if h.get("sni")
            and not IPV4_RE.match(h["sni"])
            and h["sni"].lower() not in known_names
            and h["destination_ip"] not in known_ips
        ]

        if unresolved:
            findings.append(_finding(
                "INFO", "tls",
                f"{len(unresolved)} TLS connection(s) to names with no "
                "DNS lookup in this capture",
                "Names: " + _short(sorted({h["sni"] for h in unresolved})),
                "Either DNS was cached/encrypted/captured elsewhere, or "
                "the client had the address built in (hard-coded).",
                packets=[h.get("packet_number") for h in unresolved],
            ))

    return findings


# ==========================================
# TCP / NETWORK
# ==========================================

def detect_network_anomalies(results):

    findings = []

    connections = list(results.get("tcp_connections", {}).values())

    # --- horizontal scan: one host probing many hosts on one port
    failed = defaultdict(set)

    for c in connections:

        if c.get("midstream"):
            continue

        never_established = (
            c["states"]["client"] != "ESTABLISHED"
            and c["states"]["server"] != "ESTABLISHED"
            and c["termination"] in (None, "RST")
        )

        if never_established:
            e = c["endpoints"]
            failed[(e["client_ip"], e["server_port"])].add(e["server_ip"])

    for (source, port), targets in failed.items():

        if len(targets) >= HOST_SCAN_MIN_TARGETS:
            findings.append(_finding(
                "HIGH", "scan",
                f"Possible host sweep: {source} probing port {port}",
                f"{len(targets)} different hosts were probed on port "
                f"{port} without a completed handshake.",
                "Looking for the same service on many machines is how "
                "worms and attackers map a network.",
            ))

    # --- connections on suspicious / cleartext ports
    risky = defaultdict(list)
    cleartext = defaultdict(list)

    for c in connections:

        port = c["endpoints"]["server_port"]
        established = c["states"]["client"] == "ESTABLISHED" or c.get(
            "midstream"
        )

        if not established:
            continue

        if port in SUSPICIOUS_PORTS:
            risky[port].append(c)

        if port in CLEARTEXT_SERVICES:
            cleartext[port].append(c)

    for port, items in risky.items():
        findings.append(_finding(
            "MEDIUM", "network",
            f"{len(items)} connection(s) to port {port} "
            f"({SUSPICIOUS_PORTS[port]})",
            "Servers: " + _short(sorted({
                c["endpoints"]["server_ip"] for c in items
            })),
            "This port is rarely used by normal software and is tied to "
            "attack tooling. It can still be a legitimate custom service.",
        ))

    for port, items in cleartext.items():
        findings.append(_finding(
            "MEDIUM", "credentials",
            f"{len(items)} {CLEARTEXT_SERVICES[port]} connection(s) "
            "(cleartext protocol)",
            "Servers: " + _short(sorted({
                c["endpoints"]["server_ip"] for c in items
            })),
            f"{CLEARTEXT_SERVICES[port]} sends logins and data without "
            "encryption, so credentials can be read from the capture.",
        ))

    # --- retransmission storms
    per_connection = defaultdict(list)

    for event in results.get("tcp_sequence_events", []):

        if "RETRANSMISSION" in str(event.get("type", "")).upper():
            per_connection[str(event.get("connection"))].append(
                event.get("packet")
            )

    for connection, packets in per_connection.items():

        if len(packets) >= RETRANSMISSION_STORM:
            findings.append(_finding(
                "LOW", "network",
                f"{len(packets)} retransmissions on one connection",
                f"Connection: {connection}",
                "Many repeated segments on a single connection mean "
                "heavy packet loss, a dying link, or deliberate "
                "interference such as injected resets.",
                packets=packets[:50],
            ))

    return findings



# ==========================================
# FTP / SMTP / SMB
# ==========================================

def detect_service_activity(results):

    findings = []

    events = results.get("service_activity", {}).get("events", [])

    def pick(protocol, kind):
        return [e for e in events
                if e["protocol"] == protocol and e["kind"] == kind]

    def packets(items):
        return [e["packet"] for e in items]

    # ---- FTP
    failed = defaultdict(list)

    for e in pick("FTP", "login_failed"):
        failed[(e["client"], e["server"])].append(e)

    for (client, server), items in failed.items():

        if len(items) >= FTP_BRUTE_FORCE_FAILURES:
            findings.append(_finding(
                "HIGH", "ftp",
                f"Possible FTP password guessing: {client} -> {server}",
                f"{len(items)} failed FTP logins.",
                "Many rejected logins from one client to one server is "
                "the pattern of a brute-force or credential-stuffing "
                "attempt.",
                packets=packets(items),
            ))

    passwords = pick("FTP", "password_sent")

    if passwords:
        users = sorted({
            e["detail"].get("user") for e in pick("FTP", "login_attempt")
            if e["detail"].get("user")
        })

        findings.append(_finding(
            "MEDIUM", "credentials",
            f"{len(passwords)} FTP password(s) sent in cleartext",
            "User names seen: " + (_short(users) if users else "unknown"),
            "FTP does not encrypt the login, so anyone on the path could "
            "read the password. The password itself is not stored by "
            "Network-Call; read it in the packets.",
            packets=packets(passwords),
        ))

    transfers = pick("FTP", "upload") + pick("FTP", "download")

    if transfers:
        findings.append(_finding(
            "LOW", "ftp",
            f"{len(transfers)} FTP file transfer(s)",
            "Files: " + _short(
                f"{e['kind']} {e['detail'].get('file')}" for e in transfers
            ),
            "File names sent over FTP show what data moved and in which "
            "direction (STOR = upload, RETR = download).",
            packets=packets(transfers),
        ))

    # ---- SMTP
    recipients = defaultdict(list)

    for e in pick("SMTP", "rcpt_to"):
        recipients[(e["client"], e["server"])].append(e)

    for (client, server), items in recipients.items():

        if len(items) >= SMTP_MASS_RECIPIENTS:
            findings.append(_finding(
                "MEDIUM", "smtp",
                f"Mass mailing: {client} -> {server}",
                f"{len(items)} recipients in this capture.",
                "A client addressing many recipients suggests spam, a "
                "compromised host sending mail, or data being mailed out.",
                packets=packets(items),
            ))

    auth = pick("SMTP", "auth")
    starttls_clients = {e["client"] for e in pick("SMTP", "starttls")}
    exposed = [e for e in auth if e["client"] not in starttls_clients]

    if exposed:
        findings.append(_finding(
            "MEDIUM", "credentials",
            f"{len(exposed)} SMTP login(s) without STARTTLS",
            "Mechanisms: " + _short(sorted({
                e["detail"].get("mechanism") for e in exposed
            })),
            "PLAIN and LOGIN only base64-encode the password. Without "
            "STARTTLS it can be decoded from the capture.",
            packets=packets(exposed),
        ))

    # ---- SMB
    smb1 = pick("SMB", "smb1")

    if smb1:
        findings.append(_finding(
            "MEDIUM", "smb",
            f"SMBv1 traffic from {len({e['client'] for e in smb1})} "
            "host(s)",
            "Servers: " + _short(sorted({e["server"] for e in smb1})),
            "SMBv1 is obsolete and was the entry point of WannaCry and "
            "NotPetya. It should be disabled everywhere.",
            packets=packets(smb1)[:50],
        ))

    admin = [e for e in pick("SMB", "tree_connect")
             if is_admin_share(e["detail"].get("share"))]

    by_client = defaultdict(list)

    for e in admin:
        by_client[e["client"]].append(e)

    for client, items in by_client.items():

        servers = sorted({e["server"] for e in items})

        if len(servers) >= ADMIN_SHARE_HOSTS:
            findings.append(_finding(
                "HIGH", "smb",
                f"Possible lateral movement: {client} opened admin shares "
                f"on {len(servers)} hosts",
                "Hosts: " + _short(servers),
                "Reaching C$ / ADMIN$ on several machines is how attackers "
                "spread (PsExec and similar tools). Admins do this too, so "
                "confirm who the user was.",
                packets=packets(items),
            ))
        else:
            findings.append(_finding(
                "MEDIUM", "smb",
                f"Administrative share opened: {client} -> "
                f"{', '.join(servers)}",
                "Shares: " + _short(sorted({
                    e["detail"]["share"] for e in items
                })),
                "Administrative shares give full disk or remote-service "
                "access. Normal for IT staff, suspicious from a "
                "workstation.",
                packets=packets(items),
            ))

    return findings


# ==========================================
# PUBLIC API
# ==========================================

DETECTORS = (
    detect_beaconing,
    detect_dns_anomalies,
    detect_http_anomalies,
    detect_tls_anomalies,
    detect_network_anomalies,
    detect_service_activity,
)


def run_detectors(results):
    """Run every detector. A crash in one never hides the others."""

    findings = []

    for detector in DETECTORS:
        try:
            findings.extend(detector(results))
        except Exception as error:  # noqa: BLE001 - keep report alive
            findings.append(_finding(
                "INFO", "internal",
                f"Detector {detector.__name__} failed",
                f"{type(error).__name__}: {error}",
                "A bug in one detector must not stop the rest of the "
                "report; please report this error.",
            ))

    return findings
