"""
Network-Call - Network Investigation Timeline

Merges DNS, TCP, HTTP and TLS activity into one list ordered by time, so an
investigator can read "what happened, in what order" instead of jumping
between report sections.

Every event keeps the packet number(s) it came from, so it can be checked
in Wireshark. Nothing here is guessed: a link between a DNS answer and a
later connection is only shown when the connection really goes to an IP
address that the DNS answer returned.
"""

from datetime import datetime, timezone


# Used when a timestamp is missing, so such events sort last but stay visible.
_NO_TIME = float("inf")


def _event(timestamp, packet, kind, protocol, summary, source=None,
           destination=None, packets=None, details=None):

    packet_list = sorted({p for p in (packets or [packet]) if p is not None})

    return {
        "timestamp": timestamp,
        "packet": packet_list[0] if packet_list else None,
        "packets": packet_list,
        "kind": kind,
        "protocol": protocol,
        "summary": summary,
        "source": source,
        "destination": destination,
        "details": details or {},
    }


def format_time(timestamp):
    """UTC time with milliseconds, or 'unknown' when there is no timestamp."""

    if timestamp is None:
        return "unknown"

    try:
        moment = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    except (OverflowError, OSError, ValueError, TypeError):
        return "unknown"

    return moment.strftime("%Y-%m-%d %H:%M:%S.") + f"{moment.microsecond // 1000:03d} UTC"


def _endpoint(ip, port=None):

    if ip is None:
        return None

    return f"{ip}:{port}" if port is not None else str(ip)


# ==========================================
# EVENT COLLECTORS
# ==========================================

def _dns_events(results):

    events = []

    for transaction in results.get("dns_transactions", {}).values():

        client = transaction.get("client_ip")
        server = transaction.get("server_ip")
        domain = transaction["domain"]
        query_type = transaction.get("query_type")

        events.append(_event(
            transaction.get("query_timestamp"),
            transaction.get("query_packet"),
            "dns_query", "DNS",
            f"DNS query for {domain}",
            source=client, destination=server,
            details={"domain": domain, "query_type": query_type},
        ))

        response = transaction.get("response")

        if response is None:
            continue

        answers = [
            a["data"] for a in response.get("answers", [])
            if a.get("type") in ("A", "AAAA", "CNAME")
        ]

        code = response.get("response_code")

        if code == 3:
            text = f"DNS response: {domain} does not exist (NXDOMAIN)"
        elif answers:
            text = f"DNS response: {domain} -> {', '.join(map(str, answers[:4]))}"
        else:
            text = f"DNS response for {domain} (no address records)"

        events.append(_event(
            response.get("timestamp"),
            response.get("packet"),
            "dns_response", "DNS", text,
            source=server, destination=client,
            details={
                "domain": domain,
                "response_code": code,
                "answers": answers,
            },
        ))

    return events


def _tcp_events(results):

    events = []

    for connection in results.get("tcp_connections", {}).values():

        endpoints = connection["endpoints"]
        client = _endpoint(endpoints["client_ip"], endpoints["client_port"])
        server = _endpoint(endpoints["server_ip"], endpoints["server_port"])

        start_text = (
            "TCP connection already open when the capture began"
            if connection.get("midstream")
            else "TCP connection opened"
        )

        events.append(_event(
            connection.get("first_seen"), connection.get("first_packet"),
            "tcp_open", "TCP",
            f"{start_text}: {client} -> {server}",
            source=client, destination=server,
            details={"midstream": bool(connection.get("midstream"))},
        ))

        termination = connection.get("termination")

        if termination:
            events.append(_event(
                connection.get("last_seen"), connection.get("last_packet"),
                "tcp_close", "TCP",
                f"TCP connection ended ({termination}): {client} -> {server}",
                source=client, destination=server,
                details={
                    "termination": termination,
                    "packets": connection.get("packets"),
                    "bytes": connection.get("bytes"),
                    "duration": connection.get("duration"),
                },
            ))

    return events


def _http_events(results):

    events = []

    for transaction in results.get("http_transactions", []):

        request = transaction.get("request")
        response = transaction.get("response")

        if request is not None:

            host = request.get("host") or request.get("destination_ip")

            events.append(_event(
                request.get("timestamp"),
                request.get("packet_number"),
                "http_request", "HTTP",
                f"HTTP {request['method']} http://{host}{request['path']}",
                source=_endpoint(request.get("source_ip"),
                                 request.get("source_port")),
                destination=_endpoint(request.get("destination_ip"),
                                      request.get("destination_port")),
                packets=request.get("packet_numbers") or None,
                details={
                    "method": request["method"],
                    "host": request.get("host"),
                    "path": request["path"],
                    "user_agent": request.get("user_agent"),
                    "status": transaction.get("status"),
                },
            ))

        if response is not None:

            status = response.get("status_code")
            reason = response.get("reason") or ""

            events.append(_event(
                response.get("timestamp"),
                response.get("packet_number"),
                "http_response", "HTTP",
                f"HTTP response {status} {reason}".rstrip(),
                source=_endpoint(response.get("source_ip"),
                                 response.get("source_port")),
                destination=_endpoint(response.get("destination_ip"),
                                      response.get("destination_port")),
                packets=response.get("packet_numbers") or None,
                details={
                    "status_code": status,
                    "matched": transaction.get("status") == "matched",
                },
            ))

    return events


def _tls_events(results):

    events = []

    for hello in results.get("tls_client_hellos", []):

        name = hello.get("sni") or "(no SNI)"
        alpn = hello.get("alpn") or []

        text = f"TLS ClientHello to {name}"

        if alpn:
            text += f" (ALPN: {', '.join(alpn)})"

        events.append(_event(
            hello.get("timestamp"),
            hello.get("packet_number"),
            "tls_client_hello", "TLS", text,
            source=_endpoint(hello.get("source_ip"),
                             hello.get("source_port")),
            destination=_endpoint(hello.get("destination_ip"),
                                  hello.get("destination_port")),
            details={"sni": hello.get("sni"), "alpn": alpn},
        ))

    return events


def _service_events(results):

    events = []

    for e in results.get("service_activity", {}).get("events", []):

        detail = ", ".join(
            f"{k}={v}" for k, v in e["detail"].items() if v
        )

        text = f"{e['protocol']} {e['kind'].replace('_', ' ')}"

        if detail:
            text += f" ({detail})"

        events.append(_event(
            e.get("timestamp"), e.get("packet"),
            f"{e['protocol'].lower()}_{e['kind']}", e["protocol"], text,
            source=e.get("client"), destination=e.get("server"),
            details=dict(e["detail"]),
        ))

    return events


def _sequence_events(results):
    """TCP retransmissions and out-of-order segments (packet number only)."""

    events = []

    for item in results.get("tcp_sequence_events", []):

        events.append(_event(
            None, item.get("packet"),
            "tcp_" + str(item.get("type", "event")).lower().replace(" ", "_"),
            "TCP",
            f"TCP {item.get('type')} ({item.get('length')} bytes)",
            details={
                "direction": item.get("direction"),
                "seq": item.get("seq"),
            },
        ))

    return events


# ==========================================
# DNS -> CONNECTION CORRELATION
# ==========================================

def _resolved_names(results):
    """Map every IP returned by a DNS answer to the names that returned it."""

    mapping = {}

    for domain, ips in results.get("dns_ip_mapping", {}).items():
        for ip in ips:
            mapping.setdefault(str(ip), set()).add(domain)

    return mapping


def _destination_ip(destination):

    if destination is None:
        return None

    # IPv6 endpoints are written as "addr:port"; keep everything before the
    # last colon only when the part after it is a number.
    head, _, tail = destination.rpartition(":")

    if head and tail.isdigit():
        return head

    return destination


def _annotate_with_dns(events, results):

    names = _resolved_names(results)

    for event in events:

        if event["kind"] not in (
            "tcp_open", "tls_client_hello", "http_request"
        ):
            continue

        ip = _destination_ip(event["destination"])

        if ip in names:
            event["details"]["resolved_from"] = sorted(names[ip])


# ==========================================
# PUBLIC API
# ==========================================

def build_timeline(results):
    """
    Return every event found in the analysis, ordered by time.

    Events without a timestamp (TCP retransmissions only know their packet
    number) are placed by packet number among the timed events when
    possible, otherwise at the end.
    """

    events = []
    events.extend(_dns_events(results))
    events.extend(_tcp_events(results))
    events.extend(_http_events(results))
    events.extend(_tls_events(results))
    events.extend(_service_events(results))

    _annotate_with_dns(events, results)

    # Give timestamp-less sequence events the time of the nearest earlier
    # packet, so a retransmission shows up next to the traffic it belongs to.
    timed = sorted(
        (e for e in events
         if e["timestamp"] is not None and e["packet"] is not None),
        key=lambda e: e["packet"],
    )

    for event in _sequence_events(results):

        previous = None

        for candidate in timed:
            if candidate["packet"] <= event["packet"]:
                previous = candidate
            else:
                break

        if previous is not None:
            event["timestamp"] = previous["timestamp"]
            event["details"]["time_estimated_from_packet"] = previous["packet"]

        events.append(event)

    events.sort(key=lambda e: (
        float(e["timestamp"]) if e["timestamp"] is not None else _NO_TIME,
        e["packet"] if e["packet"] is not None else _NO_TIME,
    ))

    return events


def render_timeline(events, limit=None):
    """Human readable timeline text."""

    if not events:
        return "No timeline events were found.\n"

    shown = events if limit is None else events[:limit]

    first = next(
        (float(e["timestamp"]) for e in events if e["timestamp"] is not None),
        None,
    )

    lines = []

    for event in shown:

        if event["timestamp"] is not None and first is not None:
            offset = f"+{float(event['timestamp']) - first:9.3f}s"
        else:
            offset = " " * 11

        packets = event["packets"]

        if not packets:
            packet_text = "pkt -"
        elif len(packets) == 1:
            packet_text = f"pkt {packets[0]}"
        else:
            packet_text = f"pkts {packets[0]}-{packets[-1]}"

        line = f"{offset}  {packet_text:<12} [{event['protocol']:<4}] {event['summary']}"

        resolved = event["details"].get("resolved_from")

        if resolved:
            line += f"   (IP resolved earlier from {', '.join(resolved)})"

        lines.append(line)

    if limit is not None and len(events) > limit:
        lines.append(f"... {len(events) - limit} more event(s) not shown")

    header = f"Start: {format_time(first)}\n" if first is not None else ""

    return header + "\n".join(lines) + "\n"
