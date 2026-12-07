"""
Hand-built analysis results used by the tests of timeline / detection /
evidence. They have the same shape as analyze_packets() output, so these
modules can be tested without Scapy or a capture file.
"""

T0 = 1_700_000_000.0


def connection(client, cport, server, sport, first, last=None,
               established=True, termination="FIN", midstream=False):

    state = "ESTABLISHED" if established else "SYN_SENT"

    return {
        "midstream": midstream,
        "states": {
            "client": state,
            "server": state if established else "UNKNOWN",
        },
        "endpoints": {
            "client_ip": client, "client_port": cport,
            "server_ip": server, "server_port": sport,
        },
        "packets": 10, "bytes": 1000,
        "first_packet": 3, "last_packet": 8,
        "first_seen": first,
        "last_seen": last if last is not None else first + 1,
        "duration": 1.0,
        "termination": termination,
    }


def dns(domain, client, query_time, packet, answers=(), code=0, qtype=1,
        answered=True, ttl=300):

    response = None

    if answered:
        response = {
            "transaction_id": packet,
            "response_code": code,
            "answers": [
                {"domain": domain, "type": "A", "data": ip, "ttl": ttl}
                for ip in answers
            ],
            "packet": packet + 1,
            "timestamp": query_time + 0.02,
        }

    return {
        "transaction_id": packet,
        "domain": domain,
        "query_type": qtype,
        "client_ip": client,
        "server_ip": "10.0.0.53",
        "query_packet": packet,
        "query_timestamp": query_time,
        "response": response,
    }


def empty_results():

    return {
        "protocol_stats": {
            "Total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0,
        },
        "dns_queries": {},
        "dns_ip_mapping": {},
        "dns_transactions": {},
        "dns_transaction_stats": {"unmatched_responses": 0},
        "tcp_connections": {},
        "tcp_sequence_stats": {},
        "tcp_sequence_events": [],
        "http_requests": [],
        "http_responses": [],
        "http_transactions": [],
        "tls_client_hellos": [],
    }


def http_request(method, host, path, packet, ts, dst="93.184.216.34",
                 body=None, user_agent="Mozilla/5.0", auth=None, port=80):

    return {
        "method": method, "path": path, "version": "HTTP/1.1",
        "host": host, "user_agent": user_agent,
        "content_length": len(body) if body else None,
        "body": body, "body_length": len(body) if body else None,
        "authorization_scheme": auth,
        "timestamp": ts, "packet_number": packet,
        "packet_numbers": [packet],
        "source_ip": "10.0.0.5", "destination_ip": dst,
        "source_port": 50000 + packet, "destination_port": port,
        "connection_key": None,
    }


def http_response(status, packet, ts, headers=None, dst="10.0.0.5"):

    return {
        "version": "HTTP/1.1", "status_code": status, "reason": "OK",
        "headers": headers or {},
        "timestamp": ts, "packet_number": packet,
        "packet_numbers": [packet],
        "source_ip": "93.184.216.34", "destination_ip": dst,
        "source_port": 80, "destination_port": 50000,
        "connection_key": None,
    }


def sample_incident():
    """A small story: lookup, connection, login over HTTP, TLS, beaconing."""

    r = empty_results()

    r["dns_transactions"][("a",)] = dns(
        "evil.example.", "10.0.0.5", T0, 1, answers=["203.0.113.7"]
    )
    r["dns_ip_mapping"] = {"evil.example.": ["203.0.113.7"]}

    r["tcp_connections"][(("10.0.0.5", 50000), ("203.0.113.7", 80)), 1] = connection(
        "10.0.0.5", 50000, "203.0.113.7", 80, T0 + 0.1, T0 + 2
    )

    request = http_request(
        "POST", "evil.example", "/login", 5, T0 + 0.2,
        dst="203.0.113.7", body="user=a&password=hunter2",
    )
    response = http_response(200, 7, T0 + 0.3)

    r["http_requests"] = [request]
    r["http_responses"] = [response]
    r["http_transactions"] = [{
        "request": request, "response": response,
        "informational_responses": [], "connection_key": None,
        "status": "matched",
    }]

    r["tls_client_hellos"] = [{
        "source_ip": "10.0.0.5", "destination_ip": "198.51.100.9",
        "source_port": 50100, "destination_port": 443,
        "sni": None, "alpn": [], "connection_key": None,
        "timestamp": T0 + 1.0, "packet_number": 12,
    }]

    r["tcp_sequence_events"] = [{
        "packet": 9, "type": "FULL RETRANSMISSION",
        "connection": "x", "direction": "client_to_server",
        "seq": 1, "length": 10, "retransmitted_bytes": 10,
    }]

    return r
