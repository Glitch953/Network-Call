"""
Tests for HTTP TCP stream reassembly and forensic metadata extraction
(Priorities 2 and 3: multi-segment fragmentation, out-of-order delivery,
overlapping segments, retransmissions, pipelined/sequential requests on one
connection, and forensic linkage fields).
"""

from scapy.all import Ether, IP, TCP, Raw

from analyzer import analyze_packets
from http_analyzer import analyze_http_payload


CLIENT = "192.168.1.10"
SERVER = "93.184.216.34"


def tcp_pkt(flags, seq, ack, load=b"", sport=51000, dport=80, src=CLIENT, dst=SERVER):
    packet = (
        Ether()
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    )
    if load:
        packet = packet / Raw(load=load)
    return packet


def handshake(client_isn=1000, server_isn=5000, sport=51000, dport=80):
    return [
        tcp_pkt("S", client_isn, 0, sport=sport, dport=dport),
        tcp_pkt(
            "SA",
            server_isn,
            client_isn + 1,
            sport=dport,
            dport=sport,
            src=SERVER,
            dst=CLIENT,
        ),
        tcp_pkt("A", client_isn + 1, server_isn + 1, sport=sport, dport=dport),
    ]


# ------------------------------------------------------------------
# Priority 2: Multi-segment fragmentation (> 2 segments)
# ------------------------------------------------------------------

def test_http_split_into_four_segments_in_order():
    payload = (
        b"POST /multi HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: Network-Call-Test\r\n"
        b"Content-Length: 17\r\n"
        b"\r\n"
        b"part1=a&part2=bcd"
    )
    cuts = [0, 15, 42, 75, len(payload)]
    base_seq = 1001
    packets = handshake(client_isn=1000, sport=51001)

    for i in range(len(cuts) - 1):
        chunk = payload[cuts[i]:cuts[i + 1]]
        packets.append(tcp_pkt("PA", base_seq + cuts[i], 5001, chunk, sport=51001))

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    req = results["http_requests"][0]
    assert req["method"] == "POST"
    assert req["path"] == "/multi"
    assert req["host"] == "example.com"
    assert req["user_agent"] == "Network-Call-Test"
    assert req["content_length"] == 17
    assert req["body"] == "part1=a&part2=bcd"
    assert req["body_length"] == 17
    # Every TCP segment that contributed new request bytes
    # should appear in the packet trace.
    assert req["packet_numbers"] == [4, 5, 6, 7]

    # The legacy field should remain available.
    assert req["packet_number"] == 7


def test_http_split_into_four_segments_out_of_order_midstream():
    payload = (
        b"POST /ooo-4 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 13\r\n"
        b"\r\n"
        b"username=test"
    )
    # Split into 4 pieces and deliver in reverse / scrambled order [3, 1, 2, 0]
    cuts = [0, 18, 41, 61, len(payload)]
    base_seq = 4001
    order = [3, 1, 2, 0]

    packets = [
        tcp_pkt(
            "PA",
            base_seq + cuts[idx],
            8001,
            payload[cuts[idx]:cuts[idx + 1]],
            sport=51002,
        )
        for idx in order
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    req = results["http_requests"][0]
    assert req["method"] == "POST"
    assert req["path"] == "/ooo-4"
    assert req["host"] == "example.com"
    assert req["content_length"] == 13
    assert req["body"] == "username=test"
    assert req["body_length"] == 13
    assert req["packet_numbers"] == [1, 2, 3, 4]
    assert req["packet_number"] == 4


def test_http_split_into_three_segments_out_of_order_with_handshake():
    payload = (
        b"POST /ooo-syn HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 11\r\n"
        b"\r\n"
        b"hello=world"
    )
    cuts = [0, 24, 52, len(payload)]
    base_seq = 2001
    packets = handshake(client_isn=2000, sport=51003)

    # Deliver seg 2, seg 0, seg 1
    for idx in (2, 0, 1):
        packets.append(
            tcp_pkt(
                "PA",
                base_seq + cuts[idx],
                5001,
                payload[cuts[idx]:cuts[idx + 1]],
                sport=51003,
            )
        )

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    req = results["http_requests"][0]
    assert req["path"] == "/ooo-syn"
    assert req["body"] == "hello=world"
    assert req["content_length"] == 11
    assert req["packet_numbers"] == [4, 5, 6]
    assert req["packet_number"] == 6


# ------------------------------------------------------------------
# Priority 2: Overlapping segments
# ------------------------------------------------------------------

def test_overlapping_tcp_segments_in_order_and_out_of_order():
    payload = (
        b"POST /overlap HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 13\r\n"
        b"\r\n"
        b"username=test"
    )
    base_seq = 3001
    # seg0: [0, 35)
    # seg1: [20, 60)  (overlaps 15 bytes with seg0)
    # seg2: [50, len) (overlaps 10 bytes with seg1)
    # Deliver out of order: seg2, seg0, seg1
    segments = [
        (50, payload[50:]),
        (0, payload[:35]),
        (20, payload[20:60]),
    ]

    packets = [
        tcp_pkt("PA", base_seq + offset, 9001, data, sport=51004)
        for offset, data in segments
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    req = results["http_requests"][0]
    assert req["path"] == "/overlap"
    assert req["body"] == "username=test"
    assert req["body_length"] == 13
    assert req["content_length"] == 13
    assert req["packet_numbers"] == [1, 2, 3]
    assert req["packet_number"] == 3


# ------------------------------------------------------------------
# Priority 2: TCP Retransmissions do not duplicate HTTP requests
# ------------------------------------------------------------------

def test_retransmitted_http_segments_do_not_duplicate_request():
    payload = (
        b"POST /retransmit HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 13\r\n"
        b"\r\n"
        b"username=test"
    )
    split = 50
    part1 = payload[:split]
    part2 = payload[split:]
    base_seq = 5001

    packets = handshake(client_isn=5000, sport=51005) + [
        tcp_pkt("PA", base_seq, 5001, part1, sport=51005),
        # Full retransmission of part1 before part2 arrives
        tcp_pkt("PA", base_seq, 5001, part1, sport=51005),
        tcp_pkt("PA", base_seq + split, 5001, part2, sport=51005),
        # Full retransmission of the entire request after extraction
        tcp_pkt("PA", base_seq, 5001, payload, sport=51005),
        # Partial overlap retransmission after extraction
        tcp_pkt("PA", base_seq + split - 10, 5001, payload[split - 10:], sport=51005),
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    assert results["http_requests"][0]["path"] == "/retransmit"
    assert results["http_requests"][0]["body"] == "username=test"
    req = results["http_requests"][0]

    assert req["packet_numbers"] == [4, 6]
    assert req["packet_number"] == 6


# ------------------------------------------------------------------
# Priority 2: Multiple HTTP requests on the same TCP connection
# ------------------------------------------------------------------

def test_multiple_http_requests_on_same_connection_with_ooo():
    req1 = (
        b"GET /first HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: Agent1\r\n"
        b"\r\n"
    )
    req2 = (
        b"POST /second HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: Agent2\r\n"
        b"Content-Length: 9\r\n"
        b"\r\n"
        b"key=value"
    )
    req3 = (
        b"GET /third HTTP/1.1\r\n"
        b"Host: api.example.com\r\n"
        b"\r\n"
    )

    base_seq = 6001
    req2_split = 45
    seq_req1 = base_seq
    seq_req2 = seq_req1 + len(req1)
    seq_req3 = seq_req2 + len(req2)

    packets = handshake(client_isn=6000, sport=51006) + [
        # Request 1 arrives normally
        tcp_pkt("PA", seq_req1, 5001, req1, sport=51006),
        # Second half of Request 2 arrives before first half
        tcp_pkt("PA", seq_req2 + req2_split, 5001, req2[req2_split:], sport=51006),
        # Request 3 arrives even before Request 2 completes
        tcp_pkt("PA", seq_req3, 5001, req3, sport=51006),
        # First half of Request 2 arrives last, unblocking both req2 and req3
        tcp_pkt("PA", seq_req2, 5001, req2[:req2_split], sport=51006),
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 3
    paths = [r["path"] for r in results["http_requests"]]
    assert paths == ["/first", "/second", "/third"]
    assert results["http_requests"][1]["body"] == "key=value"
    assert results["http_requests"][1]["content_length"] == 9
    assert results["http_requests"][2]["host"] == "api.example.com"
    for req in results["http_requests"]:
     assert results["http_requests"][0]["packet_numbers"] == [4]
     assert results["http_requests"][1]["packet_numbers"] == [5, 7]
     assert results["http_requests"][2]["packet_numbers"] == [6]


# ------------------------------------------------------------------
# Priority 3: Forensic metadata & TCP connection linkage
# ------------------------------------------------------------------

def test_http_forensic_metadata_and_connection_linkage():
    payload = (
        b"POST /submit HTTP/1.1\r\n"
        b"Host: forensics.local\r\n"
        b"User-Agent: Investigator/1.0\r\n"
        b"Content-Length: 10\r\n"
        b"\r\n"
        b"token=1234"
    )

    parsed = analyze_http_payload(payload)
    assert parsed["method"] == "POST"
    assert parsed["path"] == "/submit"
    assert parsed["host"] == "forensics.local"
    assert parsed["user_agent"] == "Investigator/1.0"
    assert parsed["content_length"] == 10
    assert parsed["body"] == "token=1234"
    assert parsed["body_length"] == 10

    packets = handshake(client_isn=7000, sport=51007) + [
        tcp_pkt("PA", 7001, 5001, payload, sport=51007),
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    req = results["http_requests"][0]

    assert req["method"] == "POST"
    assert req["path"] == "/submit"
    assert req["host"] == "forensics.local"
    assert req["user_agent"] == "Investigator/1.0"
    assert req["content_length"] == 10
    assert req["body"] == "token=1234"
    assert req["body_length"] == 10
    assert req["packet_number"] == 4
    assert req["source_ip"] == CLIENT
    assert req["destination_ip"] == SERVER
    assert req["source_port"] == 51007
    assert req["destination_port"] == 80

    # Verify the request links directly to the matching TCP connection
    conn_key = req["connection_key"]
    assert conn_key in results["tcp_connections"]
    conn = results["tcp_connections"][conn_key]
    assert conn["endpoints"]["client_ip"] == CLIENT
    assert conn["endpoints"]["client_port"] == 51007
    assert conn["endpoints"]["server_ip"] == SERVER
    assert conn["endpoints"]["server_port"] == 80
