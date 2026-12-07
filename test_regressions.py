"""
Regression tests for bugs found while reviewing Network-Call.

Run everything with:   python -m pytest -q
"""

import json
import os
import subprocess
import sys
import tempfile

from scapy.layers.tls.record import TLS
from scapy.layers.tls.handshake import TLSClientHello

from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw

from scapy.layers.tls.extensions import (
    TLS_Ext_ServerName,
    TLS_Ext_ALPN,
    ServerName,
    ProtocolName,
)

from analyzer import analyze_packets, detect_stream_protocol, extract_tls_client_hello
from http_analyzer import analyze_http_payload
from investigation import generate_findings
from packet_utils import get_tcp_payload, signed_sequence_difference
from report import format_timestamp, save_json_report
from tcp_sequence_tracker import TCPSequenceTracker


CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"

REQUEST = (
    b"GET /a HTTP/1.1\r\n"
    b"Host: x.test\r\n"
    b"User-Agent: UnitTest\r\n"
    b"\r\n"
)


def tcp(flags, seq, ack, load=b"", sport=50000, dport=80,
        src=CLIENT, dst=SERVER):

    packet = (
        Ether()
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    )

    if load:
        packet = packet / Raw(load=load)

    return packet


def handshake():

    return [
        tcp("S", 1000, 0),
        tcp("SA", 5000, 1001, sport=80, dport=50000,
            src=SERVER, dst=CLIENT),
        tcp("A", 1001, 5001),
    ]


# ------------------------------------------------------------------
# Capture that starts in the middle of a connection
# ------------------------------------------------------------------

def test_http_without_handshake_is_analyzed():

    results = analyze_packets([tcp("PA", 1001, 5001, REQUEST)])

    assert results["http_request_count"] == 1
    assert results["tcp_connection_stats"]["total_connections"] == 1

    connection = next(iter(results["tcp_connections"].values()))

    assert connection["midstream"] is True
    assert connection["endpoints"]["server_port"] == 80


def test_midstream_roles_come_from_ports_not_packet_order():

    # first packet we see is the SERVER talking
    packet = tcp("PA", 5001, 1001, b"hello", sport=80, dport=50000,
                 src=SERVER, dst=CLIENT)

    results = analyze_packets([packet])

    connection = next(iter(results["tcp_connections"].values()))

    assert connection["endpoints"]["client_port"] == 50000
    assert connection["endpoints"]["server_port"] == 80


def test_normal_handshake_is_not_marked_midstream():

    results = analyze_packets(handshake())

    connection = next(iter(results["tcp_connections"].values()))

    assert connection["midstream"] is False
    assert connection["states"]["client"] == "ESTABLISHED"


# ------------------------------------------------------------------
# Ethernet padding
# ------------------------------------------------------------------

def test_ethernet_padding_is_not_tcp_payload():

    padded_ack = Ether(bytes(tcp("A", 1001, 5001)) + b"\x00" * 6)

    assert get_tcp_payload(padded_ack) == b""


def test_padded_ack_does_not_hide_the_next_request():

    padded_ack = Ether(bytes(tcp("A", 1001, 5001)) + b"\x00" * 6)

    packets = handshake()[:2] + [padded_ack,
                                 tcp("PA", 1001, 5001, REQUEST)]

    assert analyze_packets(packets)["http_request_count"] == 1


# ------------------------------------------------------------------
# HTTP reassembly
# ------------------------------------------------------------------

def test_binary_data_before_http_does_not_block_requests():

    junk = b"\x16\x03\x01\x00\x05hello"

    packets = handshake() + [
        tcp("PA", 1001, 5001, junk),
        tcp("PA", 1001 + len(junk), 5001, REQUEST),
    ]

    assert analyze_packets(packets)["http_request_count"] == 1


def test_request_split_in_the_middle_of_the_method():

    packets = handshake() + [
        tcp("PA", 1001, 5001, REQUEST[:2]),
        tcp("PA", 1003, 5001, REQUEST[2:]),
    ]

    assert analyze_packets(packets)["http_request_count"] == 1


def test_request_crossing_sequence_wraparound():

    isn = 0xFFFFFFF0

    packets = [
        tcp("S", isn, 0),
        tcp("SA", 5000, isn + 1, sport=80, dport=50000,
            src=SERVER, dst=CLIENT),
        tcp("A", isn + 1, 5001),
        tcp("PA", isn + 1, 5001, REQUEST[:20]),
        tcp("PA", (isn + 1 + 20) & 0xFFFFFFFF, 5001, REQUEST[20:]),
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 1
    assert results["tcp_sequence_stats"]["full_retransmissions"] == 0
    assert results["tcp_sequence_stats"]["out_of_order_segments"] == 0


def test_user_agent_and_host_are_read_from_headers_only():

    payload = (
        b"POST /x HTTP/1.1\r\n"
        b"User-Agent: UnitTest\r\n"
        b"\r\n"
        b"Host: fake-from-body\r\n"
    )

    request = analyze_http_payload(payload)

    assert request["user_agent"] == "UnitTest"
    assert request["host"] is None


# ------------------------------------------------------------------
# TLS detection
# ------------------------------------------------------------------

def test_tls_client_hello_is_detected():

    client_hello = bytes(TLS(msg=[TLSClientHello()]))

    packets = [
        tcp(
            "PA",
            1001,
            5001,
            client_hello,
            dport=443,
        )
    ]

    results = analyze_packets(packets)

    assert results["http_request_count"] == 0

def test_tls_client_hello_metadata_integration():

    client_hello = bytes(TLS(msg=[
        TLSClientHello(ext=[
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"example.com")
                ]
            ),
            TLS_Ext_ALPN(
                protocols=[
                    ProtocolName(protocol=b"h2"),
                    ProtocolName(protocol=b"http/1.1"),
                ]
            ),
        ])
    ]))

    packets = [
        tcp("PA", 1001,5001, client_hello, dport=443)
    ]

    results = analyze_packets(packets)

    assert results["tls_stats"]["total_tls_streams"] == 1
    assert results["tls_stats"]["total_client_hellos"] == 1

    hello = results["tls_client_hellos"][0]

    assert hello["sni"] == "example.com"
    assert hello["alpn"] == ["h2", "http/1.1"]
    assert hello["source_ip"] == CLIENT
    assert hello["destination_ip"] == SERVER


def test_multiple_tls_connections_keep_metadata_separate():

    client_hello_1 = bytes(TLS(msg=[
        TLSClientHello(ext=[
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"example.com")
                ]
            ),
            TLS_Ext_ALPN(
                protocols=[
                    ProtocolName(protocol=b"h2"),
                ]
            ),
        ])
    ]))

    client_hello_2 = bytes(TLS(msg=[
        TLSClientHello(ext=[
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"test.org")
                ]
            ),
            TLS_Ext_ALPN(
                protocols=[
                    ProtocolName(protocol=b"http/1.1"),
                ]
            ),
        ])
    ]))

    packets = [
        tcp("PA", 1001, 5001, client_hello_1,
            sport=50000, dport=443),

        tcp("PA", 2001, 6001, client_hello_2,
            sport=50001, dport=443),
    ]

    results = analyze_packets(packets)

    assert results["tls_stats"]["total_tls_streams"] == 2
    assert results["tls_stats"]["total_client_hellos"] == 2

    hellos = results["tls_client_hellos"]

    assert len(hellos) == 2

    metadata = {
        hello["sni"]: hello["alpn"]
        for hello in hellos
    }

    assert metadata == {
        "example.com": ["h2"],
        "test.org": ["http/1.1"],
    }



def test_tls_client_hello_metadata_after_out_of_order_tcp_reassembly():

    client_hello = bytes(TLS(msg=[
        TLSClientHello(ext=[
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"example.com")
                ]
            ),
            TLS_Ext_ALPN(
                protocols=[
                    ProtocolName(protocol=b"h2"),
                    ProtocolName(protocol=b"http/1.1"),
                ]
            ),
        ])
    ]))

    first_part = client_hello[:57]
    second_part = client_hello[57:]

    # The second segment arrives first, while the first is still missing.
    second_packet = tcp(
        "PA", 1058, 5001, second_part, dport=443
    )

    # Without the first segment, ClientHello must not be extracted.
    incomplete_results = analyze_packets(
        handshake() + [second_packet]
    )

    assert incomplete_results["tls_stats"]["total_client_hellos"] == 0
    assert incomplete_results["tls_client_hellos"] == []

    # Now send the missing first segment after the second one.
    first_packet = tcp(
        "PA", 1001, 5001, first_part, dport=443
    )

    results = analyze_packets(
        handshake() + [second_packet, first_packet]
    )

    assert results["tls_stats"]["total_tls_streams"] == 1
    assert results["tls_stats"]["total_client_hellos"] == 1

    hello = results["tls_client_hellos"][0]

    assert hello["sni"] == "example.com"
    assert hello["alpn"] == ["h2", "http/1.1"]
    assert hello["source_ip"] == CLIENT
    assert hello["destination_ip"] == SERVER


def test_tls_client_hello_protocol_detection():

    client_hello = bytes(TLS(msg=[TLSClientHello()]))

    protocol = detect_stream_protocol(client_hello)

    assert protocol == "tls"

def test_tls_client_hello_extraction():

    client_hello = bytes(TLS(msg=[TLSClientHello()]))

    extracted = extract_tls_client_hello(client_hello)

    assert isinstance(extracted, TLSClientHello)

def test_tls_client_hello_extraction_after_reassembly():

    client_hello = bytes(TLS(msg=[TLSClientHello()]))

    first_part = client_hello[:57]
    second_part = client_hello[57:]

    assert extract_tls_client_hello(first_part) is None

    reassembled = first_part + second_part

    extracted = extract_tls_client_hello(reassembled)

    assert isinstance(extracted, TLSClientHello)

def test_tls_client_hello_tcp_reassembly():

    from analyzer import create_http_stream, add_tcp_payload

    client_hello = bytes(TLS(msg=[TLSClientHello()]))

    first_part = client_hello[:57]
    second_part = client_hello[57:]

    stream = create_http_stream()

    add_tcp_payload(
        stream,
        TCP(seq=1001),
        first_part,
    )

    assert detect_stream_protocol(stream["buffer"]) == "tls"
    assert extract_tls_client_hello(stream["buffer"]) is None

    add_tcp_payload(
        stream,
        TCP(seq=1058),
        second_part,
    )

    assert detect_stream_protocol(stream["buffer"]) == "tls"

    extracted = extract_tls_client_hello(stream["buffer"])

    assert isinstance(extracted, TLSClientHello)

# ------------------------------------------------------------------
# Retransmission tracking
# ------------------------------------------------------------------

def test_retransmission_and_out_of_order_are_reported():

    packets = handshake() + [
        tcp("PA", 1001, 5001, b"A" * 10),
        tcp("PA", 1021, 5001, b"C" * 10),   # gap -> out of order
        tcp("PA", 1011, 5001, b"B" * 10),   # fills the gap
        tcp("PA", 1001, 5001, b"A" * 10),   # sent again
    ]

    results = analyze_packets(packets)
    stats = results["tcp_sequence_stats"]

    assert stats["out_of_order_segments"] == 1
    assert stats["full_retransmissions"] == 1
    assert stats["retransmitted_bytes"] == 10

    kinds = [event["type"] for event in results["tcp_sequence_events"]]

    assert kinds == ["OUT-OF-ORDER", "FULL RETRANSMISSION"]


def test_tracker_is_quiet_by_default_when_not_verbose(capsys):

    tracker = TCPSequenceTracker(verbose=False)

    tracker.process_packet(tcp("PA", 1, 1, b"data"), 1)

    assert capsys.readouterr().out == ""


def test_signed_sequence_difference_wraps():

    assert signed_sequence_difference(5, 0xFFFFFFFB) == 10
    assert signed_sequence_difference(0xFFFFFFFB, 5) == -10


# ------------------------------------------------------------------
# DNS robustness
# ------------------------------------------------------------------

def test_dns_packet_without_question_does_not_crash():

    packet = IP(bytes(
        IP(src="1.1.1.1", dst="2.2.2.2")
        / UDP(sport=53, dport=4000)
        / DNS(qr=1, qdcount=0, qd=None)
    ))

    results = analyze_packets([packet])

    assert results["total_dns_packets"] == 1
    assert results["dns_query_count"] == 0


def test_dns_packet_with_two_questions_keeps_the_first():

    packet = IP(bytes(
        IP(src="2.2.2.2", dst="1.1.1.1")
        / UDP(sport=4000, dport=53)
        / DNS(qd=DNSQR(qname="a.test") / DNSQR(qname="b.test"))
    ))

    results = analyze_packets([packet])

    assert list(results["dns_queries"]) == ["a.test."]


# ------------------------------------------------------------------
# Findings and reports
# ------------------------------------------------------------------

def test_port_scan_is_detected():

    packets = []

    for port in range(1, 13):
        packets.append(tcp("S", 100, 0, sport=40000 + port, dport=port))
        packets.append(tcp("RA", 0, 101, sport=port, dport=40000 + port,
                           src=SERVER, dst=CLIENT))

    findings = generate_findings(analyze_packets(packets))

    assert findings[0]["severity"] == "HIGH"
    assert "port scan" in findings[0]["title"].lower()


def test_timestamps_are_utc():

    assert format_timestamp(0) == "1970-01-01 00:00:00.000000 UTC"


def test_json_report_is_valid_json():

    results = analyze_packets(
        handshake() + [tcp("PA", 1001, 5001, REQUEST)]
    )

    with tempfile.TemporaryDirectory() as folder:

        path = save_json_report(results, os.path.join(folder, "r.json"))

        with open(path, encoding="utf-8") as file:
            data = json.load(file)

    assert data["http_request_count"] == 1
    assert data["tcp_connections"][0]["endpoints"]["server_port"] == 80
    assert isinstance(data["findings"], list)
    assert len(data["http_requests"]) == 1

    req = data["http_requests"][0]

    assert "packet_numbers" in req
    assert req["packet_numbers"] == [4]
    assert req["packet_number"] == 4


# ------------------------------------------------------------------
# Sample capture generator + CLI (end to end)
# ------------------------------------------------------------------

def test_generated_demo_capture_end_to_end():

    with tempfile.TemporaryDirectory() as folder:

        pcap = os.path.join(folder, "demo.pcap")

        subprocess.run(
            [sys.executable, "generate_sample_capture.py", "-o", pcap],
            check=True, capture_output=True
        )

        subprocess.run(
            [sys.executable, "main.py", pcap, "--json",
             "-o", os.path.join(folder, "out")],
            check=True, capture_output=True
        )

        with open(os.path.join(folder, "out", "demo_report.json"),
                  encoding="utf-8") as file:
            data = json.load(file)

    assert data["http_request_count"] == 4
    assert data["dns_transaction_stats"]["no_response"] == 1
    assert data["tcp_sequence_stats"]["full_retransmissions"] == 1

    titles = " ".join(f["title"] for f in data["findings"]).lower()

    assert "port scan" in titles
    assert "before the capture" in titles
