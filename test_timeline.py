from synthetic_results import T0, sample_incident, empty_results
from timeline import build_timeline, render_timeline, format_time


def test_events_are_sorted_by_time():
    events = build_timeline(sample_incident())
    times = [e["timestamp"] for e in events if e["timestamp"] is not None]
    assert times == sorted(times)
    assert events[0]["kind"] == "dns_query"


def test_every_protocol_is_present():
    kinds = {e["kind"] for e in build_timeline(sample_incident())}
    assert {"dns_query", "dns_response", "tcp_open", "tcp_close",
            "http_request", "http_response", "tls_client_hello"} <= kinds


def test_connection_is_linked_to_earlier_dns_answer():
    events = build_timeline(sample_incident())
    tcp_open = next(e for e in events if e["kind"] == "tcp_open")
    assert tcp_open["details"]["resolved_from"] == ["evil.example."]


def test_unrelated_ip_gets_no_dns_link():
    events = build_timeline(sample_incident())
    hello = next(e for e in events if e["kind"] == "tls_client_hello")
    assert "resolved_from" not in hello["details"]


def test_retransmission_is_placed_by_packet_number():
    events = build_timeline(sample_incident())
    retrans = next(e for e in events if "retransmission" in e["kind"])
    assert retrans["packet"] == 9
    assert retrans["timestamp"] is not None
    assert retrans["details"]["time_estimated_from_packet"] <= 9


def test_packet_numbers_are_kept():
    events = build_timeline(sample_incident())
    request = next(e for e in events if e["kind"] == "http_request")
    assert request["packets"] == [5]


def test_empty_results_do_not_crash():
    assert build_timeline(empty_results()) == []
    assert "No timeline" in render_timeline([])


def test_render_contains_offsets_and_packets():
    text = render_timeline(build_timeline(sample_incident()))
    assert "pkt 5" in text
    assert "+    0.000s" in text
    assert "resolved earlier from evil.example." in text


def test_render_limit():
    events = build_timeline(sample_incident())
    assert "more event(s) not shown" in render_timeline(events, limit=2)


def test_format_time():
    assert format_time(None) == "unknown"
    assert format_time(0) == "1970-01-01 00:00:00.000 UTC"


def test_tcp_events_carry_packet_numbers():
    events = build_timeline(sample_incident())
    assert next(e for e in events if e["kind"] == "tcp_open")["packet"] == 3
    assert next(e for e in events if e["kind"] == "tcp_close")["packet"] == 8
