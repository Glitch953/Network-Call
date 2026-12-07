from overview import TrafficCounter, render_overview
import main as cli


def sample_counter():
    c = TrafficCounter()
    # 10.0.0.5 talks to a web server (3 packets) and a DNS server (2)
    c.add_record("10.0.0.5", "93.184.216.34", "TCP", 100, 1.0, 50000, 80, 1)
    c.add_record("93.184.216.34", "10.0.0.5", "TCP", 1400, 1.1, 80, 50000, 2)
    c.add_record("10.0.0.5", "93.184.216.34", "TCP", 60, 1.2, 50000, 80, 3)
    c.add_record("10.0.0.5", "10.0.0.53", "UDP", 70, 0.5, 40000, 53, 4)
    c.add_record("10.0.0.53", "10.0.0.5", "UDP", 120, 0.6, 53, 40000, 5)
    return c.summary()


def test_top_host_is_the_busiest():
    hosts = sample_counter()["hosts"]
    assert hosts[0]["ip"] == "10.0.0.5"
    assert hosts[0]["packets_total"] == 5
    assert hosts[0]["packets_sent"] == 3 and hosts[0]["packets_received"] == 2


def test_bytes_and_scope():
    hosts = {h["ip"]: h for h in sample_counter()["hosts"]}
    assert hosts["93.184.216.34"]["bytes_sent"] == 1400
    assert hosts["93.184.216.34"]["scope"] == "public"
    assert hosts["10.0.0.53"]["scope"] == "private"


def test_conversations_merge_both_directions():
    conversations = sample_counter()["conversations"]
    assert len(conversations) == 2
    web = conversations[0]
    assert web["packets"] == 3 and web["bytes"] == 1560
    assert web["ports"] == [80]
    assert web["first_packet"] == 1 and web["last_packet"] == 3


def test_services_use_the_server_port():
    ports = {(p["protocol"], p["port"]) for p in sample_counter()["ports"]}
    assert ports == {("TCP", 80), ("UDP", 53)}


def test_render_overview_text():
    text = render_overview(sample_counter())
    assert "Top 3 IP addresses" in text
    assert "10.0.0.5" in text and "TCP/80" in text and "1.5 KB" in text


def test_render_empty():
    assert "No IP traffic" in render_overview(TrafficCounter().summary())
    assert "No IP traffic" in render_overview(None)


def test_broken_packet_never_crashes():
    c = TrafficCounter()
    c.add(object(), 1)               # not a Scapy packet
    assert c.summary()["non_ip_packets"] == 1


def test_one_command_runs_everything_by_default():
    args = cli.build_parser().parse_args(["case.pcap"])
    assert args.quick is False
    assert cli.build_parser().parse_args(["case.pcap", "--quick"]).quick
    # old flags are still accepted
    cli.build_parser().parse_args(["case.pcap", "--all", "--json"])


def test_capture_stream_reports_missing_file_and_bad_path():
    import os
    import tempfile
    from pcap_reader import CaptureStream

    assert "not found" in CaptureStream("nope.pcap").problem()
    assert "No file path" in CaptureStream('  ""  ').problem()

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "x.pcap")
        open(path, "wb").write(b"x")
        # quoted paths (Windows drag-and-drop) are cleaned
        assert CaptureStream('"' + path + '"').problem() is None


def test_main_reports_missing_file_without_traceback(capsys=None):
    assert cli.main(["definitely_missing.pcap"]) == 1


def test_ip_scope_labels():
    from overview import classify_ip
    expected = {
        "10.1.2.3": "private", "192.168.0.9": "private",
        "172.16.5.5": "private", "93.184.216.34": "public",
        "8.8.8.8": "public", "203.0.113.66": "documentation",
        "198.51.100.20": "documentation", "127.0.0.1": "loopback",
        "169.254.1.1": "link-local", "224.0.0.251": "multicast",
        "255.255.255.255": "broadcast", "fd00::5": "private",
        "2001:db8::1": "documentation", "fe80::1": "link-local",
        "ff02::fb": "multicast", "2606:4700::1111": "public",
        "not-an-ip": "unknown",
    }
    for ip, scope in expected.items():
        assert classify_ip(ip) == scope, (ip, classify_ip(ip))


def test_service_port_is_the_server_side_even_above_1024():
    c = TrafficCounter()
    SYN, SYNACK, ACK = 0x02, 0x12, 0x10
    c.add_record("10.0.0.5", "10.0.0.9", "TCP", 60, 1.0, 50003, 8081, 1, SYN)
    c.add_record("10.0.0.9", "10.0.0.5", "TCP", 60, 1.1, 8081, 50003, 2, SYNACK)
    c.add_record("10.0.0.5", "10.0.0.9", "TCP", 60, 1.2, 50003, 8081, 3, ACK)
    c.add_record("10.0.0.9", "10.0.0.5", "TCP", 90, 1.3, 8081, 50003, 4, ACK)
    summary = c.summary()
    assert summary["conversations"][0]["ports"] == [8081]
    assert [(p["protocol"], p["port"]) for p in summary["ports"]] == [("TCP", 8081)]
    assert summary["ports"][0]["packets"] == 4


def test_midstream_traffic_falls_back_to_the_lower_port():
    c = TrafficCounter()
    c.add_record("10.0.0.5", "10.0.0.9", "TCP", 60, 1.0, 51234, 443, 1, 0x10)
    c.add_record("10.0.0.9", "10.0.0.5", "TCP", 60, 1.1, 443, 51234, 2, 0x10)
    assert c.summary()["conversations"][0]["ports"] == [443]
