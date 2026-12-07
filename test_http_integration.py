
from scapy.all import IP, TCP, Raw
from analyzer import analyze_packets

packets = []

# GET request
get_payload = (
    b"GET / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"User-Agent: Network-Call\r\n"
    b"\r\n"
)

get_packet = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(sport=50001, dport=80, flags="PA", seq=1001, ack=5001)
    / Raw(load=get_payload)
)

packets.append(get_packet)


# POST request with a body
post_payload = (
    b"POST /login HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 13\r\n"
    b"\r\n"
    b"username=test"
)

post_packet = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(sport=50002, dport=80, flags="PA", seq=2001, ack=6001)
    / Raw(load=post_payload)
)

packets.append(post_packet)


# POST request split across two TCP packets
fragmented_payload = (
    b"POST /upload HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 13\r\n"
    b"\r\n"
    b"username=test"
)

split_position = 65

first_fragment = fragmented_payload[:split_position]
second_fragment = fragmented_payload[split_position:]

fragment1 = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(sport=50003, dport=80, flags="PA", seq=3001, ack=7001)
    / Raw(load=first_fragment)
)

fragment2 = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(
        sport=50003,
        dport=80,
        flags="PA",
        seq=3001 + len(first_fragment),
        ack=7001
    )
    / Raw(load=second_fragment)
)

packets.append(fragment1)
packets.append(fragment2)

# POST request with out-of-order TCP segments
out_of_order_payload = (
    b"POST /out-of-order HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 13\r\n"
    b"\r\n"
    b"username=test"
)

split_position = 65

first_part = out_of_order_payload[:split_position]
second_part = out_of_order_payload[split_position:]

# Second part arrives first
out_of_order_packet2 = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(
        sport=50004,
        dport=80,
        flags="PA",
        seq=4001 + len(first_part),
        ack=8001
    )
    / Raw(load=second_part)
)

# First part arrives second
out_of_order_packet1 = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(sport=50004, dport=80, flags="PA", seq=4001, ack=8001)
    / Raw(load=first_part)
)

packets.append(out_of_order_packet2)
packets.append(out_of_order_packet1)

# POST request split across multiple (4) TCP segments
multi_segment_payload = (
    b"POST /multi-segment HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 21\r\n"
    b"\r\n"
    b"part1=hello&part2=ok!"
)

split_points = [0, 22, 48, 72, len(multi_segment_payload)]

for start, end in zip(split_points, split_points[1:]):
    packets.append(
        IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(
            sport=50005,
            dport=80,
            flags="PA",
            seq=5001 + start,
            ack=9001,
        )
        / Raw(load=multi_segment_payload[start:end])
    )

# Analyze packets
results = analyze_packets(packets)

print("========== HTTP Integration Test ==========")

print("HTTP Requests:", results["http_request_count"])
print("HTTP Methods:", results["http_method_counts"])
print("HTTP Hosts:", results["http_host_counts"])

print("\nHTTP Details:")

for request in results["http_requests"]:
    print(request)

# Assertions
assert results["http_request_count"] == 5
assert results["http_method_counts"]["GET"] == 1
assert results["http_method_counts"]["POST"] == 4
assert results["http_host_counts"]["example.com"] == 5

# Normal POST body test
post_request = next(
    request
    for request in results["http_requests"]
    if request["path"] == "/login"
)

assert post_request["body"] == "username=test"
assert post_request["body_length"] == 13

# Fragmented POST body test
fragmented_request = next(
    request
    for request in results["http_requests"]
    if request["path"] == "/upload"
)

out_of_order_request = next(
    request
    for request in results["http_requests"]
    if request["path"] == "/out-of-order"
)

assert out_of_order_request["body"] == "username=test"
assert out_of_order_request["body_length"] == 13

print("Out-of-Order TCP Test Passed!")

assert fragmented_request["body"] == "username=test"
assert fragmented_request["body_length"] == 13

# Multi-segment (4 parts) POST body test
multi_segment_request = next(
    request
    for request in results["http_requests"]
    if request["path"] == "/multi-segment"
)

assert multi_segment_request["method"] == "POST"
assert multi_segment_request["host"] == "example.com"
assert multi_segment_request["content_length"] == 21
assert multi_segment_request["body"] == "part1=hello&part2=ok!"
assert multi_segment_request["body_length"] == 21

print("Multiple TCP Segments Test Passed!")

print("\nGET and POST Integration Tests Passed!")
print("POST Body Extraction Passed!")
print("TCP Fragmentation Test Passed!")
