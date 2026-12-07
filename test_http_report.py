
from analyzer import analyze_packets
from report import generate_report
from scapy.all import IP, TCP, Raw

packets = []

http_request = (
    b"GET / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"User-Agent: Network-Call\r\n"
    b"\r\n"
)

packet = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50001, dport=80, flags="PA") /
    Raw(load=http_request)
)

packets.append(packet)

http_response = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Length: 0\r\n"
    b"Server: nginx\r\n"
    b"\r\n"
)

response_packet = (
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50001, flags="PA") /
    Raw(load=http_response)
)

packets.append(response_packet)

results = analyze_packets(packets)

# generate_report never overwrites an old report, so it may save the file
# under a different name (http_report_2.txt ...). Use the path it returns.
report_path = generate_report(
    results,
    "reports/http_report.txt"
)

with open(report_path, "r", encoding="utf-8") as file:
    report = file.read()

assert "Total HTTP Requests: 1" in report
assert "GET: 1" in report
assert "example.com: 1" in report
assert "Method: GET" in report
assert "Path: /" in report
assert "Source Port: 50001" in report
assert "Destination Port: 80" in report
assert "Total HTTP Responses: 1" in report
assert "Status Code: 200" in report
assert "Reason: OK" in report
assert "Version: HTTP/1.1" in report
assert "server: nginx" in report

print("\nHTTP Report Test Passed!")