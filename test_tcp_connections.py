
from scapy.all import IP, TCP, Raw

from analyzer import analyze_packets


packets = [

    # Connection 1: SYN
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="S"),

    # Connection 1: SYN-ACK
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50000, flags="SA"),

    # Connection 1: ACK
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="A"),

    # Connection 1: Data
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="PA") /
    Raw(load="Hello Server"),

    # Connection 2: SYN
    IP(src="192.168.1.20", dst="142.250.190.14") /
    TCP(sport=50001, dport=443, flags="S"),

    # Connection 2: SYN-ACK
    IP(src="142.250.190.14", dst="192.168.1.20") /
    TCP(sport=443, dport=50001, flags="SA"),

]

results = analyze_packets(packets)


print("\n========== TCP CONNECTION TEST ==========")

print(
    "Total Connections:",
    results["tcp_connection_stats"]["total_connections"]
)

print(
    "Total TCP Packets:",
    results["tcp_connection_stats"]["total_packets"]
)

print(
    "Total TCP Bytes:",
    results["tcp_connection_stats"]["total_bytes"]
)


print("\n========== CONNECTION DETAILS ==========")

for connection in results["tcp_connections"].values():

    print("--------------------------------")

    print(
        "Source:",
        connection["source_ip"],
        connection["source_port"]
    )

    print(
        "Destination:",
        connection["destination_ip"],
        connection["destination_port"]
    )

    print("Protocol:", connection["protocol"])

    print("Packets:", connection["packets"])

    print("Bytes:", connection["bytes"])

    print("First Seen:", connection["first_seen"])

    print("Last Seen:", connection["last_seen"])

    print("Duration:", connection["duration"])


# ==========================================
# BASIC ASSERTIONS
# ==========================================

assert results["tcp_connection_stats"]["total_connections"] == 2

assert results["tcp_connection_stats"]["total_packets"] == 6

assert sum(
    connection["packets"]
    for connection in results["tcp_connections"].values()
) == 6

assert sum(
    connection["bytes"]
    for connection in results["tcp_connections"].values()
) == sum(len(packet) for packet in packets)

print("\nALL TCP CONNECTION TESTS PASSED!")
