from analyzer import analyze_packets
from scapy.all import IP ,TCP

packets =[]

packet_a1 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="S")
)

packets.append(packet_a1)

packet_a2 = (
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50000, flags="A")
)

packets.append(packet_a2)

packet_a3 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="F")
)

packets.append(packet_a3)

packet_a4 = (
    IP(src="192.168.1.10", dst="93.184.216.34") / 
    TCP(sport=50000, dport=80, flags="PA")
)

packets.append(packet_a4)

packet_a5 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="SA")
)

packets.append(packet_a5)

packet_b1 = (
    IP(src="192.168.1.20", dst="142.250.190.14") /
    TCP(sport=50001, dport=443, flags="S")
)

packets.append(packet_b1)

packet_b2 = (
    IP(src="142.250.190.14", dst="192.168.1.20") / 
    TCP(sport=443, dport=50001, flags="R")
)

packets.append(packet_b2)

results = analyze_packets(packets)
connections = list(results["tcp_connections"].values())

# tzbedat
connection_a = connections[0]
connection_b = connections[1]
global_flags = results["tcp_flag_counts"]
flags_a = connection_a["flags"]
flags_b = connection_b["flags"]
flags_c = results["tcp_connection_stats"]

# Flags A
assert flags_a["SYN"] == 2
assert flags_a["ACK"] == 3
assert flags_a["FIN"] == 1
assert flags_a["PSH"] == 1
assert flags_a["URG"] == 0

# Flags B
assert flags_b["ACK"] == 0
assert flags_b["FIN"] == 0
assert flags_b["RST"] == 1
assert flags_b["SYN"] == 1
assert flags_b["PSH"] == 0
assert flags_b["URG"] == 0

# Global Flags
assert global_flags["SYN"] == 3
assert global_flags["ACK"] == 3
assert global_flags["FIN"] == 1
assert global_flags["RST"] == 1
assert global_flags["PSH"] == 1
assert global_flags["URG"] == 0

# Flags C 
assert flags_c["total_connections"] == 2
assert flags_c["total_packets"] == 7
assert flags_c["total_bytes"] == 280

#7rkat
assert len(results["tcp_connections"]) == 2
print("Connection count test passed!")
print(results.keys())
print("Total Connections:", len(results["tcp_connections"]))

# Connection 
for connection_key, connection_data in results["tcp_connections"].items():
    print("Connection:", connection_key)
    print("Flags:", connection_data["flags"])
print(results["tcp_connection_stats"])