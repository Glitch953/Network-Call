from analyzer import analyze_packets
from scapy.all import IP, TCP

packets = []

# 1. Client -> Server: SYN
packet_1 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="S")
)
packets.append(packet_1)

# 2. Server -> Client: SYN + ACK
packet_2 = (
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50000, flags="SA")
)
packets.append(packet_2)

# 3. Client -> Server: ACK
packet_3 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="A")
)
packets.append(packet_3)

# 4. Client -> Server: FIN
packet_4 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="F")
)
packets.append(packet_4)

#5. server -> client: ACK
packet_5 = (
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50000, flags="A")
) 
packets.append(packet_5)

#6. server -> clinet: FIN
packet_6 = (
    IP(src="93.184.216.34", dst="192.168.1.10") /
    TCP(sport=80, dport=50000, flags="F")
)
packets.append(packet_6)

#7. clinet -> server: ACK
packet_7 = (
    IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=50000, dport=80, flags="A")
)
packets.append(packet_7)

results = analyze_packets(packets)
print(results.keys())

connections = list(results["tcp_connections"].values())
print(connections[0])

print("Total packets:", len(packets))
print("TCP State test packets created successfully!")
