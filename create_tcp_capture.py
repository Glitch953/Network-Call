
import os
from scapy.all import IP, TCP, wrpcap

packets = []

client_ip = "192.168.1.10"
server_ip = "93.184.216.34"

client_port = 50000
server_port = 80

client_seq = 1000
server_seq = 5000

# 1. Client -> Server: SYN
packets.append(
    IP(src=client_ip, dst=server_ip) /
    TCP(
        sport=client_port,
        dport=server_port,
        flags="S",
        seq=client_seq
    )
)

# 2. Server -> Client: SYN-ACK
packets.append(
    IP(src=server_ip, dst=client_ip) /
    TCP(
        sport=server_port,
        dport=client_port,
        flags="SA",
        seq=server_seq,
        ack=client_seq + 1
    )
)

# 3. Client -> Server: ACK
packets.append(
    IP(src=client_ip, dst=server_ip) /
    TCP(
        sport=client_port,
        dport=server_port,
        flags="A",
        seq=client_seq + 1,
        ack=server_seq + 1
    )
)

# 4. Client -> Server: FIN-ACK
packets.append(
    IP(src=client_ip, dst=server_ip) /
    TCP(
        sport=client_port,
        dport=server_port,
        flags="FA",
        seq=client_seq + 1,
        ack=server_seq + 1
    )
)

# 5. Server -> Client: ACK
packets.append(
    IP(src=server_ip, dst=client_ip) /
    TCP(
        sport=server_port,
        dport=client_port,
        flags="A",
        seq=server_seq + 1,
        ack=client_seq + 2
    )
)

# 6. Server -> Client: FIN-ACK
packets.append(
    IP(src=server_ip, dst=client_ip) /
    TCP(
        sport=server_port,
        dport=client_port,
        flags="FA",
        seq=server_seq + 1,
        ack=client_seq + 2
    )
)

# 7. Client -> Server: Final ACK
packets.append(
    IP(src=client_ip, dst=server_ip) /
    TCP(
        sport=client_port,
        dport=server_port,
        flags="A",
        seq=client_seq + 2,
        ack=server_seq + 2
    )
)

os.makedirs("captures", exist_ok=True)

wrpcap("captures/tcp_test.pcap", packets)

print("TCP capture created successfully!")
print("Total packets:", len(packets))
print("Saved to: captures/tcp_test.pcap")
