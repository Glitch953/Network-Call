
import os

from scapy.all import IP, TCP, Raw, wrpcap

# ==========================================
# Network-Call - TCP Normal Traffic Test
# ==========================================

CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 54000
SERVER_PORT = 80

CLIENT_SEQ = 1000
SERVER_SEQ = 5000

packets = []

# ==========================================
# 1. Three-Way Handshake
# ==========================================

# Client SYN
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=CLIENT_SEQ,
        flags="S"
    )
)

# Server SYN-ACK
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        seq=SERVER_SEQ,
        ack=CLIENT_SEQ + 1,
        flags="SA"
    )
)

# Client ACK
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=CLIENT_SEQ + 1,
        ack=SERVER_SEQ + 1,
        flags="A"
    )
)

# ==========================================
# 2. Three Consecutive Data Segments
# ==========================================

client_next_seq = CLIENT_SEQ + 1
server_next_seq = SERVER_SEQ + 1

data_segments = [
    b"A" * 100,
    b"B" * 100,
    b"C" * 100
]

for data in data_segments:

    # Client sends data
    packets.append(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            seq=client_next_seq,
            ack=server_next_seq,
            flags="PA"
        ) /
        Raw(load=data)
    )

    client_next_seq += len(data)

    # Server acknowledges received data
    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            seq=server_next_seq,
            ack=client_next_seq,
            flags="A"
        )
    )

# ==========================================
# 3. Save PCAP
# ==========================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_normal.pcap"

wrpcap(output_file, packets)

# ==========================================
# 4. Expected Statistics
# ==========================================

print("=" * 55)
print("       Network-Call - TCP Normal Traffic Test")
print("=" * 55)

print("\nCapture created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nExpected Test Behavior:")
print("TCP Connections: 1")
print("Data Segments: 3")
print("Data Size: 300 bytes")
print("Duplicate ACKs: 0")
print("Out-of-Order Segments: 0")
print("Retransmissions: 0")
print("Fast Retransmits: 0")

print("\n" + "=" * 55)
