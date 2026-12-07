
import os

from scapy.all import IP, TCP, Raw, wrpcap


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 56000
SERVER_PORT = 80

CLIENT_SEQ = 1000
SERVER_SEQ = 5000

packets = []


# =====================================================
# 1. TCP Three-Way Handshake
# =====================================================

# SYN
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="S",
        seq=CLIENT_SEQ
    )
)

# SYN-ACK
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="SA",
        seq=SERVER_SEQ,
        ack=CLIENT_SEQ + 1
    )
)

# ACK
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="A",
        seq=CLIENT_SEQ + 1,
        ack=SERVER_SEQ + 1
    )
)


# =====================================================
# 2. First Data Segment (100 bytes)
# SEQ = 1001
# =====================================================

data = b"A" * 100

packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=1001,
        ack=SERVER_SEQ + 1
    ) /
    Raw(load=data)
)


# =====================================================
# 3. Server ACK
# ACK = 1101
# =====================================================

packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_SEQ + 1,
        ack=1101
    )
)


# =====================================================
# 4. Full Retransmission
# Same SEQ and same 100 bytes
# =====================================================

packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=1001,
        ack=SERVER_SEQ + 1
    ) /
    Raw(load=data)
)


# =====================================================
# 5. Server ACK after retransmission
# =====================================================

packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_SEQ + 1,
        ack=1101
    )
)


# =====================================================
# 6. Save PCAP
# =====================================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_full_retransmission.pcap"

wrpcap(output_file, packets)


# =====================================================
# 7. Print Test Information
# =====================================================

print("=" * 60)
print("       Network-Call - TCP Full Retransmission Test")
print("=" * 60)

print("\nCapture created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nTCP Data Segments:")
print("Segment 1: SEQ=1001, Length=100")
print("Segment 2: SEQ=1001, Length=100")

print("\nExpected Analysis:")
print("Total Data Segments: 2")
print("New Segments: 1")
print("Full Retransmissions: 1")
print("Partial Retransmissions: 0")
print("Retransmitted Bytes: 100")
print("New Bytes: 100")

print("=" * 60)
