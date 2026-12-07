
import os

from scapy.all import IP, TCP, Raw, wrpcap


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 55000
SERVER_PORT = 80

CLIENT_SEQ = 1000
SERVER_SEQ = 5000

packets = []


# =====================================================
# 1. TCP Three-Way Handshake
# =====================================================

packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="S",
        seq=CLIENT_SEQ
    )
)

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
# 2. First Data Segment
# SEQ 1001 - 1100 (100 bytes)
# =====================================================

data1 = b"A" * 100

packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=1001,
        ack=SERVER_SEQ + 1
    ) /
    Raw(load=data1)
)


# =====================================================
# 3. Server acknowledges first 100 bytes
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
# 4. Partial Retransmission
#
# SEQ 1051 - 1100: 50 previously received bytes
# SEQ 1101 - 1150: 50 new bytes
# =====================================================

partial_data = (b"A" * 50) + (b"C" * 50)

packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=1051,
        ack=SERVER_SEQ + 1
    ) /
    Raw(load=partial_data)
)


# =====================================================
# 5. Server acknowledges all received bytes
# ACK = 1151
# =====================================================

packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_SEQ + 1,
        ack=1151
    )
)


# =====================================================
# 6. Save PCAP
# =====================================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_partial_retransmission.pcap"

wrpcap(output_file, packets)


# =====================================================
# 7. Test Information
# =====================================================

print("=" * 60)
print("       Network-Call - TCP Partial Retransmission Test")
print("=" * 60)

print("\nCapture created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nTCP Data Segments:")
print("Segment 1: SEQ=1001, Length=100")
print("Segment 2: SEQ=1051, Length=100")

print("\nExpected Overlap Analysis:")
print("Previously received bytes: 50")
print("New bytes:                  50")
print("Total payload:              100")

print("\nExpected:")
print("TCP Connections: 1")
print("Duplicate ACKs: 0")
print("Partial Overlap: 1")
print("Retransmitted Bytes: 50")
print("New Bytes: 50")

print("=" * 60)
