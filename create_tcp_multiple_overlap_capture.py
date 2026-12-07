
import os

from scapy.all import IP, TCP, Raw, wrpcap


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 57000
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
# 2. Original TCP data stream
# =====================================================

# Create one consistent byte stream covering SEQ 1001-1170.
original_data = bytes(range(170))

segments = [
    {
        "name": "Segment 1",
        "seq": 1001,
        "length": 100,
        "ack": 1101
    },
    {
        "name": "Segment 2",
        "seq": 1051,
        "length": 100,
        "ack": 1151
    },
    {
        "name": "Segment 3",
        "seq": 1081,
        "length": 50,
        "ack": 1151
    },
    {
        "name": "Segment 4",
        "seq": 1121,
        "length": 50,
        "ack": 1171
    }
]


# =====================================================
# 3. Generate overlapping data segments
# =====================================================

for segment in segments:

    start = segment["seq"] - 1001
    end = start + segment["length"]

    payload = original_data[start:end]

    packets.append(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="PA",
            seq=segment["seq"],
            ack=SERVER_SEQ + 1
        ) /
        Raw(load=payload)
    )

    print(
        f"{segment['name']}: "
        f"SEQ={segment['seq']}, "
        f"Length={segment['length']}"
    )

    # Server ACK
    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            flags="A",
            seq=SERVER_SEQ + 1,
            ack=segment["ack"]
        )
    )


# =====================================================
# 4. Save PCAP
# =====================================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_multiple_overlap.pcap"

wrpcap(output_file, packets)


# =====================================================
# 5. Print Test Information
# =====================================================

print("\n" + "=" * 60)
print("       Network-Call - Multiple TCP Overlap Test")
print("=" * 60)

print("\nCapture created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nExpected Data Analysis:")
print("Total Data Segments: 4")
print("New Segments: 1")
print("Full Retransmissions: 1")
print("Partial Retransmissions: 2")

print("\nExpected Byte Analysis:")
print("Total Payload Bytes: 300")
print("Retransmitted Bytes: 130")
print("New Bytes: 170")

print("=" * 60)
