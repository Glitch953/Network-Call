
import os

from scapy.all import IP, TCP, Raw, wrpcap


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 58000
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
# 2. Create one consistent 300-byte data stream
# =====================================================

original_data = b"A" * 100 + b"B" * 100 + b"C" * 100


# =====================================================
# 3. Send segments OUT OF ORDER
#
# Arrival 1: SEQ 1001 - 1100
# Arrival 2: SEQ 1201 - 1300
# Arrival 3: SEQ 1101 - 1200
# =====================================================

segments = [
    {
        "name": "Segment 1",
        "seq": 1001,
        "offset": 0,
        "length": 100,
        "ack": 1101
    },
    {
        "name": "Segment 2",
        "seq": 1201,
        "offset": 200,
        "length": 100,
        "ack": 1101
    },
    {
        "name": "Segment 3",
        "seq": 1101,
        "offset": 100,
        "length": 100,
        "ack": 1301
    }
]


for segment in segments:

    start = segment["offset"]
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

output_file = "captures/tcp_out_of_order.pcap"

wrpcap(output_file, packets)


# =====================================================
# 5. Print Test Information
# =====================================================

print("\n" + "=" * 60)
print("       Network-Call - TCP Out-of-Order Test")
print("=" * 60)

print("\nCapture created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nArrival Order:")
print("1. SEQ=1001, Length=100")
print("2. SEQ=1201, Length=100")
print("3. SEQ=1101, Length=100")

print("\nExpected Analysis:")
print("Total Data Segments: 3")
print("New Segments: 3")
print("Full Retransmissions: 0")
print("Partial Retransmissions: 0")
print("Retransmitted Bytes: 0")
print("New Bytes: 300")

print("=" * 60)
