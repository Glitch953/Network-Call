
import os

from scapy.all import IP, TCP, Raw, wrpcap


OUTPUT_FILE = "captures/tcp_out_of_order.pcap"

CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80

CLIENT_SEQ = 1000
SERVER_SEQ = 5000

packets = []


def add_packet(packet):
    packets.append(packet)


# 1. TCP Three-Way Handshake

add_packet(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="S",
        seq=CLIENT_SEQ
    )
)

add_packet(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="SA",
        seq=SERVER_SEQ,
        ack=CLIENT_SEQ + 1
    )
)

add_packet(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="A",
        seq=CLIENT_SEQ + 1,
        ack=SERVER_SEQ + 1
    )
)


# 2. Create one continuous 600-byte data stream

data = bytes(
    (65 + (i % 26) for i in range(600))
)

# Each entry:
# (sequence number, payload offset, payload length, cumulative ACK)

segments = [
    (1001, 0,   100, 1101),
    (1301, 300, 100, 1101),
    (1601, 600 - 0, 0, 1101),
]

# Replace the third entry with a valid 100-byte segment.
# The complete stream is 700 bytes: offsets 0 through 699.
data = bytes(
    (65 + (i % 26) for i in range(700))
)

segments = [
    (1001, 0,   100, 1101),
    (1301, 300, 100, 1101),
    (1601, 600, 100, 1101),
    (1101, 100, 100, 1201),
    (1201, 200, 100, 1401),
    (1401, 400, 100, 1501),
    (1501, 500, 100, 1701),
]


# 3. Send data segments and server ACKs

for seq, offset, length, ack_number in segments:

    payload = data[offset:offset + length]

    add_packet(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="PA",
            seq=seq,
            ack=SERVER_SEQ + 1
        ) /
        Raw(load=payload)
    )

    add_packet(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            flags="A",
            seq=SERVER_SEQ + 1,
            ack=ack_number
        )
    )


# 4. Save PCAP

os.makedirs("captures", exist_ok=True)

wrpcap(OUTPUT_FILE, packets)

print("TCP Multiple Gaps PCAP created successfully!")
print(f"File: {OUTPUT_FILE}")
print(f"Total packets: {len(packets)}")
print(f"Data segments: {len(segments)}")
print("Expected out-of-order segments: 2")
