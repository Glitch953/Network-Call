
import os

from scapy.all import IP, TCP, Raw, wrpcap

# ==========================================
# CONFIGURATION
# ==========================================

CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 53000
SERVER_PORT = 80

CLIENT_SEQ = 1000
SERVER_SEQ = 5000

packets = []

# ==========================================
# TCP THREE-WAY HANDSHAKE
# ==========================================

# 1. SYN
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="S",
        seq=CLIENT_SEQ
    )
)

# 2. SYN-ACK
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

# 3. ACK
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

# ==========================================
# TCP DATA CONFIGURATION
# ==========================================

DATA_SIZE = 100

FIRST_SEQ = CLIENT_SEQ + 1

# First accepted segment
first_data = b"A" * DATA_SIZE

# Missing segment
missing_data = b"B" * DATA_SIZE

# Segments arriving after the missing segment
out_of_order_1 = b"C" * DATA_SIZE
out_of_order_2 = b"D" * DATA_SIZE
out_of_order_3 = b"E" * DATA_SIZE

SERVER_ACK = SERVER_SEQ + 1

# ==========================================
# FIRST DATA SEGMENT
# ==========================================

# 4. Client sends first segment
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=FIRST_SEQ,
        ack=SERVER_ACK
    ) /
    Raw(load=first_data)
)

EXPECTED_SEQ = FIRST_SEQ + DATA_SIZE

# ==========================================
# SERVER ACK
# ==========================================

# 5. Server acknowledges first segment
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_ACK,
        ack=EXPECTED_SEQ
    )
)

# ==========================================
# MISSING SEGMENT
# ==========================================

# The segment with sequence EXPECTED_SEQ
# is intentionally NOT transmitted here.

# ==========================================
# OUT-OF-ORDER SEGMENTS
# ==========================================

# 6. Out-of-order segment 1
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=EXPECTED_SEQ + DATA_SIZE,
        ack=SERVER_ACK
    ) /
    Raw(load=out_of_order_1)
)

# 7. Out-of-order segment 2
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=EXPECTED_SEQ + (2 * DATA_SIZE),
        ack=SERVER_ACK
    ) /
    Raw(load=out_of_order_2)
)

# 8. Out-of-order segment 3
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=EXPECTED_SEQ + (3 * DATA_SIZE),
        ack=SERVER_ACK
    ) /
    Raw(load=out_of_order_3)
)

# ==========================================
# THREE DUPLICATE ACKS
# ==========================================

for i in range(3):

    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            flags="A",
            seq=SERVER_ACK,
            ack=EXPECTED_SEQ
        )
    )

# ==========================================
# FAST RETRANSMISSION
# ==========================================

# 12. Client retransmits the missing segment
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=EXPECTED_SEQ,
        ack=SERVER_ACK
    ) /
    Raw(load=missing_data)
)

# ==========================================
# FINAL CUMULATIVE ACK
# ==========================================

# Server acknowledges all received data
FINAL_ACK = EXPECTED_SEQ + (4 * DATA_SIZE)

packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_ACK,
        ack=FINAL_ACK
    )
)

# ==========================================
# SAVE PCAP
# ==========================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_fast_retransmit.pcap"

wrpcap(output_file, packets)

# ==========================================
# STATISTICS
# ==========================================

tcp_flags = {
    "SYN": 0x02,
    "ACK": 0x10,
    "FIN": 0x01,
    "RST": 0x04,
    "PSH": 0x08,
    "URG": 0x20,
}

print("=" * 50)
print("Network-Call - TCP Fast Retransmit Test")
print("=" * 50)

print("\nCapture created successfully!")

print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

print("\nTCP Flag Statistics:")

for name, value in tcp_flags.items():

    count = sum(
        1 for packet in packets
        if TCP in packet and int(packet[TCP].flags) & value
    )

    print(f"{name}: {count}")

print("\nExpected Test Behavior:")
print("TCP Connections: 1")
print("Out-of-Order Segments: 3")
print("Duplicate ACKs: 3")
print("Retransmissions: 1")
print("RST: 0")
print("FIN: 0")
