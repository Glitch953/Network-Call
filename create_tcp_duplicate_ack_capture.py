
import os

from scapy.all import IP, TCP, Raw, wrpcap

# ==========================================
# CONFIGURATION
# ==========================================

CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 52000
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
# HTTP REQUEST
# ==========================================

http_request = (
    b"GET /duplicate-test HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"User-Agent: Network-Call\r\n"
    b"\r\n"
)

CLIENT_DATA_SEQ = CLIENT_SEQ + 1
SERVER_DATA_SEQ = SERVER_SEQ + 1

# 4. HTTP DATA (PSH-ACK)
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="PA",
        seq=CLIENT_DATA_SEQ,
        ack=SERVER_DATA_SEQ
    ) /
    Raw(load=http_request)
)

# Calculate next expected client sequence
CLIENT_FIN_SEQ = CLIENT_DATA_SEQ + len(http_request)

# ==========================================
# CLIENT FIN
# ==========================================

# 5. FIN-ACK
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="FA",
        seq=CLIENT_FIN_SEQ,
        ack=SERVER_DATA_SEQ
    )
)

# ==========================================
# SERVER ACK
# ==========================================

SERVER_ACK = CLIENT_FIN_SEQ + 1

# 6. ACK
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_DATA_SEQ,
        ack=SERVER_ACK
    )
)

# ==========================================
# DUPLICATE ACK
# ==========================================

# 7. Duplicate ACK
# Same sequence number and acknowledgment number
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="A",
        seq=SERVER_DATA_SEQ,
        ack=SERVER_ACK
    )
)

# ==========================================
# SERVER FIN
# ==========================================

# 8. FIN-ACK
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        flags="FA",
        seq=SERVER_DATA_SEQ,
        ack=SERVER_ACK
    )
)

# ==========================================
# FINAL CLIENT ACK
# ==========================================

# 9. Final ACK
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        flags="A",
        seq=CLIENT_FIN_SEQ + 1,
        ack=SERVER_DATA_SEQ + 1
    )
)

# ==========================================
# SAVE PCAP
# ==========================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/tcp_duplicate_ack.pcap"

wrpcap(output_file, packets)

# ==========================================
# STATISTICS
# ==========================================

print("=" * 45)
print("Network-Call - TCP Duplicate ACK Test")
print("=" * 45)

print("\nCapture created successfully!")

print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")

tcp_flags = {
    "SYN": 0x02,
    "ACK": 0x10,
    "FIN": 0x01,
    "RST": 0x04,
    "PSH": 0x08,
    "URG": 0x20,
}

print("\nTCP Flag Statistics:")

for name, value in tcp_flags.items():
    count = sum(
        1 for packet in packets
        if TCP in packet and int(packet[TCP].flags) & value
    )
    print(f"{name}: {count}")

print("\nExpected:")
print("TCP Connections: 1")
print("HTTP Requests: 1")
print("FIN: 2")
print("RST: 0")
print("Duplicate ACK packets: 1")
