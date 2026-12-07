
from scapy.all import IP, TCP, Raw, wrpcap

import os


# ==========================================
# CAPTURE CONFIGURATION
# ==========================================

CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80

CLIENT_ISN = 1000
SERVER_ISN = 5000

packets = []


# ==========================================
# 1. TCP THREE-WAY HANDSHAKE
# ==========================================

# Client -> Server: SYN
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=CLIENT_ISN,
        flags="S"
    )
)

# Server -> Client: SYN-ACK
packets.append(
    IP(src=SERVER_IP, dst=CLIENT_IP) /
    TCP(
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        seq=SERVER_ISN,
        ack=CLIENT_ISN + 1,
        flags="SA"
    )
)

# Client -> Server: ACK
packets.append(
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=CLIENT_ISN + 1,
        ack=SERVER_ISN + 1,
        flags="A"
    )
)


# ==========================================
# 2. HTTP REQUEST FRAGMENTS
# ==========================================

fragments = [
    b"GET /frag",
    b"mented HTTP/1.1\r\nHost: example.com\r\n",
    b"User-Agent: Network-Call\r\n\r\n"
]

fragment_1 = fragments[0]
fragment_2 = fragments[1]
fragment_3 = fragments[2]

sequence_1 = CLIENT_ISN + 1

sequence_2 = sequence_1 + len(fragment_1)

sequence_3 = sequence_2 + len(fragment_2)


# ==========================================
# 3. FRAGMENT 1
# ==========================================

packet_1 = (
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=sequence_1,
        ack=SERVER_ISN + 1,
        flags="PA"
    ) /
    Raw(load=fragment_1)
)

packets.append(packet_1)


# ==========================================
# 4. FRAGMENT 3 (OUT OF ORDER)
# ==========================================

packet_3 = (
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=sequence_3,
        ack=SERVER_ISN + 1,
        flags="PA"
    ) /
    Raw(load=fragment_3)
)

packets.append(packet_3)


# ==========================================
# 5. FRAGMENT 3 RETRANSMISSION
# ==========================================

retransmission = (
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=sequence_3,
        ack=SERVER_ISN + 1,
        flags="PA"
    ) /
    Raw(load=fragment_3)
)

packets.append(retransmission)


# ==========================================
# 6. FRAGMENT 2
# ==========================================

packet_2 = (
    IP(src=CLIENT_IP, dst=SERVER_IP) /
    TCP(
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        seq=sequence_2,
        ack=SERVER_ISN + 1,
        flags="PA"
    ) /
    Raw(load=fragment_2)
)

packets.append(packet_2)


# ==========================================
# 7. SAVE PCAP FILE
# ==========================================

output_directory = "captures"

os.makedirs(output_directory, exist_ok=True)

output_path = os.path.join(
    output_directory,
    "http_fragmentation.pcap"
)

wrpcap(output_path, packets)

print("HTTP Out-of-Order + Retransmission PCAP created!")
print(f"File: {output_path}")
print(f"Total packets: {len(packets)}")
print("HTTP fragments: 3")
print("Out-of-order segments: 1")
print("Retransmissions: 1")
