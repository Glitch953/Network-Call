
import os

from scapy.all import (
    IP,
    TCP,
    UDP,
    ICMP,
    DNS,
    DNSQR,
    DNSRR,
    Raw,
    wrpcap,
)

packets = []

# ==========================================
# TCP CONNECTION 1
# Graceful Four-Way Termination
# ==========================================

client1 = "192.168.1.10"
server1 = "93.184.216.34"

port1 = 50000
server_port1 = 80

seq1 = 1000
seq2 = 5000

http_request = (
    b"GET / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"User-Agent: Network-Call\r\n"
    b"\r\n"
)

client_data_seq = seq1 + 1
server_data_seq = seq2 + 1

# 1. Client SYN
packets.append(
    IP(src=client1, dst=server1) /
    TCP(
        sport=port1,
        dport=server_port1,
        flags="S",
        seq=seq1
    )
)

# 2. Server SYN-ACK
packets.append(
    IP(src=server1, dst=client1) /
    TCP(
        sport=server_port1,
        dport=port1,
        flags="SA",
        seq=seq2,
        ack=seq1 + 1
    )
)

# 3. Client ACK
packets.append(
    IP(src=client1, dst=server1) /
    TCP(
        sport=port1,
        dport=server_port1,
        flags="A",
        seq=client_data_seq,
        ack=server_data_seq
    )
)

# 4. Client HTTP DATA
packets.append(
    IP(src=client1, dst=server1) /
    TCP(
        sport=port1,
        dport=server_port1,
        flags="PA",
        seq=client_data_seq,
        ack=server_data_seq
    ) /
    Raw(load=http_request)
)

client_fin_seq = client_data_seq + len(http_request)

# 5. Client FIN
packets.append(
    IP(src=client1, dst=server1) /
    TCP(
        sport=port1,
        dport=server_port1,
        flags="FA",
        seq=client_fin_seq,
        ack=server_data_seq
    )
)

# 6. Server ACK
packets.append(
    IP(src=server1, dst=client1) /
    TCP(
        sport=server_port1,
        dport=port1,
        flags="A",
        seq=server_data_seq,
        ack=client_fin_seq + 1
    )
)

# 7. Server FIN
packets.append(
    IP(src=server1, dst=client1) /
    TCP(
        sport=server_port1,
        dport=port1,
        flags="FA",
        seq=server_data_seq,
        ack=client_fin_seq + 1
    )
)

# 8. Client ACK
packets.append(
    IP(src=client1, dst=server1) /
    TCP(
        sport=port1,
        dport=server_port1,
        flags="A",
        seq=client_fin_seq + 1,
        ack=server_data_seq + 1
    )
)


# ==========================================
# TCP CONNECTION 2
# RST Termination
# ==========================================

client2 = "192.168.1.20"
server2 = "142.250.190.14"

port2 = 51000
server_port2 = 443

seq3 = 2000
seq4 = 8000

tcp_data2 = b"Network-Call TCP Connection 2"

# 1. Client SYN
packets.append(
    IP(src=client2, dst=server2) /
    TCP(
        sport=port2,
        dport=server_port2,
        flags="S",
        seq=seq3
    )
)

# 2. Server SYN-ACK
packets.append(
    IP(src=server2, dst=client2) /
    TCP(
        sport=server_port2,
        dport=port2,
        flags="SA",
        seq=seq4,
        ack=seq3 + 1
    )
)

# 3. Client ACK
packets.append(
    IP(src=client2, dst=server2) /
    TCP(
        sport=port2,
        dport=server_port2,
        flags="A",
        seq=seq3 + 1,
        ack=seq4 + 1
    )
)

# 4. TCP DATA
packets.append(
    IP(src=client2, dst=server2) /
    TCP(
        sport=port2,
        dport=server_port2,
        flags="PA",
        seq=seq3 + 1,
        ack=seq4 + 1
    ) /
    Raw(load=tcp_data2)
)

# 5. Server RST
packets.append(
    IP(src=server2, dst=client2) /
    TCP(
        sport=server_port2,
        dport=port2,
        flags="RA",
        seq=seq4 + 1,
        ack=seq3 + 1 + len(tcp_data2)
    )
)


# ==========================================
# UDP / DNS QUERY
# ==========================================

packets.append(
    IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=53000, dport=53) /
    DNS(
        id=1234,
        rd=1,
        qd=DNSQR(
            qname="example.com",
            qtype="A"
        )
    )
)


# ==========================================
# UDP / DNS RESPONSE
# ==========================================

packets.append(
    IP(src="8.8.8.8", dst="192.168.1.10") /
    UDP(sport=53, dport=53000) /
    DNS(
        id=1234,
        qr=1,
        aa=1,
        rd=1,
        ra=1,
        qd=DNSQR(
            qname="example.com",
            qtype="A"
        ),
        an=DNSRR(
            rrname="example.com",
            type="A",
            ttl=300,
            rdata="93.184.216.34"
        )
    )
)


# ==========================================
# ICMP ECHO REQUEST
# ==========================================

packets.append(
    IP(src="192.168.1.10", dst="8.8.8.8") /
    ICMP(type=8, code=0, id=100, seq=1) /
    Raw(load=b"Network-Call ICMP Request")
)


# ==========================================
# ICMP ECHO REPLY
# ==========================================

packets.append(
    IP(src="8.8.8.8", dst="192.168.1.10") /
    ICMP(type=0, code=0, id=100, seq=1) /
    Raw(load=b"Network-Call ICMP Reply")
)


# ==========================================
# SAVE PCAP
# ==========================================

os.makedirs("captures", exist_ok=True)

output_file = "captures/mixed_capture.pcap"

wrpcap(output_file, packets)

# ==========================================
# PACKET STATISTICS
# ==========================================

tcp_count = sum(1 for p in packets if TCP in p)
udp_count = sum(1 for p in packets if UDP in p)
icmp_count = sum(1 for p in packets if ICMP in p)

print("=" * 45)
print("Network-Call - Mixed Capture Generator")
print("=" * 45)

print("\nMixed Capture created successfully!")
print(f"File: {output_file}")

print(f"\nTotal packets: {len(packets)}")
print(f"TCP: {tcp_count}")
print(f"UDP: {udp_count}")
print(f"ICMP: {icmp_count}")

print("\nExpected TCP Flags:")

for flag in ["SYN", "ACK", "FIN", "RST", "PSH", "URG"]:
    from scapy.all import TCP

    flag_values = {
        "SYN": 0x02,
        "ACK": 0x10,
        "FIN": 0x01,
        "RST": 0x04,
        "PSH": 0x08,
        "URG": 0x20,
    }

    count = sum(
        1 for p in packets
        if TCP in p and int(p[TCP].flags) & flag_values[flag]
    )

    print(f"{flag}: {count}")

print("\nExpected TCP Connections: 2")
print("Connection 1: Graceful Termination")
print("Connection 2: RST Termination")
