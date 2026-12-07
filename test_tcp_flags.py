from scapy.all import IP, TCP
from analyzer import analyze_packets


# ==========================================
# CREATE TEST PACKETS
# ==========================================

syn_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="S")
)

syn_ack_packet = (
    IP(src="192.168.1.20", dst="192.168.1.10") /
    TCP(sport=80, dport=12345, flags="SA")
)

ack_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="A")
)

fin_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="F")
)

rst_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="R")
)

psh_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="P")
)

urg_packet = (
    IP(src="192.168.1.10", dst="192.168.1.20") /
    TCP(sport=12345, dport=80, flags="U")
)


# ==========================================
# RUN ANALYSIS
# ==========================================

packets = [
    syn_packet,
    syn_ack_packet,
    ack_packet,
    fin_packet,
    rst_packet,
    psh_packet,
    urg_packet
]

results = analyze_packets(packets)

print("\n========== TCP FLAGS TEST ==========")

print(results["tcp_flag_counts"])