
from scapy.all import rdpcap
from analyzer import analyze_packets


# ==========================================
# CONFIGURATION
# ==========================================

PCAP_FILE = "captures/http_fragmentation.pcap"


# ==========================================
# READ PCAP
# ==========================================

print("\n========== HTTP Fragmentation Test ==========")

packets = rdpcap(PCAP_FILE)

print(f"Packets loaded: {len(packets)}")


# ==========================================
# ANALYZE PACKETS
# ==========================================

results = analyze_packets(packets)


# ==========================================
# DISPLAY RESULTS
# ==========================================

print("\n========== Analysis Results ==========")

print(results)
