
from scapy.all import rdpcap, IP, TCP, Raw

# ==========================================
# Network-Call - TCP Packet Inspector
# ==========================================

PCAP_FILE = "captures/tcp_fast_retransmit.pcap"

print("=" * 65)
print("       Network-Call - TCP Retransmission Inspector")
print("=" * 65)

# Read PCAP
try:
    packets = rdpcap(PCAP_FILE)
    print(f"\nPackets loaded successfully: {len(packets)}")

except Exception as error:
    print(f"Error reading PCAP: {error}")
    exit()


tcp_packet_number = 0

print("\n========== TCP Packet Details ==========\n")

for packet in packets:

    if IP in packet and TCP in packet:

        tcp_packet_number += 1

        ip = packet[IP]
        tcp = packet[TCP]

        # Extract packet information
        source_ip = ip.src
        destination_ip = ip.dst

        source_port = tcp.sport
        destination_port = tcp.dport

        sequence_number = tcp.seq
        acknowledgment_number = tcp.ack

        flags = tcp.sprintf("%TCP.flags%")

        # Extract payload
        if Raw in packet:
            payload_length = len(packet[Raw].load)
        else:
            payload_length = 0

        print("-" * 65)

        print(f"Packet Number: {tcp_packet_number}")

        print(f"Source: {source_ip}:{source_port}")
        print(f"Destination: {destination_ip}:{destination_port}")

        print(f"SEQ: {sequence_number}")
        print(f"ACK: {acknowledgment_number}")

        print(f"Payload Length: {payload_length}")

        print(f"TCP Flags: {flags}")

print("\n" + "=" * 65)
print("TCP Inspection Completed")
print(f"Total TCP Packets Inspected: {tcp_packet_number}")
print("=" * 65)
