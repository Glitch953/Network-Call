
from scapy.all import IP, TCP, Raw, wrpcap
from pathlib import Path

# Output directory
output_dir = Path("captures")
output_dir.mkdir(exist_ok=True)

output_file = output_dir / "tcp_gap_closure.pcap"

# Connection details
src_ip = "192.168.1.10"
dst_ip = "192.168.1.20"

src_port = 50000
dst_port = 80

base_seq = 1001
ack = 2001

packets = []

# TCP handshake
packets.append(
    IP(src=src_ip, dst=dst_ip) /
    TCP(
        sport=src_port,
        dport=dst_port,
        flags="S",
        seq=base_seq - 1
    )
)

packets.append(
    IP(src=dst_ip, dst=src_ip) /
    TCP(
        sport=dst_port,
        dport=src_port,
        flags="SA",
        seq=ack - 1,
        ack=base_seq
    )
)

packets.append(
    IP(src=src_ip, dst=dst_ip) /
    TCP(
        sport=src_port,
        dport=dst_port,
        flags="A",
        seq=base_seq,
        ack=ack
    )
)

# TCP data segments
# The final segment closes the remaining gap.
segments = [
    (1001, b"A" * 100),
    (1101, b"B" * 100),
    (1401, b"C" * 100),
    (1501, b"D" * 100),
    (1201, b"E" * 100),
    (1301, b"F" * 100),  # Gap closure
]

for seq, payload in segments:
    packet = (
        IP(src=src_ip, dst=dst_ip) /
        TCP(
            sport=src_port,
            dport=dst_port,
            flags="PA",
            seq=seq,
            ack=ack
        ) /
        Raw(load=payload)
    )

    packets.append(packet)

# Write PCAP
wrpcap(str(output_file), packets)

print("TCP Gap Closure PCAP created successfully!")
print(f"File: {output_file}")
print(f"Total packets: {len(packets)}")
print(f"Data segments: {len(segments)}")
print("Expected out-of-order segments: 2")
print("Expected retransmissions: 0")
print("Expected new data bytes: 600")
print("Final expected contiguous sequence end: 1601")
