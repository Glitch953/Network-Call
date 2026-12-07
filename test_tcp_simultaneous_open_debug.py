
from scapy.all import TCP
from analyzer import create_tcp_connection, update_tcp_state

connection = create_tcp_connection(
    "192.168.1.10",
    "192.168.1.20",
    50000,
    50001,
    1.0
)

packets = [
    ("Client SYN", 0x02, True),
    ("Server SYN", 0x02, False),
    ("Client SYN-ACK", 0x12, True),
    ("Server SYN-ACK", 0x12, False),
    ("Client ACK", 0x10, True),
    ("Server ACK", 0x10, False),
]

print("\nTCP Simultaneous Open Debug")
print("=" * 45)

for name, flags, is_client in packets:

    tcp = TCP(
        flags=flags,
        seq=1000,
        ack=1001
    )

    update_tcp_state(
        connection,
        tcp,
        is_client
    )

    print(f"\nAfter {name}:")
    print(connection["states"])

print("\n" + "=" * 45)
