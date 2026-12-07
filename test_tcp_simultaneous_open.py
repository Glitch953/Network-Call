
from scapy.all import IP, TCP

from analyzer import analyze_packets


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80


def create_packet(src, dst, sport, dport, flags, seq, ack=0):

    return (
        IP(src=src, dst=dst) /
        TCP(
            sport=sport,
            dport=dport,
            flags=flags,
            seq=seq,
            ack=ack
        )
    )


def test_simultaneous_open():

    packets = [

        # 1. Client sends SYN
        create_packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "S", 1000
        ),

        # 2. Server also sends SYN
        create_packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "S", 5000
        ),

        # 3. Client sends SYN-ACK
        create_packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "SA", 1000, 5001
        ),

        # 4. Server sends SYN-ACK
        create_packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "SA", 5000, 1001
        ),

        # 5. Client sends ACK
        create_packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "A", 1001, 5001
        ),

        # 6. Server sends ACK
        create_packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "A", 5001, 1001
        )

    ]

    result = analyze_packets(packets)

    connections = result["tcp_connections"]

    print("\nTCP Simultaneous Open Results")
    print("=============================")

    print("Total TCP connections:", len(connections))

    for index, connection in enumerate(
        connections.values(),
        start=1
    ):

        print(f"\nConnection {index}")

        print("Packets:", connection["packets"])

        print("Bytes:", connection["bytes"])

        print("States:", connection["states"])

        print("Flags:", connection["flags"])

    assert len(connections) == 1, (
        "Expected one TCP connection."
    )

    connection = next(iter(connections.values()))

    assert connection["packets"] == 6

    assert connection["states"]["client"] == "ESTABLISHED"

    assert connection["states"]["server"] == "ESTABLISHED"

    print("\nTCP Simultaneous Open test passed!")


if __name__ == "__main__":

    test_simultaneous_open()
