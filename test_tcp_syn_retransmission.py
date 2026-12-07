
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


def test_syn_retransmission():

    packets = []

    # 1. Original SYN
    syn = create_packet(
        CLIENT_IP,
        SERVER_IP,
        CLIENT_PORT,
        SERVER_PORT,
        "S",
        1000
    )

    packets.append(syn)

    # 2. First SYN retransmission
    packets.append(syn.copy())

    # 3. Second SYN retransmission
    packets.append(syn.copy())

    # 4. Server SYN-ACK
    packets.append(
        create_packet(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            "SA",
            5000,
            1001
        )
    )

    # 5. Client final ACK
    packets.append(
        create_packet(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            "A",
            1001,
            5001
        )
    )

    result = analyze_packets(packets)

    connections = result["tcp_connections"]

    print("\nTCP SYN Retransmission Results")
    print("==============================")

    print("Total TCP connections:", len(connections))

    for index, connection in enumerate(
        connections.values(),
        start=1
    ):

        print(f"\nConnection {index}")

        print("Packets:", connection["packets"])

        print("Bytes:", connection["bytes"])

        print("States:", connection["states"])

        print("SYN count:", connection["flags"]["SYN"])

    # All packets must belong to one connection.
    assert len(connections) == 1

    connection = next(iter(connections.values()))

    assert connection["packets"] == 5

    assert connection["flags"]["SYN"] == 4

    assert connection["states"]["client"] == "ESTABLISHED"

    assert connection["states"]["server"] == "ESTABLISHED"

    print("\nSYN Retransmission test passed!")


if __name__ == "__main__":

    test_syn_retransmission()
