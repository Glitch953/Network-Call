
from scapy.all import IP, TCP

from analyzer import analyze_packets


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80


def packet(src, dst, sport, dport, flags, seq, ack=0):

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


def create_connection(client_seq, server_seq):

    return [

        packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "S", client_seq
        ),

        packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "SA", server_seq, client_seq + 1
        ),

        packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "A", client_seq + 1, server_seq + 1
        ),

        packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "FA", client_seq + 1, server_seq + 1
        ),

        packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "A", server_seq + 1, client_seq + 2
        ),

        packet(
            SERVER_IP, CLIENT_IP,
            SERVER_PORT, CLIENT_PORT,
            "FA", server_seq + 1, client_seq + 2
        ),

        packet(
            CLIENT_IP, SERVER_IP,
            CLIENT_PORT, SERVER_PORT,
            "A", client_seq + 2, server_seq + 2
        )

    ]


def test_tcp_connection_reuse():

    packets = []

    packets.extend(create_connection(1000, 5000))

    packets.extend(create_connection(2000, 8000))

    result = analyze_packets(packets)

    connections = result["tcp_connections"]

    print("\nTCP Connection Reuse Results")
    print("============================")

    print("Total TCP connections:", len(connections))

    for index, connection in enumerate(
        connections.values(),
        start=1
    ):

        print(f"\nConnection {index}")

        print("Packets:", connection["packets"])

        print("Bytes:", connection["bytes"])

        print("States:", connection["states"])

        print("Termination:", connection["termination"])

    assert len(connections) == 2

    connection_list = list(connections.values())

    assert connection_list[0]["packets"] == 7

    assert connection_list[1]["packets"] == 7

    assert connection_list[0]["termination"] == "FIN"

    assert connection_list[1]["termination"] == "FIN"

    print("\nTCP Connection Reuse test passed!")


if __name__ == "__main__":

    test_tcp_connection_reuse()
