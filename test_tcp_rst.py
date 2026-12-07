
from scapy.all import IP, TCP

from analyzer import analyze_packets


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80


def create_handshake():

    return [

        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="S", seq=1000),

        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="SA", seq=5000, ack=1001),

        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="A", seq=1001, ack=5001)

    ]


def test_rst_from_client():

    packets = create_handshake()

    packets.append(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="RA", seq=1001, ack=5001)
    )

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "CLOSED"
    assert connection["states"]["server"] == "CLOSED"
    assert connection["termination"] == "RST"

    print("Client RST test passed!")


def test_rst_from_server():

    packets = create_handshake()

    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="RA", seq=5001, ack=1001)
    )

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "CLOSED"
    assert connection["states"]["server"] == "CLOSED"
    assert connection["termination"] == "RST"

    print("Server RST test passed!")


def test_rst_before_handshake():

    packets = [

        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="S", seq=1000),

        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="RA", seq=5000, ack=1001)

    ]

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "CLOSED"
    assert connection["states"]["server"] == "CLOSED"
    assert connection["termination"] == "RST"

    print("RST before handshake test passed!")


if __name__ == "__main__":

    test_rst_from_client()

    test_rst_from_server()

    test_rst_before_handshake()

    print("\nAll RST tests passed!")
