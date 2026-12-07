
from scapy.all import IP, TCP, Raw

from analyzer import analyze_packets


CLIENT_IP = "192.168.1.10"
SERVER_IP = "93.184.216.34"

CLIENT_PORT = 50000
SERVER_PORT = 80


def test_syn_only():

    packets = [

        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="S",
            seq=1000
        )

    ]

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "SYN_SENT"
    assert connection["states"]["server"] == "UNKNOWN"
    assert connection["termination"] is None

    print("SYN only test passed!")


def test_incomplete_handshake():

    packets = [

        # Client -> Server: SYN
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="S",
            seq=1000
        ),

        # Server -> Client: SYN-ACK
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            flags="SA",
            seq=5000,
            ack=1001
        )

    ]

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "SYN_SENT"
    assert connection["states"]["server"] == "SYN_RECEIVED"
    assert connection["termination"] is None

    print("Incomplete handshake test passed!")


def test_interrupted_established_connection():

    packets = [

        # Client -> Server: SYN
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="S",
            seq=1000
        ),

        # Server -> Client: SYN-ACK
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(
            sport=SERVER_PORT,
            dport=CLIENT_PORT,
            flags="SA",
            seq=5000,
            ack=1001
        ),

        # Client -> Server: ACK
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="A",
            seq=1001,
            ack=5001
        ),

        # Client -> Server: Data
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(
            sport=CLIENT_PORT,
            dport=SERVER_PORT,
            flags="PA",
            seq=1001,
            ack=5001
        ) /
        Raw(load=b"Hello Server")

    ]

    result = analyze_packets(packets)

    connection = next(iter(result["tcp_connections"].values()))

    assert connection["states"]["client"] == "ESTABLISHED"
    assert connection["states"]["server"] == "ESTABLISHED"
    assert connection["termination"] is None

    print("Interrupted established connection test passed!")


if __name__ == "__main__":

    test_syn_only()

    test_incomplete_handshake()

    test_interrupted_established_connection()

    print("\nAll incomplete connection tests passed!")