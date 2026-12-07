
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


def get_connection(packets):

    result = analyze_packets(packets)

    return next(iter(result["tcp_connections"].values()))


# ==========================================
# TEST 1: DUPLICATE FIN
# ==========================================

def test_duplicate_fin():

    packets = create_handshake()

    fin = (
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="FA", seq=1001, ack=5001)
    )

    packets.append(fin)
    packets.append(fin.copy())

    connection = get_connection(packets)

    assert connection["states"]["client"] == "FIN_WAIT_1"
    assert connection["states"]["server"] == "CLOSE_WAIT"

    assert connection["fin_sequence_numbers"]["client"] == 1002

    print("Duplicate FIN test passed!")


# ==========================================
# TEST 2: INVALID ACK
# ==========================================

def test_invalid_ack():

    packets = create_handshake()

    # Client sends FIN.
    packets.append(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="FA", seq=1001, ack=5001)
    )

    # Server sends an ACK that does not acknowledge FIN.
    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="A", seq=5001, ack=1001)
    )

    connection = get_connection(packets)

    assert connection["states"]["client"] == "FIN_WAIT_1"
    assert connection["states"]["server"] == "CLOSE_WAIT"

    assert connection["fin_acknowledged"]["client"] is False

    print("Invalid ACK test passed!")


# ==========================================
# TEST 3: VALID ACK AFTER INVALID ACK
# ==========================================

def test_valid_ack_after_invalid_ack():

    packets = create_handshake()

    packets.append(
        IP(src=CLIENT_IP, dst=SERVER_IP) /
        TCP(sport=CLIENT_PORT, dport=SERVER_PORT,
            flags="FA", seq=1001, ack=5001)
    )

    # Invalid ACK.
    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="A", seq=5001, ack=1001)
    )

    # Correct ACK.
    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="A", seq=5001, ack=1002)
    )

    connection = get_connection(packets)

    assert connection["states"]["client"] == "FIN_WAIT_2"
    assert connection["states"]["server"] == "CLOSE_WAIT"

    assert connection["fin_acknowledged"]["client"] is True

    print("Valid ACK after invalid ACK test passed!")


# ==========================================
# TEST 4: UNEXPECTED ACK
# ==========================================

def test_unexpected_ack():

    packets = create_handshake()

    packets.append(
        IP(src=SERVER_IP, dst=CLIENT_IP) /
        TCP(sport=SERVER_PORT, dport=CLIENT_PORT,
            flags="A", seq=9999, ack=999999)
    )

    connection = get_connection(packets)

    assert connection["states"]["client"] == "ESTABLISHED"
    assert connection["states"]["server"] == "ESTABLISHED"

    assert connection["termination"] is None

    print("Unexpected ACK test passed!")


# ==========================================
# RUN TESTS
# ==========================================

if __name__ == "__main__":

    test_duplicate_fin()

    test_invalid_ack()

    test_valid_ack_after_invalid_ack()

    test_unexpected_ack()

    print("\nAll TCP edge case tests passed!")
