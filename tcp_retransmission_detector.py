
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, Raw

# ==========================================
# Network-Call - TCP Retransmission Detector
# ==========================================

PCAP_FILE = "captures/tcp_partial_retransmission.pcap"

print("=" * 65)
print("       Network-Call - TCP Retransmission Detector")
print("=" * 65)

try:
    packets = rdpcap(PCAP_FILE)
    print(f"\nPackets loaded: {len(packets)}")
except Exception as error:
    print(f"Error reading PCAP: {error}")
    raise SystemExit(1)


# ==========================================
# Connection Helpers
# ==========================================

def get_connection_key(ip, tcp):
    endpoint1 = (ip.src, tcp.sport)
    endpoint2 = (ip.dst, tcp.dport)

    return tuple(sorted((endpoint1, endpoint2)))


def get_direction(ip, tcp):
    return (ip.src, tcp.sport)


# ==========================================
# Connection Storage
# ==========================================

connections = {}


def create_connection():
    return {
        "ack_state": {},
        "directions": {},
        "duplicate_ack_total": 0,
        "out_of_order": 0,
        "retransmissions": [],
        "fast_retransmits": []
    }


# ==========================================
# Main Analysis
# ==========================================

for packet_number, packet in enumerate(packets, start=1):

    if IP not in packet or TCP not in packet:
        continue

    ip = packet[IP]
    tcp = packet[TCP]

    connection_key = get_connection_key(ip, tcp)

    if connection_key not in connections:
        connections[connection_key] = create_connection()

    connection = connections[connection_key]

    direction = get_direction(ip, tcp)
    reverse_direction = (ip.dst, tcp.dport)

    seq = tcp.seq
    ack = tcp.ack

    flags = int(tcp.flags)

    payload = bytes(packet[Raw].load) if Raw in packet else b""
    payload_length = len(payload)

    # ======================================
    # 1. Duplicate ACK Detection
    # ======================================

    if flags & 0x10 and payload_length == 0:

        # Ignore SYN, FIN and RST packets
        if not (flags & (0x02 | 0x01 | 0x04)):

            if direction not in connection["ack_state"]:
                connection["ack_state"][direction] = {
                    "last_ack": ack,
                    "consecutive": 0,
                    "total": 0
                }

            else:
                ack_state = connection["ack_state"][direction]

                if ack == ack_state["last_ack"]:

                    ack_state["consecutive"] += 1
                    ack_state["total"] += 1

                    connection["duplicate_ack_total"] += 1

                    print(
                        f"[DUPLICATE ACK] Packet {packet_number}: "
                        f"ACK={ack}, "
                        f"Count={ack_state['consecutive']}"
                    )

                else:
                    ack_state["last_ack"] = ack
                    ack_state["consecutive"] = 0

    # ======================================
    # 2. Initialize Direction Tracking
    # ======================================

    direction_data = connection["directions"].setdefault(
        direction,
        {
            "expected_seq": None,
            "segments": {},
            "pending": {}
        }
    )

    # ======================================
    # 3. Process TCP Payload
    # ======================================

    if payload_length == 0:
        continue

    expected_seq = direction_data["expected_seq"]

    # ======================================
    # 4. Detect Previously Seen Segments
    # ======================================

    previous_payload = direction_data["segments"].get(seq)

    already_seen = (
        previous_payload is not None
        and previous_payload == payload
    )

    # ======================================
    # 5. Detect Fast Retransmit
    # ======================================

    reverse_ack_state = connection["ack_state"].get(
        reverse_direction
    )

    duplicate_count = 0

    if reverse_ack_state is not None:
        duplicate_count = reverse_ack_state["consecutive"]

    fast_retransmit = (
        duplicate_count >= 3
        and seq == reverse_ack_state["last_ack"]
        and payload_length > 0
    ) if reverse_ack_state is not None else False

    # ======================================
    # 6. Detect Retransmissions
    # ======================================

    if already_seen or fast_retransmit:

        retransmission = {
            "packet": packet_number,
            "seq": seq,
            "length": payload_length
        }

        connection["retransmissions"].append(retransmission)

        print(
            f"[RETRANSMISSION] Packet {packet_number}: "
            f"SEQ={seq}, Length={payload_length}"
        )

        if fast_retransmit:

            connection["fast_retransmits"].append(retransmission)

            print(
                f"[FAST RETRANSMIT] Packet {packet_number}: "
                f"SEQ={seq}, "
                f"Duplicate ACKs={duplicate_count}"
            )

    # ======================================
    # 7. Detect Out-of-Order Segments
    # ======================================

    if expected_seq is None:

        direction_data["expected_seq"] = seq + payload_length

        direction_data["segments"][seq] = payload

        continue

    if seq > expected_seq and not already_seen:

        connection["out_of_order"] += 1

        print(
            f"[OUT-OF-ORDER] Packet {packet_number}: "
            f"SEQ={seq}, Expected={expected_seq}"
        )

        direction_data["pending"][seq] = payload

    # ======================================
    # 8. Update Expected Sequence Number
    # ======================================

    if not already_seen:

        direction_data["segments"][seq] = payload

        if seq <= expected_seq:

            direction_data["expected_seq"] = max(
                expected_seq,
                seq + payload_length
            )

            # Consume buffered segments when the gap is filled
            while (
                direction_data["expected_seq"]
                in direction_data["pending"]
            ):

                next_seq = direction_data["expected_seq"]

                next_payload = direction_data["pending"].pop(next_seq)

                direction_data["expected_seq"] += len(next_payload)


# ==========================================
# Final Report
# ==========================================

print("\n" + "=" * 65)
print("       TCP RETRANSMISSION ANALYSIS REPORT")
print("=" * 65)

for number, connection in enumerate(connections.values(), start=1):

    print(f"\n---------- Connection {number} ----------")

    print(
        f"Duplicate ACKs: "
        f"{connection['duplicate_ack_total']}"
    )

    print(
        f"Out-of-Order Segments: "
        f"{connection['out_of_order']}"
    )

    print(
        f"Retransmissions: "
        f"{len(connection['retransmissions'])}"
    )

    print(
        f"Fast Retransmits: "
        f"{len(connection['fast_retransmits'])}"
    )

    if connection["retransmissions"]:

        print("\nRetransmitted Segments:")

        for item in connection["retransmissions"]:

            print(
                f"  Packet: {item['packet']}, "
                f"SEQ: {item['seq']}, "
                f"Length: {item['length']}"
            )

    if connection["fast_retransmits"]:

        print("\nFast Retransmit Details:")

        for item in connection["fast_retransmits"]:

            print(
                f"  Packet: {item['packet']}, "
                f"SEQ: {item['seq']}, "
                f"Length: {item['length']}"
            )

print("\n" + "=" * 65)
print("TCP Analysis Completed")
print("=" * 65)
