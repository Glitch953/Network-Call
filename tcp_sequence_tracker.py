import sys
from collections import defaultdict

from scapy.all import rdpcap, IP, IPv6, TCP

from packet_utils import get_tcp_payload, signed_sequence_difference


PCAP_FILE = "captures/tcp_gap_closure.pcap"


class TCPSequenceTracker:
    """
    Tracks which TCP sequence ranges were already seen in each direction
    and uses that to classify every data segment:

        NEW DATA                 never seen before
        FULL RETRANSMISSION      every byte was already seen
        PARTIAL RETRANSMISSION   some bytes were already seen
        OUT-OF-ORDER             arrived after a gap (reported separately)

    Sequence numbers are stored relative to the first segment seen in each
    direction. The conversion also copes with 32-bit sequence wrap-around.
    """

    def __init__(self, verbose=True):
        # verbose=True prints every packet (useful for debugging a capture)
        self.verbose = verbose

        # Received sequence ranges for each TCP direction
        self.streams = {}

        # Statistics for each bidirectional connection
        self.connection_stats = defaultdict(self.create_stats)

        # Every retransmission / out-of-order event, for the final report
        self.events = []

        # Global statistics
        self.total_segments = 0
        self.new_segments = 0
        self.full_retransmissions = 0
        self.partial_retransmissions = 0
        self.out_of_order_segments = 0
        self.retransmitted_bytes = 0
        self.new_bytes = 0

    @staticmethod
    def create_stats():
        return {
            "total_segments": 0,
            "new_segments": 0,
            "full_retransmissions": 0,
            "partial_retransmissions": 0,
            "out_of_order_segments": 0,
            "retransmitted_bytes": 0,
            "new_bytes": 0,
        }

    def log(self, message):
        if self.verbose:
            print(message)

    def get_connection(self, packet):
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

        elif IPv6 in packet:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        else:
            return None

        tcp = packet[TCP]

        source = (src_ip, tcp.sport)
        destination = (dst_ip, tcp.dport)

        connection = tuple(sorted([source, destination]))
        direction = (src_ip, tcp.sport, dst_ip, tcp.dport)

        return connection, direction

    @staticmethod
    def calculate_overlap(start, end, existing_ranges):
        overlap = 0

        for range_start, range_end in existing_ranges:
            overlap_start = max(start, range_start)
            overlap_end = min(end, range_end)

            if overlap_start < overlap_end:
                overlap += overlap_end - overlap_start

        return overlap

    @staticmethod
    def merge_range(start, end, existing_ranges):
        merged = []
        inserted = False

        for range_start, range_end in existing_ranges:

            if range_end < start:
                merged.append((range_start, range_end))

            elif end < range_start:
                if not inserted:
                    merged.append((start, end))
                    inserted = True

                merged.append((range_start, range_end))

            else:
                start = min(start, range_start)
                end = max(end, range_end)

        if not inserted:
            merged.append((start, end))

        return merged

    @staticmethod
    def update_contiguous_end(stream):
        """
        Find the end of the continuously received data,
        starting from the first observed payload byte (offset 0).
        """

        contiguous_end = 0

        for range_start, range_end in stream["ranges"]:

            if range_start <= contiguous_end:
                if range_end > contiguous_end:
                    contiguous_end = range_end

            else:
                break

        stream["contiguous_end"] = contiguous_end

    @staticmethod
    def to_relative_offset(stream, sequence):
        """
        Convert an absolute TCP sequence number into a byte offset from the
        first segment of the stream, unwrapping 32-bit overflow relative to
        the current contiguous frontier.
        """

        frontier = stream["contiguous_end"]

        delta = signed_sequence_difference(
            sequence,
            stream["base_seq"] + frontier
        )

        return frontier + delta

    def process_packet(self, packet, packet_number, payload=None):
        if TCP not in packet:
            return

        tcp = packet[TCP]

        # Ignore packets without TCP payload
        if payload is None:
            payload = get_tcp_payload(packet)

        if not payload:
            return

        connection_info = self.get_connection(packet)

        if connection_info is None:
            return

        connection, direction = connection_info

        sequence = int(tcp.seq)
        payload_length = len(payload)

        stream_key = (connection, direction)

        if stream_key not in self.streams:
            self.streams[stream_key] = {
                "base_seq": sequence,
                "contiguous_end": 0,
                "ranges": [],
            }

        stream = self.streams[stream_key]
        stats = self.connection_stats[connection]

        start = self.to_relative_offset(stream, sequence)
        end = start + payload_length

        # Determine whether this segment arrived beyond a gap
        is_out_of_order = start > stream["contiguous_end"]

        # Calculate how many bytes overlap previously observed data
        overlap = self.calculate_overlap(
            start,
            end,
            stream["ranges"]
        )

        new_bytes = payload_length - overlap

        self.total_segments += 1
        stats["total_segments"] += 1

        self.log(f"\n[PACKET {packet_number}]")

        self.log(f"SEQ: {sequence}")
        self.log(f"Payload Length: {payload_length}")
        self.log(f"Previously Received Bytes: {overlap}")
        self.log(f"New Bytes: {new_bytes}")

        # Classify retransmission
        if overlap == 0:
            classification = "NEW DATA"

            self.new_segments += 1
            stats["new_segments"] += 1

        elif overlap == payload_length:
            classification = "FULL RETRANSMISSION"

            self.full_retransmissions += 1
            stats["full_retransmissions"] += 1

        else:
            classification = "PARTIAL RETRANSMISSION"

            self.partial_retransmissions += 1
            stats["partial_retransmissions"] += 1

        self.retransmitted_bytes += overlap
        self.new_bytes += new_bytes

        stats["retransmitted_bytes"] += overlap
        stats["new_bytes"] += new_bytes

        self.log(f"Classification: {classification}")

        if classification != "NEW DATA":
            self.events.append({
                "packet": packet_number,
                "type": classification,
                "connection": connection,
                "direction": direction,
                "seq": sequence,
                "length": payload_length,
                "retransmitted_bytes": overlap,
            })

        # Detect out-of-order arrival independently
        if is_out_of_order:
            self.out_of_order_segments += 1
            stats["out_of_order_segments"] += 1

            expected_sequence = (
                stream["base_seq"] + stream["contiguous_end"]
            ) & 0xFFFFFFFF

            self.log(
                "[OUT-OF-ORDER] "
                f"Expected SEQ: {expected_sequence}, "
                f"Received SEQ: {sequence}"
            )

            self.events.append({
                "packet": packet_number,
                "type": "OUT-OF-ORDER",
                "connection": connection,
                "direction": direction,
                "seq": sequence,
                "length": payload_length,
                "expected_seq": expected_sequence,
            })

        # Merge this segment into the received sequence ranges
        stream["ranges"] = self.merge_range(
            start,
            end,
            stream["ranges"]
        )

        # Recalculate the contiguous sequence frontier
        self.update_contiguous_end(stream)

        self.log(
            f"Contiguous Sequence End (relative): "
            f"{stream['contiguous_end']}"
        )

    def summary(self):
        """Return the statistics as a plain dictionary."""

        return {
            "total_segments": self.total_segments,
            "new_segments": self.new_segments,
            "full_retransmissions": self.full_retransmissions,
            "partial_retransmissions": self.partial_retransmissions,
            "out_of_order_segments": self.out_of_order_segments,
            "retransmitted_bytes": self.retransmitted_bytes,
            "new_bytes": self.new_bytes,
            "per_connection": {
                connection: dict(stats)
                for connection, stats in self.connection_stats.items()
            },
        }

    def print_report(self):
        print("\n========== TCP SEQUENCE TRACKER REPORT ==========")

        print(f"Total Data Segments: {self.total_segments}")
        print(f"New Segments: {self.new_segments}")

        print(
            f"Full Retransmissions: "
            f"{self.full_retransmissions}"
        )

        print(
            f"Partial Retransmissions: "
            f"{self.partial_retransmissions}"
        )

        print(
            f"Out-of-Order Segments: "
            f"{self.out_of_order_segments}"
        )

        print(
            f"Retransmitted Bytes: "
            f"{self.retransmitted_bytes}"
        )

        print(f"New Bytes: {self.new_bytes}")

        print("\n========== CONNECTION DETAILS ==========")

        for connection, stats in self.connection_stats.items():
            print(f"\nConnection: {connection}")

            for name, value in stats.items():
                print(f"{name}: {value}")


def main():
    pcap_file = sys.argv[1] if len(sys.argv) > 1 else PCAP_FILE

    print("Loading PCAP file...")

    try:
        packets = rdpcap(pcap_file)

    except FileNotFoundError:
        print(f"File not found: {pcap_file}")
        return

    print(f"Packets loaded: {len(packets)}")

    tracker = TCPSequenceTracker(verbose=True)

    for packet_number, packet in enumerate(packets, start=1):
        tracker.process_packet(packet, packet_number)

    tracker.print_report()


if __name__ == "__main__":
    main()
