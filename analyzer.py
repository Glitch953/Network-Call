from overview import TrafficCounter
from services import ServiceScanner
from scapy.layers.tls.record import TLS
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.extensions import (
    TLS_Ext_ServerName,
    TLS_Ext_ALPN,
    TLS_Ext_SupportedVersion_CH,
)

from collections import Counter, defaultdict, deque

from scapy.all import (
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    DNSQR,
    DNSRR,
)

from http_analyzer import analyze_http_payload, analyze_http_response
from packet_utils import get_tcp_payload, signed_sequence_difference
from tcp_sequence_tracker import TCPSequenceTracker


tcp_flags = {
    "SYN": 0x02,
    "ACK": 0x10,
    "FIN": 0x01,
    "RST": 0x04,
    "PSH": 0x08,
    "URG": 0x20
}


# ==========================================
# DNS TYPE NAMES
# ==========================================

DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    29: "LOC",
    33: "SRV",
    35: "NAPTR",
    39: "DNAME",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY"
}


# ==========================================
# DNS RESPONSE CODE NAMES
# ==========================================

DNS_RESPONSE_CODES = {
    0: "ok",
    1: "formerr",
    2: "servfail",
    3: "nxdomain",
    4: "notimp",
    5: "refused",
    6: "yxdomain",
    7: "xrrset",
    8: "notauth",
    9: "notzone"
}


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def decode_value(value):

    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if isinstance(value, list):
        return [decode_value(item) for item in value]

    if isinstance(value, tuple):
        return tuple(decode_value(item) for item in value)

    return value


def get_dns_type_name(type_number):

    return DNS_TYPE_NAMES.get(type_number, str(type_number))


def first_dns_item(section):
    """
    Return the first record of a DNS section (qd, an, ...) or None.

    New Scapy versions store each section as a list, older versions as a
    single packet. An empty list (a DNS packet with no question) used to
    crash the whole analysis with an IndexError.
    """

    if section is None:
        return None

    if isinstance(section, (list, tuple)):
        return section[0] if len(section) > 0 else None

    return section


def get_domain(dns):

    question = first_dns_item(dns.qd)

    if question is None:
        return None

    return decode_value(question.qname).rstrip(".") + "."


def get_query_type(dns):

    question = first_dns_item(dns.qd)

    if question is None:
        return None

    return int(question.qtype)


def get_response_code(dns):

    code = int(dns.rcode)

    return DNS_RESPONSE_CODES.get(code, f"unknown_{code}")


def get_packet_endpoints(packet):

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return None

    if UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    elif TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    else:
        return None

    return src_ip, dst_ip, src_port, dst_port


# ==========================================
# TCP CONNECTION HELPERS
# ==========================================

def get_tcp_connection_key(packet):

    endpoints = get_packet_endpoints(packet)

    if endpoints is None:
        return None

    src_ip, dst_ip, src_port, dst_port = endpoints

    source = (src_ip, src_port)
    destination = (dst_ip, dst_port)

    return tuple(sorted((source, destination)))


def get_packet_timestamp(packet):

    try:
        return float(packet.time)

    except (AttributeError, TypeError, ValueError):
        return None


def get_packet_size(packet):

    try:
        return len(packet)

    except (TypeError, ValueError):
        return 0


def sequence_ge(first, second):

    difference = (int(first) - int(second)) & 0xFFFFFFFF

    return difference < 0x80000000


def get_fin_sequence_end(tcp, payload_size=None):

    if payload_size is None:
        payload_size = len(tcp.payload)

    return (
        int(tcp.seq) + payload_size + 1
    ) & 0xFFFFFFFF


# ==========================================
# HTTP STREAM REASSEMBLY
# ==========================================

def create_http_stream(
    syn_seq=None,
    connection_key=None,
    endpoints=None,
):
    """Create a per-direction TCP stream reassembly state for HTTP."""

    base_seq = ((int(syn_seq) + 1) & 0xFFFFFFFF) if syn_seq is not None else None
    src_ip, dst_ip, src_port, dst_port = endpoints or (None, None, None, None)

    return {
        "syn_known": syn_seq is not None,
        "base_seq": base_seq,
        "start_seq": base_seq,
        "next_seq": base_seq,
        "buffer_offset": 0,
        "buffer": bytearray(),
        "protocol": "pending",
        "tls_client_hello_extracted": False,
        "consumed_ranges": [],
        "pending": [],
        "segment_meta": [],
        "byte_provenance": [],
        "connection_key": connection_key,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
    }


def _merge_consumed_range(consumed_ranges, start, end):
    """Insert [start, end) into sorted disjoint consumed_ranges."""

    if start >= end:
        return consumed_ranges

    merged = []
    inserted = False

    for c_start, c_end in consumed_ranges:
        if c_end < start:
            merged.append((c_start, c_end))
        elif end < c_start:
            if not inserted:
                merged.append((start, end))
                inserted = True
            merged.append((c_start, c_end))
        else:
            start = min(start, c_start)
            end = max(end, c_end)

    if not inserted:
        merged.append((start, end))

    return merged


def _subtract_consumed_ranges(start, payload, consumed_ranges):
    """Return unconsumed (offset, bytes) slices of payload starting at start."""

    if not consumed_ranges:
        return [(start, payload)]

    end = start + len(payload)
    cursor = start
    slices = []

    for c_start, c_end in consumed_ranges:
        if c_end <= cursor:
            continue
        if c_start >= end:
            break
        if cursor < c_start:
            slices.append((cursor, payload[cursor - start:c_start - start]))
        cursor = max(cursor, c_end)
        if cursor >= end:
            break

    if cursor < end:
        slices.append((cursor, payload[cursor - start:]))

    return slices

def _subtract_ranges(start, payload, ranges):
    """Return payload slices that do not overlap any existing range."""

    if not payload:
        return []

    end = start + len(payload)
    cursor = start
    slices = []

    for r_start, r_end in sorted(ranges):
        if r_end <= cursor:
            continue

        if r_start >= end:
            break

        if cursor < r_start:
            slices.append((
                cursor,
                payload[cursor - start:r_start - start]
            ))

        cursor = max(cursor, r_end)

        if cursor >= end:
            break

    if cursor < end:
        slices.append((
            cursor,
            payload[cursor - start:]
        ))

    return slices

def _insert_pending_segment(pending, start, payload):
    """Merge (start, payload) into sorted disjoint pending segments without duplication."""

    if not payload:
        return pending

    end = start + len(payload)
    result = []
    inserted = False
    merged_start = start
    chunks = []
    cursor = start

    for p_start, p_data in pending:
        p_end = p_start + len(p_data)

        if p_end < start:
            result.append((p_start, p_data))
            continue

        if end < p_start:
            if not inserted:
                if cursor < end:
                    chunks.append(payload[cursor - start:])
                result.append((merged_start, b"".join(chunks)))
                inserted = True
            result.append((p_start, p_data))
            continue

        if p_start < merged_start:
            merged_start = p_start
            chunks.append(p_data)
            cursor = p_end
        else:
            if p_start > cursor:
                chunks.append(payload[cursor - start:p_start - start])
            chunks.append(p_data)
            cursor = max(cursor, p_end)

    if not inserted:
        if cursor < end:
            chunks.append(payload[cursor - start:])
        result.append((merged_start, b"".join(chunks)))

    return result


def _advance_stream_buffer(stream):
    """Pull contiguous pending segments into buffer and skip consumed gaps."""

    buffer = stream["buffer"]

    while True:
        if not buffer and stream["consumed_ranges"]:
            offset = stream["buffer_offset"]
            jumped = False
            remaining = []

            for c_start, c_end in stream["consumed_ranges"]:
                if c_end <= offset:
                    continue
                if c_start <= offset < c_end:
                    stream["buffer_offset"] = c_end
                    jumped = True
                    continue
                remaining.append((c_start, c_end))

            stream["consumed_ranges"] = remaining
            if jumped:
                continue

        frontier = stream["buffer_offset"] + len(buffer)

        next_consumed_start = None
        for c_start, _ in stream["consumed_ranges"]:
            if c_start >= frontier:
                next_consumed_start = c_start
                break

        if next_consumed_start is not None and frontier == next_consumed_start:
            break

        if not stream["pending"]:
            break

        p_start, p_data = stream["pending"][0]
        if p_start > frontier:
            break

        stream["pending"].pop(0)
        p_end = p_start + len(p_data)

        if p_end <= frontier:
            continue

        chunk = p_data[frontier - p_start:]

        if next_consumed_start is not None and frontier + len(chunk) > next_consumed_start:
            take = next_consumed_start - frontier
            buffer.extend(chunk[:take])
            stream["pending"].insert(0, (next_consumed_start, chunk[take:]))
            break

        buffer.extend(chunk)

    if stream["base_seq"] is not None:
        stream["start_seq"] = (stream["base_seq"] + stream["buffer_offset"]) & 0xFFFFFFFF
        stream["next_seq"] = (
            stream["base_seq"] + stream["buffer_offset"] + len(stream["buffer"])
        ) & 0xFFFFFFFF


def add_tcp_payload(stream, tcp, payload=None, packet_number=None, timestamp=None):
    """Reassemble TCP payload segments in sequence order, handling gaps, overlaps, and out-of-order arrival."""

    if payload is None:
        payload = bytes(tcp.payload)

    if not payload:
        return

    sequence = int(tcp.seq)

    if stream["base_seq"] is None:
        stream["base_seq"] = sequence
        stream["start_seq"] = sequence
        stream["next_seq"] = sequence

    frontier = stream["buffer_offset"] + len(stream["buffer"])
    frontier_seq = (stream["base_seq"] + frontier) & 0xFFFFFFFF
    start = frontier + signed_sequence_difference(sequence, frontier_seq)
    end = start + len(payload)

    if start < 0:
        if stream["syn_known"]:
            if end <= 0:
                return
            payload = payload[-start:]
            start = 0
            end = len(payload)
        else:
            # No SYN was observed, so this segment starts earlier than any seen so far: rebase.
            shift = -start
            stream["base_seq"] = sequence
            stream["consumed_ranges"] = [
                (c_start + shift, c_end + shift)
                for c_start, c_end in stream["consumed_ranges"]
            ]
            if stream["buffer_offset"] > 0:
                stream["consumed_ranges"] = _merge_consumed_range(
                    stream["consumed_ranges"],
                    shift,
                    shift + stream["buffer_offset"],
                )

            shifted_pending = [
                (p_start + shift, p_data)
                for p_start, p_data in stream["pending"]
            ]
            if stream["buffer"]:
                shifted_pending = _insert_pending_segment(
                    shifted_pending,
                    shift + stream["buffer_offset"],
                    bytes(stream["buffer"]),
                )
                stream["buffer"].clear()

            stream["pending"] = shifted_pending
            stream["buffer_offset"] = 0
            stream["segment_meta"] = [
                (m_start + shift, m_end + shift, m_pkt, m_ts)
                for m_start, m_end, m_pkt, m_ts in stream["segment_meta"]
            ]
            stream["byte_provenance"] = [
                (p_start + shift, p_end + shift, p_pkt, p_ts)
                for p_start, p_end, p_pkt, p_ts in stream["byte_provenance"]
            ]
            start = 0
            end = len(payload)

    if packet_number is not None or timestamp is not None:
        stream["segment_meta"].append((start, end, packet_number, timestamp))

    if start < stream["buffer_offset"]:
        if end <= stream["buffer_offset"]:
            return
        payload = payload[stream["buffer_offset"] - start:]
        start = stream["buffer_offset"]

    occupied_ranges = list(stream["consumed_ranges"])

    if stream["buffer"]:
        occupied_ranges.append((
            stream["buffer_offset"],
            stream["buffer_offset"] + len(stream["buffer"])
        ))

    for p_start, p_data in stream["pending"]:
        occupied_ranges.append((
            p_start,
            p_start + len(p_data)
        ))

    new_slices = _subtract_ranges(start, payload, occupied_ranges)

    for slice_start, slice_data in new_slices:
        if not slice_data:
            continue

        stream["byte_provenance"].append((
            slice_start,
            slice_start + len(slice_data),
            packet_number,
            timestamp
        ))

        stream["pending"] = _insert_pending_segment(
            stream["pending"],
            slice_start,
            slice_data
        )

    _advance_stream_buffer(stream)


# ==========================================
# HTTP CONTENT LENGTH
# ==========================================

def get_http_content_length(headers):

    for line in headers.split(b"\r\n")[1:]:

        if b":" not in line:
            continue

        name, value = line.split(b":", 1)

        if name.strip().lower() == b"content-length":

            try:
                return max(0, int(value.strip()))

            except ValueError:
                return 0

    return 0


# ==========================================
# EXTRACT COMPLETE HTTP REQUESTS
# ==========================================

HTTP_START_TOKENS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ",
    b"HEAD ", b"OPTIONS ", b"TRACE ", b"CONNECT ", b"HTTP/"
)

# A TCP stream that is not HTTP (TLS, SSH, ...) never contains a header
# terminator. Without a limit its buffer would grow forever.
MAX_HTTP_HEADER_BYTES = 65536

def detect_stream_protocol(buffer):
    """
    Identify HTTP or TLS from the beginning of a TCP stream buffer.
    Does not modify the buffer.
    """

    if not buffer:
        return "unknown"

    data = bytes(buffer)

    # Check HTTP signatures.
    for token in HTTP_START_TOKENS:

        if data.startswith(token):
            return "http"

        # HTTP may appear after unrelated leading bytes.
        if token in data:
            return "http"

        if len(data) < len(token) and token.startswith(data):
            return "pending"

    # TLS record header requires at least 5 bytes.
    tls_content_types = (20, 21, 22, 23)

    if data[0] in tls_content_types:

        if len(data) < 5:
            return "pending"

        major_version = data[1]
        minor_version = data[2]

        record_length = int.from_bytes(data[3:5], "big")

        valid_version = (
            major_version == 3 
            and minor_version <= 4
            )

        valid_record_length = (
            0 < record_length <= 18432
        )

        if valid_version and valid_record_length:
            # Validate the handshake type in TLS handshake records.
            if data[0] == 22:

                if len(data) < 6:
                    return "pending"
                valid_handshake_types = (
                    0, 1, 2, 4, 8,
                    11, 12, 13, 14, 15, 16,
                    20, 24, 254
                )

                if data[5] not in valid_handshake_types:
                    return "unknown"
            return "tls"

    return "unknown"

def extract_tls_client_hello(buffer):
    """
    Extract a complete TLS ClientHello from a reassembled TCP buffer.

    Does not modify or consume the original buffer.
    Returns the TLSClientHello object or None.
    """

    data = bytes(buffer)

    # A TLS record header requires 5 bytes
    if len(data) < 5:
        return None

    # ClientHello must be inside a handshake record.
    if data[0] != 22:
        return None

    # Validate TLS record version
    major_version = data[1]
    minor_version = data[2]

    if major_version != 3 or minor_version > 4:
        return None

    # Read TLS record length.
    record_lenght = int.from_bytes(data[3:5],"big")

    if not (0 < record_lenght <= 18432):
        return None

    # Wait until the complete TLS record is available.
    record_end = 5 + record_lenght

    if len(data) < record_end:
        return None

    try:
        tls_record = TLS(data[:record_end])

        messages = getattr(tls_record, "msg", None) or []

        for message in messages:
            if isinstance(message, TLSClientHello):
                return message
    except Exception:
        return None
    return None


def resync_http_buffer(buffer):
    """
    Synchronize the buffer with a valid HTTP message.

    Do not discard unknown leading bytes when no later HTTP token exists;
    they may be non-HTTP bytes before an HTTP message or an out-of-order
    segment waiting for its earlier part.
    """

    if not buffer:
        return

    head = bytes(buffer[:9])

    for token in HTTP_START_TOKENS:
        if head.startswith(token) or token.startswith(head):
            return

    positions = [
        buffer.find(token)
        for token in HTTP_START_TOKENS
    ]

    positions = [
        pos for pos in positions
        if pos > 0
    ]

    if positions:
        del buffer[:min(positions)]


def extract_http_requests(stream, finalize=False):
    """Extract complete HTTP requests from the contiguous stream buffer."""

    requests = []
    buffer = stream["buffer"]

    while True:
        if not buffer:
            break

        head = bytes(buffer[:9])
        starts_http = any(head.startswith(token) for token in HTTP_START_TOKENS)
        maybe_http_prefix = (
            not finalize
            and len(buffer) < 9
            and any(token.startswith(head) for token in HTTP_START_TOKENS)
        )

        if maybe_http_prefix:
            break

        if not starts_http:
            # Wait for a potentially earlier out-of-order segment if no SYN was
            # seen and nothing before buffer_offset has been consumed yet.
            might_have_earlier_segment = (
                not finalize
                and not stream["syn_known"]
                and stream["buffer_offset"] == 0
                and not stream["consumed_ranges"]
            )

            if might_have_earlier_segment:
                if len(buffer) > MAX_HTTP_HEADER_BYTES:
                    before_len = len(buffer)
                    resync_http_buffer(buffer)
                    removed = before_len - len(buffer)
                    if removed == 0:
                        removed = len(buffer)
                        del buffer[:]
                    stream["buffer_offset"] += removed
                    _advance_stream_buffer(stream)
                    continue
                break

            before_len = len(buffer)
            resync_http_buffer(buffer)
            removed = before_len - len(buffer)
            if removed > 0:
                stream["buffer_offset"] += removed
                _advance_stream_buffer(stream)
                continue

            if len(buffer) > MAX_HTTP_HEADER_BYTES:
                stream["buffer_offset"] += len(buffer)
                del buffer[:]
                _advance_stream_buffer(stream)
            break

        header_end = buffer.find(b"\r\n\r\n")

        # Headers are incomplete
        if header_end == -1:
            if len(buffer) > MAX_HTTP_HEADER_BYTES:
                stream["buffer_offset"] += len(buffer)
                del buffer[:]
                _advance_stream_buffer(stream)
            break

        headers = bytes(buffer[:header_end])
        content_length = get_http_content_length(headers)
        message_length = header_end + 4 + content_length

        # Wait for the complete body
        if len(buffer) < message_length:
            break

        msg_start = stream["buffer_offset"]
        msg_end = msg_start + message_length
        complete_message = bytes(buffer[:message_length])

        if complete_message.startswith(b"HTTP/"):
          result = analyze_http_response(complete_message)
          message_type = "response"
        else:
          result = analyze_http_payload(complete_message)
          message_type = "request"

        del buffer[:message_length]
        stream["buffer_offset"] += message_length
        _advance_stream_buffer(stream)

        if result is not None:
            result["_msg_start"] = msg_start
            result["_msg_end"] = msg_end
            result["_message_type"] = message_type
            requests.append(result)

    return requests


# ==========================================
# CREATE TCP CONNECTION
# ==========================================

# Ports that almost always belong to the server side of a connection.
# Used to guess who is the client when a capture starts in the middle of
# a connection and the handshake was never seen.
COMMON_SERVER_PORTS = {
    80, 443, 8000, 8080, 8081, 8443, 8888,
    3306, 5432, 6379, 27017, 3389, 5900
}


def looks_like_server_port(port):

    return port < 1024 or port in COMMON_SERVER_PORTS


def sender_is_probably_client(src_port, dst_port, flags):

    # A SYN-ACK is always sent by the server
    if (
        (flags & tcp_flags["SYN"])
        and (flags & tcp_flags["ACK"])
    ):
        return False

    src_is_server = looks_like_server_port(src_port)
    dst_is_server = looks_like_server_port(dst_port)

    if dst_is_server and not src_is_server:
        return True

    if src_is_server and not dst_is_server:
        return False

    # No clue: assume the first packet we saw came from the client
    return True


def create_tcp_connection(
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    timestamp,
    midstream=False
):

    # When the handshake was not captured we cannot know the real state,
    # so the connection is assumed to be already established.
    initial_state = "ESTABLISHED" if midstream else "SYN_SENT"

    return {

        "midstream": midstream,

        "states": {
            "client": initial_state,
            "server": initial_state if midstream else "UNKNOWN"
        },

        "endpoints": {
            "client_ip": src_ip,
            "client_port": src_port,
            "server_ip": dst_ip,
            "server_port": dst_port
        },

        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,

        "protocol": "TCP",

        "packets": 0,
        "bytes": 0,

        "first_seen": timestamp,
        "last_seen": timestamp,
        "duration": 0.0,

        "flags": {
            key: 0 for key in tcp_flags
        },

        "syn_sequence_numbers": {
            "client": None,
            "server": None
        },

        "syn_ack_sent": {
            "client": False,
            "server": False
        },

        "syn_acknowledged": {
            "client": False,
            "server": False
        },

        "simultaneous_open": False,

        "fin_sequence_numbers": {
            "client": None,
            "server": None
        },

        "fin_acknowledged": {
            "client": False,
            "server": False
        },

        "peer_fin_received": {
            "client": False,
            "server": False
        },

        "termination": None
    }


# ==========================================
# TCP STATE TRACKING
# ==========================================

def update_tcp_state(connection, tcp, is_client_packet, payload_size=None):

    flags = tcp.flags

    states = connection["states"]

    sender = "client" if is_client_packet else "server"

    receiver = "server" if is_client_packet else "client"

    has_syn = bool(flags & tcp_flags["SYN"])
    has_ack = bool(flags & tcp_flags["ACK"])
    has_fin = bool(flags & tcp_flags["FIN"])
    has_rst = bool(flags & tcp_flags["RST"])

    # --------------------------------------
    # RST
    # --------------------------------------

    if has_rst:

        states["client"] = "CLOSED"
        states["server"] = "CLOSED"

        connection["termination"] = "RST"

        return

    # ======================================
    # SYN PROCESSING
    # ======================================

    if has_syn:

        syn_sequence = int(tcp.seq)

        previous_syn = connection["syn_sequence_numbers"][sender]

        if previous_syn is None:

            connection["syn_sequence_numbers"][sender] = syn_sequence

        # ----------------------------------
        # Bare SYN
        # ----------------------------------

        if not has_ack:

            if (
                states[sender] in ("SYN_SENT", "SYN_RECEIVED")
                and states[receiver] == "SYN_SENT"
            ):

                connection["simultaneous_open"] = True

                states[sender] = "SYN_SENT"
                states[receiver] = "SYN_RECEIVED"

            elif states[sender] == "UNKNOWN":

                states[sender] = "SYN_SENT"

            return

        # ----------------------------------
        # SYN-ACK
        # ----------------------------------

        receiver_syn = connection["syn_sequence_numbers"][receiver]

        if receiver_syn is None:
            return

        expected_ack = (receiver_syn + 1) & 0xFFFFFFFF

        acknowledgment = int(tcp.ack)

        if acknowledgment != expected_ack:
            return

        connection["syn_ack_sent"][sender] = True

        connection["syn_acknowledged"][receiver] = True

        if connection["simultaneous_open"]:

            states[sender] = "SYN_RECEIVED"

            both_sent_syn_ack = all(
                connection["syn_ack_sent"].values()
            )

            both_syns_acknowledged = all(
                connection["syn_acknowledged"].values()
            )

            if both_sent_syn_ack and both_syns_acknowledged:

                states["client"] = "ESTABLISHED"
                states["server"] = "ESTABLISHED"

        else:

            states[sender] = "SYN_RECEIVED"

        return

    # ======================================
    # ACK PROCESSING
    # ======================================

    if has_ack:

        # ----------------------------------
        # Handshake ACK
        # ----------------------------------

        if states[sender] in ("SYN_SENT", "SYN_RECEIVED"):

            receiver_syn = connection["syn_sequence_numbers"][receiver]

            if receiver_syn is not None:

                expected_ack = (receiver_syn + 1) & 0xFFFFFFFF

                acknowledgment = int(tcp.ack)

                if acknowledgment == expected_ack:

                    connection["syn_acknowledged"][receiver] = True

                    if connection["simultaneous_open"]:

                        both_sent_syn_ack = all(
                            connection["syn_ack_sent"].values()
                        )

                        both_syns_acknowledged = all(
                            connection["syn_acknowledged"].values()
                        )

                        if both_sent_syn_ack and both_syns_acknowledged:

                            states["client"] = "ESTABLISHED"
                            states["server"] = "ESTABLISHED"

                    else:

                        if connection["syn_ack_sent"][receiver]:

                            states["client"] = "ESTABLISHED"
                            states["server"] = "ESTABLISHED"

        # ----------------------------------
        # FIN acknowledgment
        # ----------------------------------

        fin_end = connection["fin_sequence_numbers"][receiver]

        if fin_end is not None:

            acknowledgment = int(tcp.ack)

            if sequence_ge(acknowledgment, fin_end):

                connection["fin_acknowledged"][receiver] = True

                if states[receiver] == "FIN_WAIT_1":

                    if connection["peer_fin_received"][receiver]:

                        states[receiver] = "TIME_WAIT"

                    else:

                        states[receiver] = "FIN_WAIT_2"

                elif states[receiver] == "CLOSING":

                    states[receiver] = "TIME_WAIT"

                elif states[receiver] == "LAST_ACK":

                    states[receiver] = "CLOSED"

                    connection["termination"] = "FIN"

    # ======================================
    # FIN PROCESSING
    # ======================================

    if has_fin:

        if connection["fin_sequence_numbers"][sender] is not None:
            return

        connection["fin_sequence_numbers"][sender] = (
            get_fin_sequence_end(tcp, payload_size)
        )

        if states[sender] == "ESTABLISHED":

            states[sender] = "FIN_WAIT_1"

        elif states[sender] == "CLOSE_WAIT":

            states[sender] = "LAST_ACK"

        connection["peer_fin_received"][receiver] = True

        if states[receiver] == "ESTABLISHED":

            states[receiver] = "CLOSE_WAIT"

        elif states[receiver] == "FIN_WAIT_1":

            states[receiver] = "CLOSING"

        elif states[receiver] == "FIN_WAIT_2":

            states[receiver] = "TIME_WAIT"


# ==========================================
# DNS ANSWER EXTRACTION
# ==========================================

def extract_dns_answers(dns):

    answers = []

    if dns.an is None:
        return answers

    record = dns.an

    if isinstance(record, (list, tuple)):

        if len(record) == 0:
            return answers

        records = record

    else:

        records = [record]

    for first_record in records:

        record = first_record

        while isinstance(record, DNSRR):

            record_type = int(record.type)

            answer = {

                "domain": decode_value(record.rrname),

                "type": get_dns_type_name(record_type),

                "data": decode_value(record.rdata),

                "ttl": int(record.ttl)

            }

            answers.append(answer)

            record = record.payload

    return answers


# ==========================================
# MAIN ANALYZER
# ==========================================


def extract_tls_metadata(client_hello):
    metadata = {
        "sni": None,
        "alpn": []
    }

    if not isinstance(client_hello, TLSClientHello):
        return metadata

    extensions = client_hello.ext or []

    for extension in extensions:
        if isinstance(extension, TLS_Ext_ServerName):
            servernames = extension.servernames or []

            for servername in servernames:
                value = getattr(servername, "servername", servername)

                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")

                if isinstance(value, str) and value:
                    metadata["sni"] = value
                    break

        elif isinstance(extension, TLS_Ext_ALPN):
            protocols = extension.protocols or []

            for protocol in protocols:
                value = getattr(protocol, "protocol", protocol)

                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")

                if isinstance(value, str) and value:
                    metadata["alpn"].append(value)

    return metadata



def analyze_packets(packets):

    # --------------------------------------
    # Protocol Statistics
    # --------------------------------------

    protocol_stats = {

        "TCP": 0,
        "UDP": 0,
        "ICMP": 0,
        "Other": 0,
        "Total": 0

    }

    # --------------------------------------
    # DNS Statistics
    # --------------------------------------

    dns_queries = Counter()
    dns_query_types = Counter()
    dns_response_types = Counter()
    dns_response_code_stats = Counter()

    dns_answers = []

    dns_ip_mapping = defaultdict(set)

    dns_transactions = {}

    pending_transactions = defaultdict(deque)

    transaction_counters = Counter()

    total_dns_packets = 0
    dns_query_count = 0
    dns_response_count = 0
    unmatched_responses = 0

    # --------------------------------------
    # TCP Statistics
    # --------------------------------------

    tcp_connections = {}

    active_tcp_connections = {}

    tcp_connection_generations = Counter()

    tcp_total_bytes = 0
    tcp_packet_count = 0

    tcp_flag_counts = {

        "SYN": 0,
        "ACK": 0,
        "FIN": 0,
        "RST": 0,
        "PSH": 0,
        "URG": 0

    }

    # --------------------------------------
    # HTTP Statistics
    # --------------------------------------

    http_requests = []
    http_responses = []

    http_transactions = []

    http_method_counts = Counter()
    http_host_counts = Counter()

    http_request_count = 0
    http_response_count = 0

    # One stream per TCP connection and direction
    http_streams = {}
    tls_client_hellos = []
    tls_stream_count = 0

    # --------------------------------------
    # TCP Sequence Tracking (retransmissions)
    # --------------------------------------

    sequence_tracker = TCPSequenceTracker(verbose=False)

    
    def record_http_requests(
        stream,
        extracted_requests,
        packet_number=None,
        timestamp=None,
    ):
        nonlocal http_request_count, http_response_count

        for http_result in extracted_requests:
            msg_start = http_result.pop("_msg_start", None)
            msg_end = http_result.pop("_msg_end", None)
            message_type = http_result.pop("_message_type", "request")

            message_packet_number = packet_number
            message_timestamp = timestamp

            if (
                message_packet_number is None
                and msg_start is not None
                and msg_end is not None
            ):
                best_pkt = None
                best_ts = None

                for m_start, m_end, m_pkt, m_ts in stream["segment_meta"]:
                    if m_end > msg_start and m_start < msg_end:
                        if best_pkt is None or (
                            m_pkt is not None and m_pkt > best_pkt
                        ):
                            best_pkt = m_pkt
                            best_ts = m_ts

                message_packet_number = best_pkt
                message_timestamp = best_ts

            packet_numbers = sorted({
                p_pkt
                for p_start, p_end, p_pkt, p_ts in stream["byte_provenance"]
                if (
                    p_pkt is not None
                    and msg_start is not None
                    and msg_end is not None
                    and p_end > msg_start
                    and p_start < msg_end
                )
            })

            common_metadata = {
                "timestamp": message_timestamp,
                "packet_number": message_packet_number,
                "packet_numbers": packet_numbers,
                "source_ip": stream["source_ip"],
                "destination_ip": stream["destination_ip"],
                "source_port": stream["source_port"],
                "destination_port": stream["destination_port"],
                "connection_key": stream["connection_key"],
            }

            if message_type == "response":
                http_response_count += 1

                http_responses.append({
                    "version": http_result.get("version"),
                    "status_code": http_result.get("status_code"),
                    "reason": http_result.get("reason"),
                    "headers": http_result.get("headers"),
                    **common_metadata,
                })

                continue

            http_request_count += 1
            http_method_counts[http_result["method"]] += 1

            if http_result["host"]:
                http_host_counts[http_result["host"]] += 1

            http_requests.append({
                "method": http_result["method"],
                "path": http_result["path"],
                "version": http_result["version"],
                "host": http_result["host"],
                "user_agent": http_result.get("user_agent"),
                "content_length": http_result.get("content_length"),
                "body": http_result.get("body"),
                "body_length": http_result.get("body_length"),
                "authorization_scheme": http_result.get(
                    "authorization_scheme"
                ),
                **common_metadata,
            })


    # ======================================
    # PROCESS PACKETS
    # ======================================

    traffic_counter = TrafficCounter()
    service_scanner = ServiceScanner()

    for packet_number, packet in enumerate(packets, start=1):

        protocol_stats["Total"] += 1

        traffic_counter.add(packet, packet_number)
        service_scanner.add(packet, packet_number)

        # ----------------------------------
        # Protocol Detection
        # ----------------------------------

        if TCP in packet:

            protocol_stats["TCP"] += 1

        elif UDP in packet:

            protocol_stats["UDP"] += 1

        elif ICMP in packet:

            protocol_stats["ICMP"] += 1

        else:

            protocol_stats["Other"] += 1

        # ==================================
        # TCP CONNECTION ANALYSIS
        # ==================================

        if TCP in packet:

            flags = packet[TCP].flags

            # Real TCP payload (Ethernet padding removed)
            tcp_payload = get_tcp_payload(packet)

            sequence_tracker.process_packet(
                packet,
                packet_number,
                payload=tcp_payload
            )

            # ==================================
            # Update Global TCP Flags
            # ==================================

            for flag_name, flag_value in tcp_flags.items():
             if flags & flag_value:
              tcp_flag_counts[flag_name] += 1

            endpoints = get_packet_endpoints(packet)

            # ==================================
            # TCP CONNECTION TRACKING
            # ==================================

            if endpoints is not None:

                src_ip, dst_ip, src_port, dst_port = endpoints

                connection_key = get_tcp_connection_key(packet)

                if connection_key is not None:

                    timestamp = get_packet_timestamp(packet)

                    packet_size = get_packet_size(packet)

                    is_new_syn = (
                        (flags & tcp_flags["SYN"])
                        and not (flags & tcp_flags["ACK"])
                    )

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    existing_connection = (
                        tcp_connections.get(active_key)
                        if active_key is not None
                        else None
                    )

                    # ------------------------------
                    # Create a new connection
                    # ------------------------------

                    if (
                        is_new_syn
                        and (
                            existing_connection is None
                            or existing_connection["termination"] in ("FIN", "RST")
                        )
                    ):

                        tcp_connection_generations[connection_key] += 1

                        generation = tcp_connection_generations[connection_key]

                        unique_key = (
                            connection_key,
                            generation
                        )

                        tcp_connections[unique_key] = create_tcp_connection(
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            timestamp
                        )

                        active_tcp_connections[connection_key] = unique_key

                    # ------------------------------
                    # Capture started mid-connection
                    # ------------------------------

                    elif existing_connection is None:

                        tcp_connection_generations[connection_key] += 1

                        generation = tcp_connection_generations[connection_key]

                        unique_key = (
                            connection_key,
                            generation
                        )

                        if sender_is_probably_client(
                            src_port, dst_port, flags
                        ):
                            first_ip, first_port = src_ip, src_port
                            second_ip, second_port = dst_ip, dst_port
                        else:
                            first_ip, first_port = dst_ip, dst_port
                            second_ip, second_port = src_ip, src_port

                        tcp_connections[unique_key] = create_tcp_connection(
                            first_ip,
                            second_ip,
                            first_port,
                            second_port,
                            timestamp,
                            midstream=True
                        )

                        active_tcp_connections[connection_key] = unique_key

                    # ------------------------------
                    # Update active connection
                    # ------------------------------

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    if active_key is not None:

                        connection = tcp_connections[active_key]

                        # Packet numbers let the timeline and the evidence
                        # manifest point at the real packets.
                        if connection.get("first_packet") is None:
                            connection["first_packet"] = packet_number

                        connection["last_packet"] = packet_number

                        client_ip = connection["endpoints"]["client_ip"]

                        client_port = connection["endpoints"]["client_port"]

                        is_client_packet = (
                            src_ip == client_ip
                            and src_port == client_port
                        )

                        update_tcp_state(
                            connection,
                            packet[TCP],
                            is_client_packet,
                            len(tcp_payload)
                        )

                        # ------------------------------
                        # Update TCP Flags
                        # ------------------------------

                        for flag_name, flag_value in tcp_flags.items():

                            if flags & flag_value:

                                connection["flags"][flag_name] += 1

                        # ------------------------------
                        # Packet and Byte Counts
                        # ------------------------------

                        connection["packets"] += 1

                        connection["bytes"] += packet_size

                        tcp_packet_count += 1

                        tcp_total_bytes += packet_size

                        # ------------------------------
                        # Timestamps
                        # ------------------------------

                        if timestamp is not None:

                            if connection["first_seen"] is None:

                                connection["first_seen"] = timestamp

                            else:

                                connection["first_seen"] = min(
                                    connection["first_seen"],
                                    timestamp
                                )

                            if connection["last_seen"] is None:

                                connection["last_seen"] = timestamp

                            else:

                                connection["last_seen"] = max(
                                    connection["last_seen"],
                                    timestamp
                                )

                            connection["duration"] = (
                                connection["last_seen"]
                                - connection["first_seen"]
                            )

            # ==================================
            # HTTP PAYLOAD REASSEMBLY
            # ==================================

            if tcp_payload and endpoints is not None:

                src_ip, dst_ip, src_port, dst_port = endpoints

                connection_key = get_tcp_connection_key(packet)

                if connection_key is not None:

                    # Include connection generation to avoid mixing
                    # data from reused TCP connections.

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    if active_key is not None:

                        stream_key = (
                            active_key,
                            src_ip,
                            src_port
                        )

                        if stream_key not in http_streams:

                            connection = tcp_connections[active_key]

                            sender = (
                                "client"
                                if (
                                    src_ip == connection["endpoints"]["client_ip"]
                                    and src_port == connection["endpoints"]["client_port"]
                                )
                                else "server"
                            )

                            syn_seq = connection["syn_sequence_numbers"][sender]

                            http_streams[stream_key] = create_http_stream(
                                syn_seq=syn_seq,
                                connection_key=active_key,
                                endpoints=endpoints,
                            )

                        stream = http_streams[stream_key]

                        pkt_timestamp = get_packet_timestamp(packet)

                        # Reassemble TCP payload
                        add_tcp_payload(
                            stream,
                            packet[TCP],
                            tcp_payload,
                            packet_number=packet_number,
                            timestamp=pkt_timestamp,
                        )

                        # Detect stream protocol without modifying the buffer.
                        if stream["protocol"] in ("pending", "unknown"):
                            detected_protocol = detect_stream_protocol(
                                stream["buffer"]
                            )

                            if detected_protocol != "pending":
                                stream["protocol"] = detected_protocol

                                if detected_protocol == "tls":
                                    tls_stream_count += 1

                        
                        # Extract HTTP requests only from HTTP streams.
                        if stream["protocol"] == "http":
                            extracted_requests = extract_http_requests(
                                stream
                            )

                            record_http_requests(
                                stream,
                                extracted_requests,
                                packet_number=packet_number,
                                timestamp=pkt_timestamp,
                            )

                        # Extract TLS ClientHello metadata only once per stream.
                        if (
                            stream["protocol"] == "tls"
                            and not stream["tls_client_hello_extracted"]
                        ):
                            client_hello = extract_tls_client_hello(
                                stream["buffer"]
                            )

                            if client_hello is not None:
                                metadata = extract_tls_metadata(client_hello)

                                tls_client_hellos.append({
                                    "source_ip": stream["source_ip"],
                                    "destination_ip": stream["destination_ip"],
                                    "source_port": stream["source_port"],
                                    "destination_port": stream["destination_port"],
                                    "sni": metadata["sni"],
                                    "alpn": metadata["alpn"],
                                    "connection_key": stream["connection_key"],
                                    "timestamp": pkt_timestamp,
                                    "packet_number": packet_number,
                                })

                                stream["tls_client_hello_extracted"] = True


                                
                            
        # ==================================
        # DNS DETECTION
        # ==================================

        if DNS not in packet:
            continue

        dns = packet[DNS]

        total_dns_packets += 1

        endpoints = get_packet_endpoints(packet)

        if endpoints is None:
            continue

        src_ip, dst_ip, src_port, dst_port = endpoints

        domain = get_domain(dns)

        query_type = get_query_type(dns)

        if domain is None:
            continue

        # ==================================
        # DNS QUERY
        # ==================================

        if dns.qr == 0:

            dns_query_count += 1

            dns_queries[domain] += 1

            if query_type is not None:

                dns_query_types[
                    get_dns_type_name(query_type)
                ] += 1

            base_key = (

                int(dns.id),
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                domain,
                query_type

            )

            transaction_counters[base_key] += 1

            occurrence = transaction_counters[base_key]

            transaction_key = base_key + (occurrence,)

            dns_transactions[transaction_key] = {

                "transaction_id": int(dns.id),

                "domain": domain,

                "query_type": query_type,

                "client_ip": src_ip,

                "server_ip": dst_ip,

                "query_packet": packet_number,

                "query_timestamp": get_packet_timestamp(packet),

                "response": None

            }

            pending_transactions[base_key].append(
                transaction_key
            )

        # ==================================
        # DNS RESPONSE
        # ==================================

        elif dns.qr == 1:

            dns_response_count += 1

            response_code = int(dns.rcode)

            dns_response_code_stats[
                get_response_code(dns)
            ] += 1

            answers = extract_dns_answers(dns)

            for answer in answers:

                dns_answers.append(answer)

                answer_domain = answer["domain"].rstrip(".") + "."

                answer_type = answer["type"]

                answer_data = answer["data"]

                dns_response_types[answer_type] += 1

                if answer_type in ("A", "AAAA"):

                    dns_ip_mapping[answer_domain].add(
                        answer_data
                    )

            response_base_key = (

                int(dns.id),
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                domain,
                query_type

            )

            pending_queue = pending_transactions.get(
                response_base_key
            )

            if pending_queue:

                transaction_key = pending_queue.popleft()

                dns_transactions[transaction_key]["response"] = {

                    "transaction_id": int(dns.id),

                    "response_code": response_code,

                    "answers": answers,

                    "packet": packet_number,

                    "timestamp": get_packet_timestamp(packet)

                }

                if not pending_queue:

                    del pending_transactions[response_base_key]

            else:

                unmatched_responses += 1

    # Flush only HTTP streams.
    for stream in http_streams.values():
        if stream["protocol"] != "http":
            continue

        extracted_requests = extract_http_requests(
            stream,
            finalize=True
        )

        record_http_requests(
            stream,
            extracted_requests
        )
    

    # ======================================
    # HTTP REQUEST-RESPONSE CORRELATION
    # ======================================

    http_transactions = []
    pending_requests = {}

    # Build one FIFO queue per TCP connection.
    for request in http_requests:
            connection_key = request["connection_key"]

            pending_requests.setdefault(
                connection_key,
                []
            ).append({
                "request": request,
                "informational_responses": [],
            })

    # Match final responses with the oldest pending request.
    for response in http_responses:
            connection_key = response["connection_key"]

            request_queue = pending_requests.get(
                connection_key,
                []
            )

            status_code = response["status_code"]

            # Informational responses do not complete the request.
            if (
                status_code is not None
                and 100 <= status_code < 200
                and status_code != 101
            ):
                if request_queue:
                    request_queue[0]["informational_responses"].append(
                        response
                    )
                else:
                    http_transactions.append({
                        "request": None,
                        "response": response,
                        "informational_responses": [],
                        "connection_key": connection_key,
                        "status": "unmatched_response",
                    })

                continue

            if request_queue:
                pending = request_queue.pop(0)

                http_transactions.append({
                    "request": pending["request"],
                    "response": response,
                    "informational_responses": pending[
                        "informational_responses"
                    ],
                    "connection_key": connection_key,
                    "status": "matched",
                })

            else:
                http_transactions.append({
                    "request": None,
                    "response": response,
                    "informational_responses": [],
                    "connection_key": connection_key,
                    "status": "unmatched_response",
                })

    # Remaining requests did not receive a final response.
    for connection_key, request_queue in pending_requests.items():
            for pending in request_queue:
                http_transactions.append({
                    "request": pending["request"],
                    "response": None,
                    "informational_responses": pending[
                        "informational_responses"
                    ],
                    "connection_key": connection_key,
                    "status": "unmatched_request",
                })

    # ======================================
    # DNS TRANSACTION STATISTICS
    # ======================================

    total_transactions = len(dns_transactions)

    successful_transactions = 0
    failed_transactions = 0
    no_response_transactions = 0

    for transaction in dns_transactions.values():

        response = transaction["response"]

        if response is None:

            no_response_transactions += 1

        elif response["response_code"] == 0:

            successful_transactions += 1

        else:

            failed_transactions += 1

    dns_transaction_stats = {

        "total_transactions": total_transactions,

        "successful": successful_transactions,

        "failed": failed_transactions,

        "no_response": no_response_transactions,

        "unmatched_responses": unmatched_responses

    }

    # ======================================
    # TCP CONNECTION STATISTICS
    # ======================================

    tcp_connection_stats = {

        "total_connections": len(tcp_connections),

        "total_packets": tcp_packet_count,

        "total_bytes": tcp_total_bytes

    }

    # ======================================
    # HTTP STATISTICS
    # ======================================

    http_stats = {
    "total_requests": http_request_count,
    "total_responses": http_response_count,
    "method_counts": http_method_counts,
    "host_counts": http_host_counts,
    }

    # ======================================
    # TLS STATISTICS
    # ======================================

    tls_stats = {
        "total_tls_streams": tls_stream_count,
        "total_client_hellos": len(tls_client_hellos),
    }

    
    # ======================================
    # FINAL RESULTS
    # ======================================

    return {

        "protocol_stats": protocol_stats,

        "total_dns_packets": total_dns_packets,

        "dns_query_count": dns_query_count,

        "dns_response_count": dns_response_count,

        "dns_queries": dns_queries,

        "dns_query_types": dns_query_types,

        "dns_response_types": dns_response_types,

        "dns_response_code_stats": dns_response_code_stats,

        "dns_answers": dns_answers,

        "dns_ip_mapping": {

            domain: sorted(ips)

            for domain, ips in dns_ip_mapping.items()

        },

        "dns_transactions": dns_transactions,

        "dns_transaction_stats": dns_transaction_stats,

        "tcp_connections": tcp_connections,

        "tcp_connection_stats": tcp_connection_stats,

        "tcp_flag_counts": tcp_flag_counts,

        "tcp_sequence_stats": sequence_tracker.summary(),

        "tcp_sequence_events": sequence_tracker.events,

        "http_request_count": http_request_count,

        "http_requests": http_requests,

        "http_method_counts": http_method_counts,

        "http_host_counts": http_host_counts,

        "http_stats": http_stats,

        "tls_stats": tls_stats,

        "tls_client_hellos": tls_client_hellos,
        
        "http_response_count": http_response_count,
        
        "http_responses": http_responses,

        "http_transactions": http_transactions,

        "traffic_stats": traffic_counter.summary(),

        "service_activity": service_scanner.summary(),

    }
