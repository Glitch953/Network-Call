"""
Small helpers shared by the Network-Call modules.
"""

from scapy.packet import Padding
from scapy.all import TCP


def get_tcp_payload(packet):
    """
    Return the real TCP payload of a packet as bytes.

    Ethernet frames shorter than 60 bytes are padded by the network card.
    Scapy keeps that padding inside tcp.payload, so a bare ACK can look like
    it carries a few zero bytes of data. This helper removes the padding so
    only genuine TCP data is returned.
    """

    tcp = packet[TCP]

    data = bytes(tcp.payload)

    padding = tcp.payload.getlayer(Padding)

    if padding is not None:
        data = data[:len(data) - len(padding.load)]

    return data


def signed_sequence_difference(value, reference):
    """
    Signed distance between two 32-bit TCP sequence numbers.

    Positive  -> value is after reference.
    Negative  -> value is before reference.
    Handles wrap-around at 2**32.
    """

    return (
        (int(value) - int(reference) + 0x80000000) & 0xFFFFFFFF
    ) - 0x80000000
