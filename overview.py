"""
Network-Call - Traffic Overview

Answers the first questions of an investigation at a glance:
  * Which IP addresses sent / received the most packets and bytes?
  * Which pairs of endpoints talked to each other (conversations)?
  * Which services (ports) were used?

TrafficCounter is fed while the capture is analyzed. Everything else here
works on its summary, so it can be tested without Scapy.
"""

from collections import defaultdict


_DOCUMENTATION = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                  "2001:db8::/32")


def classify_ip(ip):
    """private / public / loopback / link-local / multicast / broadcast /
    documentation / reserved. (Python calls documentation ranges 'private',
    which would mislead an investigator.)"""

    import ipaddress

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"

    if str(address) == "255.255.255.255":
        return "broadcast"

    if address.is_loopback:
        return "loopback"

    if address.is_multicast:
        return "multicast"

    if address.is_link_local:
        return "link-local"

    if any(address in ipaddress.ip_network(net) for net in _DOCUMENTATION
           if address.version == ipaddress.ip_network(net).version):
        return "documentation"

    if address.is_unspecified or address.is_reserved:
        return "reserved"

    if address.is_private:
        return "private"

    return "public" if address.is_global else "reserved"


class TrafficCounter:

    def __init__(self):

        self.hosts = defaultdict(lambda: {
            "packets_sent": 0, "packets_received": 0,
            "bytes_sent": 0, "bytes_received": 0,
            "first_seen": None, "last_seen": None,
        })

        self.conversations = {}
        self.ports = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self.non_ip_packets = 0

        # (protocol, server_ip, server_port) seen as the target of a TCP SYN:
        # the only certain way to know which side is the server.
        self._known_services = set()

    # ---- feeding -------------------------------------------------

    def add_record(self, src, dst, protocol, size, timestamp=None,
                   sport=None, dport=None, packet_number=None, tcp_flags=None):

        sender = self.hosts[src]
        receiver = self.hosts[dst]

        sender["packets_sent"] += 1
        sender["bytes_sent"] += size
        receiver["packets_received"] += 1
        receiver["bytes_received"] += size

        for host in (sender, receiver):
            if timestamp is not None:
                if host["first_seen"] is None or timestamp < host["first_seen"]:
                    host["first_seen"] = timestamp
                if host["last_seen"] is None or timestamp > host["last_seen"]:
                    host["last_seen"] = timestamp

        # A conversation is the same pair of IPs + protocol in both directions.
        a, b = sorted((src, dst))
        key = (a, b, protocol)

        conversation = self.conversations.get(key)

        if conversation is None:
            conversation = self.conversations[key] = {
                "endpoint_a": a, "endpoint_b": b, "protocol": protocol,
                "packets": 0, "bytes": 0,
                "first_seen": timestamp, "last_seen": timestamp,
                "first_packet": packet_number, "last_packet": packet_number,
                "ports": set(),
            }

        conversation["packets"] += 1
        conversation["bytes"] += size
        conversation["last_packet"] = packet_number

        if timestamp is not None:
            if conversation["first_seen"] is None:
                conversation["first_seen"] = timestamp
            conversation["last_seen"] = timestamp

        if dport is not None and sport is not None:
            service = self._service_port(
                src, dst, protocol, sport, dport, tcp_flags)
            conversation["ports"].add(service)
            self.ports[(protocol, service)]["packets"] += 1
            self.ports[(protocol, service)]["bytes"] += size

    def _service_port(self, src, dst, protocol, sport, dport, tcp_flags):
        """
        Which of the two ports is the service?
          1. a SYN (without ACK) is sent TO the service: certain
          2. a side already known as a service from an earlier SYN
          3. otherwise the lower port (clients use high ephemeral ports)
        """

        if protocol == "TCP" and tcp_flags is not None:
            if tcp_flags & 0x02 and not tcp_flags & 0x10:
                self._known_services.add((protocol, dst, dport))
                return dport

        if (protocol, dst, dport) in self._known_services:
            return dport

        if (protocol, src, sport) in self._known_services:
            return sport

        return min(sport, dport)

    def add(self, packet, packet_number=None):
        """Count one Scapy packet. An odd packet must never stop the analysis."""

        try:
            self._add(packet, packet_number)
        except Exception:  # noqa: BLE001
            self.non_ip_packets += 1

    def _add(self, packet, packet_number):

        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            self.non_ip_packets += 1
            return

        sport = dport = tcp_flags = None

        if TCP in packet:
            protocol, sport, dport = "TCP", packet[TCP].sport, packet[TCP].dport
            tcp_flags = int(packet[TCP].flags)
        elif UDP in packet:
            protocol, sport, dport = "UDP", packet[UDP].sport, packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "OTHER"

        try:
            timestamp = float(packet.time)
        except (AttributeError, TypeError, ValueError):
            timestamp = None

        try:
            size = len(packet)
        except (TypeError, ValueError):
            size = 0

        self.add_record(src, dst, protocol, size, timestamp,
                        sport, dport, packet_number, tcp_flags)

    # ---- result --------------------------------------------------

    def summary(self):

        hosts = []

        for ip, h in self.hosts.items():
            hosts.append({
                "ip": ip,
                "packets_total": h["packets_sent"] + h["packets_received"],
                "bytes_total": h["bytes_sent"] + h["bytes_received"],
                "scope": classify_ip(ip),
                **h,
            })

        hosts.sort(key=lambda h: (-h["packets_total"], h["ip"]))

        conversations = []

        for c in self.conversations.values():
            conversations.append({**c, "ports": sorted(c["ports"])})

        conversations.sort(key=lambda c: (-c["packets"], c["endpoint_a"]))

        ports = [
            {"protocol": proto, "port": port, **counts}
            for (proto, port), counts in self.ports.items()
        ]
        ports.sort(key=lambda p: (-p["packets"], p["port"]))

        return {
            "hosts": hosts,
            "conversations": conversations,
            "ports": ports,
            "non_ip_packets": self.non_ip_packets,
        }


# ==========================================
# TEXT OUTPUT
# ==========================================

def _human_bytes(count):

    value = float(count)

    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def _duration(conversation):

    start, end = conversation.get("first_seen"), conversation.get("last_seen")

    if start is None or end is None:
        return "-"

    return f"{float(end) - float(start):.1f}s"


def render_overview(traffic, top=10):
    """Readable top talkers / conversations / services."""

    if not traffic or not traffic.get("hosts"):
        return "No IP traffic found.\n"

    total_packets = sum(h["packets_sent"] for h in traffic["hosts"])

    lines = [
        f"Hosts seen: {len(traffic['hosts'])}   "
        f"Conversations: {len(traffic['conversations'])}   "
        f"IP packets: {total_packets}",
        "",
        f"Top {min(top, len(traffic['hosts']))} IP addresses by packets "
        "(sent + received):",
        f"  {'IP':<40} {'Packets':>8} {'Sent':>8} {'Recv':>8} "
        f"{'Bytes':>10}  Scope",
    ]

    for h in traffic["hosts"][:top]:
        lines.append(
            f"  {h['ip']:<40} {h['packets_total']:>8} "
            f"{h['packets_sent']:>8} {h['packets_received']:>8} "
            f"{_human_bytes(h['bytes_total']):>10}  {h['scope']}"
        )

    lines += [
        "",
        f"Top {min(top, len(traffic['conversations']))} conversations:",
        f"  {'Endpoint A':<28} {'Endpoint B':<28} {'Proto':<5} "
        f"{'Packets':>8} {'Bytes':>10} {'Duration':>9}  Services",
    ]

    for c in traffic["conversations"][:top]:
        services = ", ".join(str(p) for p in c["ports"][:5]) or "-"
        lines.append(
            f"  {c['endpoint_a']:<28} {c['endpoint_b']:<28} "
            f"{c['protocol']:<5} {c['packets']:>8} "
            f"{_human_bytes(c['bytes']):>10} {_duration(c):>9}  {services}"
        )

    if traffic["ports"]:
        lines += ["", f"Top {min(top, len(traffic['ports']))} services:"]

        for p in traffic["ports"][:top]:
            lines.append(
                f"  {p['protocol']}/{p['port']:<6} "
                f"{p['packets']:>8} packets  {_human_bytes(p['bytes']):>10}"
            )

    if traffic.get("non_ip_packets"):
        lines += ["", f"Non-IP packets (ARP, etc.): {traffic['non_ip_packets']}"]

    return "\n".join(lines) + "\n"
