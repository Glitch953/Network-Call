"""
Network-Call - Service Activity (FTP, SMTP, SMB)

Reads the payload of each TCP packet on the well-known ports of three
classic services and records what an investigator wants to know:

  FTP   logins (user name only), failed logins, uploaded/downloaded files
  SMTP  senders, recipients, cleartext AUTH, STARTTLS
  SMB   SMB1 usage, SMB2/3 tree connects (admin shares such as C$, ADMIN$)

Passwords are never stored: only the fact that one was sent.

Payloads are read packet by packet (not reassembled), which is enough for
these line-based commands and short SMB headers, but a command split across
two packets can be missed.
"""

import re
import struct

FTP_PORTS = {21}
SMTP_PORTS = {25, 587, 2525}
SMB_PORTS = {445, 139}

_ADDRESS = re.compile(r"<([^<>\s]*)>")

SMB2_COMMANDS = {
    0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT",
    4: "TREE_DISCONNECT", 5: "CREATE", 6: "CLOSE", 8: "READ", 9: "WRITE",
    11: "IOCTL", 14: "QUERY_DIRECTORY",
}

ADMIN_SHARES = ("\\ipc$", "\\admin$", "\\c$", "\\d$", "\\e$")


def _text(payload, limit=300):

    return payload[:limit].decode("latin-1", errors="replace")


def _lines(payload):

    return [
        line.strip() for line in _text(payload, 2000).splitlines()
        if line.strip()
    ]


class ServiceScanner:

    def __init__(self):

        self.events = []

    def _add(self, protocol, kind, packet, timestamp, client, server, **detail):

        self.events.append({
            "protocol": protocol,
            "kind": kind,
            "packet": packet,
            "timestamp": timestamp,
            "client": client,
            "server": server,
            "detail": detail,
        })

    # ---- feeding -------------------------------------------------

    def add_record(self, packet_number, timestamp, src, dst, sport, dport,
                   payload):

        if not payload:
            return

        if dport in FTP_PORTS:
            self._ftp_client(packet_number, timestamp, src, dst, payload)
        elif sport in FTP_PORTS:
            self._ftp_server(packet_number, timestamp, dst, src, payload)

        if dport in SMTP_PORTS:
            self._smtp_client(packet_number, timestamp, src, dst, payload)
        elif sport in SMTP_PORTS:
            self._smtp_server(packet_number, timestamp, dst, src, payload)

        if dport in SMB_PORTS:
            self._smb_request(packet_number, timestamp, src, dst, payload)

    def add(self, packet, packet_number=None):
        """Count one Scapy packet. An odd packet must never stop analysis."""

        try:
            self._add_packet(packet, packet_number)
        except Exception:  # noqa: BLE001
            pass

    def _add_packet(self, packet, packet_number):

        from scapy.layers.inet import IP, TCP
        from scapy.layers.inet6 import IPv6

        if TCP not in packet:
            return

        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            return

        payload = bytes(packet[TCP].payload)

        if not payload:
            return

        try:
            timestamp = float(packet.time)
        except (AttributeError, TypeError, ValueError):
            timestamp = None

        self.add_record(
            packet_number, timestamp, src, dst,
            packet[TCP].sport, packet[TCP].dport, payload,
        )

    # ---- FTP -----------------------------------------------------

    def _ftp_client(self, number, ts, client, server, payload):

        for line in _lines(payload):

            command, _, argument = line.partition(" ")
            command = command.upper()

            if command == "USER":
                self._add("FTP", "login_attempt", number, ts, client, server,
                          user=argument[:64])

            elif command == "PASS":
                # The password itself is deliberately not recorded.
                self._add("FTP", "password_sent", number, ts, client, server)

            elif command in ("STOR", "APPE"):
                self._add("FTP", "upload", number, ts, client, server,
                          file=argument[:200])

            elif command == "RETR":
                self._add("FTP", "download", number, ts, client, server,
                          file=argument[:200])

    def _ftp_server(self, number, ts, client, server, payload):

        for line in _lines(payload):

            code = line[:3]

            if code == "230":
                self._add("FTP", "login_ok", number, ts, client, server)
            elif code == "530":
                self._add("FTP", "login_failed", number, ts, client, server)

    # ---- SMTP ----------------------------------------------------

    def _smtp_client(self, number, ts, client, server, payload):

        for line in _lines(payload):

            upper = line.upper()
            match = _ADDRESS.search(line)
            address = match.group(1)[:200] if match else None

            if upper.startswith("MAIL FROM"):
                self._add("SMTP", "mail_from", number, ts, client, server,
                          address=address)

            elif upper.startswith("RCPT TO"):
                self._add("SMTP", "rcpt_to", number, ts, client, server,
                          address=address)

            elif upper.startswith("AUTH "):
                # Only the mechanism is kept (PLAIN / LOGIN), never the secret.
                self._add("SMTP", "auth", number, ts, client, server,
                          mechanism=upper.split()[1])

            elif upper.startswith("STARTTLS"):
                self._add("SMTP", "starttls", number, ts, client, server)

    def _smtp_server(self, number, ts, client, server, payload):

        for line in _lines(payload):

            if line.startswith("235"):
                self._add("SMTP", "auth_ok", number, ts, client, server)

    # ---- SMB -----------------------------------------------------

    def _smb_request(self, number, ts, client, server, payload):

        # Port 445 starts with a 4 byte NetBIOS session header.
        start = payload.find(b"\xffSMB")
        smb2 = payload.find(b"\xfeSMB")

        if 0 <= start <= 4:
            self._add("SMB", "smb1", number, ts, client, server)
            return

        if not 0 <= smb2 <= 4:
            return

        header = payload[smb2:]

        if len(header) < 16:
            return

        command = struct.unpack_from("<H", header, 12)[0]

        flags = struct.unpack_from("<I", header, 16)[0] if len(header) >= 20 else 0

        if flags & 1:        # server response
            return

        name = SMB2_COMMANDS.get(command, str(command))

        if name != "TREE_CONNECT":
            return

        path = self._smb2_tree_path(header)

        self._add("SMB", "tree_connect", number, ts, client, server,
                  command=name, share=path)

    @staticmethod
    def _smb2_tree_path(header):

        # SMB2 header is 64 bytes, then the TREE_CONNECT request body.
        if len(header) < 72:
            return None

        offset, length = struct.unpack_from("<HH", header, 68)

        end = offset + length

        if length == 0 or end > len(header):
            return None

        return header[offset:end].decode("utf-16-le", errors="replace")

    # ---- result --------------------------------------------------

    def summary(self):

        return {"events": list(self.events)}


def is_admin_share(path):

    return bool(path) and path.lower().endswith(ADMIN_SHARES)
