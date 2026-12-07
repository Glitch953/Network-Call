"""
Network-Call - Forensic Evidence System

Produces an evidence manifest next to the report:

* the SHA-256 / SHA-1 of the original capture file,
* every extracted artifact (DNS, HTTP, TLS, retransmissions, findings)
  with the packet numbers it came from,
* a hash of the manifest itself,

and can verify later that neither the capture nor the manifest changed.

Packet numbers start at 1 and are the same numbers Wireshark shows in its
"No." column for a classic pcap, so every item can be checked by hand.
"""

import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone

from version import __version__


MANIFEST_FORMAT = 1
_CHUNK = 1024 * 1024


def _json_safe(value):

    # Reuse the report exporter so both outputs treat odd types the same way.
    from report import _json_safe as safe

    return safe(value)


def hash_file(path):
    """Return {"sha256": ..., "sha1": ..., "size": ...} for a file."""

    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    size = 0

    with open(path, "rb") as handle:

        while True:
            chunk = handle.read(_CHUNK)

            if not chunk:
                break

            size += len(chunk)
            sha256.update(chunk)
            sha1.update(chunk)

    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "size": size,
    }


def _canonical(data):

    return json.dumps(
        data, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def manifest_digest(manifest):
    """SHA-256 of the manifest, ignoring its own digest field."""

    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}

    return hashlib.sha256(_canonical(body)).hexdigest()


def _utc(timestamp):

    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def _scapy_version():

    try:
        import scapy

        return getattr(scapy, "VERSION", None) or scapy.__version__

    except Exception:  # noqa: BLE001 - version is informational only
        return None


# ==========================================
# EVIDENCE ITEMS
# ==========================================

def _collect_items(results, findings):

    items = []

    def add(kind, description, packets, timestamp=None, **extra):

        packet_list = sorted({p for p in packets if p is not None})

        items.append({
            "type": kind,
            "description": description,
            "packets": packet_list,
            "timestamp": timestamp,
            **extra,
        })

    for c in results.get("tcp_connections", {}).values():

        e = c["endpoints"]

        add(
            "tcp_connection",
            f"TCP {e['client_ip']}:{e['client_port']} -> "
            f"{e['server_ip']}:{e['server_port']}"
            + (f" ({c['termination']})" if c.get("termination") else ""),
            [c.get("first_packet"), c.get("last_packet")],
            c.get("first_seen"),
        )

    for t in results.get("dns_transactions", {}).values():

        response = t.get("response")
        packets = [t.get("query_packet")]

        if response:
            packets.append(response.get("packet"))

        add(
            "dns_transaction",
            f"DNS {t['domain']}"
            + (" (no response)" if response is None else ""),
            packets, t.get("query_timestamp"),
            domain=t["domain"],
        )

    for r in results.get("http_requests", []):
        add(
            "http_request",
            f"{r['method']} {r.get('host') or r['destination_ip']}"
            f"{r['path']}",
            r.get("packet_numbers") or [r.get("packet_number")],
            r.get("timestamp"),
        )

    for r in results.get("http_responses", []):
        add(
            "http_response",
            f"HTTP {r.get('status_code')} {r.get('reason') or ''}".strip(),
            r.get("packet_numbers") or [r.get("packet_number")],
            r.get("timestamp"),
        )

    for h in results.get("tls_client_hellos", []):
        add(
            "tls_client_hello",
            f"TLS ClientHello SNI={h.get('sni')} ALPN={h.get('alpn')}",
            [h.get("packet_number")], h.get("timestamp"),
            sni=h.get("sni"),
        )

    for e in results.get("service_activity", {}).get("events", []):
        add(
            f"{e['protocol'].lower()}_{e['kind']}",
            f"{e['protocol']} {e['kind'].replace('_', ' ')}",
            [e.get("packet")], e.get("timestamp"),
        )

    for e in results.get("tcp_sequence_events", []):
        add(
            "tcp_sequence_event",
            f"TCP {e.get('type')} ({e.get('length')} bytes)",
            [e.get("packet")],
        )

    for f in findings:
        add(
            "finding",
            f"[{f['severity']}] {f['title']}",
            f.get("packets", []),
            why=f.get("why"),
        )

    for number, item in enumerate(items, start=1):
        item["id"] = f"E-{number:04d}"

    return items


# ==========================================
# PUBLIC API
# ==========================================

def build_manifest(results, findings, pcap_path, packet_count=None):
    """Build the evidence manifest (a plain dict) for one analysis."""

    stat = os.stat(pcap_path)
    digests = hash_file(pcap_path)

    items = _collect_items(_json_safe(results), _json_safe(findings))

    manifest = {
        "format_version": MANIFEST_FORMAT,
        "tool": {"name": "Network-Call", "version": __version__},
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "scapy": _scapy_version(),
        },
        "source": {
            "file_name": os.path.basename(pcap_path),
            "path_at_analysis": os.path.abspath(pcap_path),
            "size_bytes": digests["size"],
            "sha256": digests["sha256"],
            "sha1": digests["sha1"],
            "modified_utc": _utc(stat.st_mtime),
            "packet_count": packet_count,
        },
        "item_count": len(items),
        "items": items,
    }

    manifest["manifest_sha256"] = manifest_digest(manifest)

    return manifest


def save_manifest(manifest, output_path):
    """Write the manifest. Existing files are never overwritten."""

    directory = os.path.dirname(output_path)

    if directory:
        os.makedirs(directory, exist_ok=True)

    base, extension = os.path.splitext(output_path)
    final_path = output_path
    counter = 2

    while os.path.exists(final_path):
        final_path = f"{base}_{counter}{extension}"
        counter += 1

    with open(final_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)

    return final_path


def load_manifest(path):

    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def verify_manifest(manifest_path, pcap_path=None):
    """
    Check a saved manifest.

    Returns (ok, messages). ok is True only when the manifest was not
    edited AND the capture file still matches the recorded hash.
    """

    messages = []
    ok = True

    try:
        manifest = load_manifest(manifest_path)
    except (OSError, ValueError) as error:
        return False, [f"FAIL  cannot read manifest: {error}"]

    stored = manifest.get("manifest_sha256")

    if not stored:
        return False, ["FAIL  manifest has no integrity hash"]

    if manifest_digest(manifest) == stored:
        messages.append("OK    manifest has not been modified")
    else:
        ok = False
        messages.append(
            "FAIL  manifest content does not match its hash "
            "(it was edited after it was created)"
        )

    source = manifest.get("source", {})

    target = pcap_path or source.get("path_at_analysis")

    if not target or not os.path.isfile(target):
        ok = False
        messages.append(
            "FAIL  capture file not found; pass its path to verify it"
        )
        return ok, messages

    digests = hash_file(target)

    if digests["sha256"] == source.get("sha256"):
        messages.append(f"OK    capture SHA-256 matches ({digests['sha256']})")
    else:
        ok = False
        messages.append(
            "FAIL  capture SHA-256 differs from the recorded value\n"
            f"        recorded: {source.get('sha256')}\n"
            f"        current:  {digests['sha256']}"
        )

    if digests["size"] != source.get("size_bytes"):
        ok = False
        messages.append(
            f"FAIL  capture size differs ({digests['size']} bytes now, "
            f"{source.get('size_bytes')} recorded)"
        )

    return ok, messages
