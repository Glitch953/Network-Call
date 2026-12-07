"""
Network-Call - HTML report

One self-contained .html file (no scripts, no external resources) that can
be opened in any browser or attached to a case file.

Everything that comes from the capture (domains, URLs, user agents, ...) is
attacker-controlled, so every value is HTML-escaped, and the page carries a
Content-Security-Policy that forbids scripts and network access.
"""

import os
import time
from html import escape

from timeline import build_timeline, format_time
from version import __version__

_SEVERITY_ORDER = ("HIGH", "MEDIUM", "LOW", "INFO")

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2430;--muted:#5d6878;--line:#dde1e8;
--high:#c62828;--medium:#e07b00;--low:#2a6fd6;--info:#6b7685;--accent:#0b6e6e}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;
--text:#e6eaf0;--muted:#9aa5b5;--line:#2a323e;--accent:#4cc2c2}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:28px 32px;border-bottom:1px solid var(--line);background:var(--card)}
h1{margin:0;font-size:24px}h1 span{color:var(--accent)}
h2{margin:32px 0 12px;font-size:18px}
main{max-width:1100px;margin:0 auto;padding:0 24px 48px}
.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--info);
border-radius:8px;padding:12px 16px;margin:10px 0}
.finding.HIGH{border-left-color:var(--high)}.finding.MEDIUM{border-left-color:var(--medium)}
.finding.LOW{border-left-color:var(--low)}
.badge{display:inline-block;font-size:12px;font-weight:700;padding:1px 8px;border-radius:99px;
color:#fff;background:var(--info);margin-right:8px}
.badge.HIGH{background:var(--high)}.badge.MEDIUM{background:var(--medium)}.badge.LOW{background:var(--low)}
.finding p{margin:6px 0 0}
.table-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:7px 12px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--muted);font-weight:600}tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace}
footer{text-align:center;padding:24px;color:var(--muted);font-size:13px}
"""


def _e(value):

    return escape("" if value is None else str(value), quote=True)


def _human_bytes(count):

    value = float(count)

    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def _table(headers, rows, numeric=()):

    if not rows:
        return '<p class="muted">Nothing to show.</p>'

    head = "".join(
        f'<th class="num">{_e(h)}</th>' if i in numeric else f"<th>{_e(h)}</th>"
        for i, h in enumerate(headers)
    )

    body = "".join(
        "<tr>" + "".join(
            f'<td class="num">{_e(c)}</td>' if i in numeric
            else f"<td>{_e(c)}</td>"
            for i, c in enumerate(row)
        ) + "</tr>"
        for row in rows
    )

    return (
        '<div class="table-wrap"><table><thead><tr>'
        f"{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def _packets_text(packets, limit=15):

    if not packets:
        return ""

    shown = ", ".join(str(p) for p in packets[:limit])
    more = len(packets) - limit

    return shown + (f" (+{more} more)" if more > 0 else "")


def _findings_html(findings):

    if not findings:
        return '<p class="muted">Nothing notable was found.</p>'

    parts = []

    for finding in findings:

        severity = finding["severity"] if finding["severity"] in _SEVERITY_ORDER else "INFO"

        why = (
            f'<p class="muted"><b>Why:</b> {_e(finding["why"])}</p>'
            if finding.get("why") else ""
        )

        packets = (
            f'<p class="muted"><b>Packets:</b> '
            f'<code>{_e(_packets_text(finding.get("packets")))}</code></p>'
            if finding.get("packets") else ""
        )

        parts.append(
            f'<div class="finding {severity}">'
            f'<span class="badge {severity}">{severity}</span>'
            f'<b>{_e(finding["title"])}</b>'
            f'<p>{_e(finding["details"])}</p>{why}{packets}</div>'
        )

    return "".join(parts)


def render_html(results, findings, source_name=None, manifest=None,
                timeline_limit=300):

    stats = results["protocol_stats"]
    traffic = results.get("traffic_stats") or {"hosts": [], "conversations": []}
    tcp = results.get("tcp_connection_stats", {})
    timeline = build_timeline(results)

    counts = {s: 0 for s in _SEVERITY_ORDER}

    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    cards = [
        ("Packets", stats["Total"]),
        ("Hosts", len(traffic["hosts"])),
        ("Conversations", len(traffic["conversations"])),
        ("TCP connections", tcp.get("total_connections", 0)),
        ("DNS queries", results.get("dns_query_count", 0)),
        ("HTTP requests", results.get("http_request_count", 0)),
        ("TLS handshakes", len(results.get("tls_client_hellos", []))),
        ("High findings", counts["HIGH"]),
    ]

    hosts = _table(
        ["IP address", "Packets", "Sent", "Received", "Bytes", "Scope"],
        [[h["ip"], h["packets_total"], h["packets_sent"],
          h["packets_received"], _human_bytes(h["bytes_total"]), h["scope"]]
         for h in traffic["hosts"][:20]],
        numeric=(1, 2, 3, 4),
    )

    conversations = _table(
        ["Endpoint A", "Endpoint B", "Proto", "Packets", "Bytes", "Services"],
        [[c["endpoint_a"], c["endpoint_b"], c["protocol"], c["packets"],
          _human_bytes(c["bytes"]),
          ", ".join(str(p) for p in c["ports"][:5]) or "-"]
         for c in traffic["conversations"][:20]],
        numeric=(3, 4),
    )

    shown = timeline[:timeline_limit]
    start = next((float(e["timestamp"]) for e in timeline
                  if e["timestamp"] is not None), None)

    rows = []

    for e in shown:
        offset = (
            f"+{float(e['timestamp']) - start:.3f}s"
            if e["timestamp"] is not None and start is not None else "-"
        )
        note = e["details"].get("resolved_from")
        summary = e["summary"] + (
            f" (IP resolved from {', '.join(note)})" if note else "")
        rows.append([offset, _packets_text(e["packets"], 3) or "-",
                     e["protocol"], summary])

    timeline_html = _table(["Time", "Packet", "Proto", "Event"], rows)

    if len(timeline) > timeline_limit:
        timeline_html += (
            f'<p class="muted">{len(timeline) - timeline_limit} more '
            "event(s) are in the timeline text file.</p>"
        )

    evidence = ""

    if manifest:
        source = manifest["source"]
        evidence = (
            "<h2>Evidence</h2>"
            + _table(["Field", "Value"], [
                ["File", source["file_name"]],
                ["Size", f"{source['size_bytes']} bytes"],
                ["SHA-256", source["sha256"]],
                ["SHA-1", source["sha1"]],
                ["Analyzed (UTC)", manifest["created_utc"]],
                ["Evidence items", manifest["item_count"]],
                ["Manifest SHA-256", manifest["manifest_sha256"]],
            ])
        )

    title = _e(source_name or "capture")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network-Call report - {title}</title><style>{_CSS}</style></head>
<body><header><h1><span>Packet</span>Lens report</h1>
<div class="muted">{title} &middot; generated {_e(format_time(time.time()))} &middot; Network-Call {_e(__version__)}</div></header>
<main>
<div class="cards">{''.join(f'<div class="card"><b>{_e(v)}</b><span class="muted">{_e(k)}</span></div>' for k, v in cards)}</div>
<h2>Findings ({len(findings)})</h2>{_findings_html(findings)}
<p class="muted">Findings are leads to verify in the packets, not final conclusions.</p>
<h2>Top IP addresses</h2>{hosts}
<h2>Conversations</h2>{conversations}
<h2>Timeline</h2>{timeline_html}
<p class="muted">Packet numbers match the "No." column in Wireshark.</p>
{evidence}
</main><footer>Generated by Network-Call {_e(__version__)}</footer></body></html>
"""


def save_html_report(results, findings, output_path, source_name=None,
                     manifest=None):
    """Write the HTML report. Existing files are never overwritten."""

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
        handle.write(render_html(results, findings, source_name, manifest))

    print(f"HTML report saved successfully: {final_path}")

    return final_path
