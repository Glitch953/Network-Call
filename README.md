<p align="center"><img src="assets/banner.png" alt="Network-Call" width="720"></p>

<p align="center">
<img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
<img src="https://img.shields.io/badge/Scapy-Network_Analysis-green?style=for-the-badge" alt="Scapy">
<img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT">
<img src="https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Kali-supported-blue?style=for-the-badge" alt="Platforms">
</p>

Network-Call is a tool for analyzes PCAP / PCAPNG files and turns thousands of packets into an
investigation: top talkers, a ranked list of leads, one timeline across DNS,
TCP, HTTP, TLS, FTP, SMTP and SMB, and an evidence manifest that ties every
result back to the original packet numbers and to a hash of the capture.

It is built for digital forensic investigators who need to know *what happened
and where to look* without reading every packet by hand.

## Download

Get a ready-to-run build from the
[Releases page](https://github.com/Glitch953/Network-Call-Network-Traffic-Analyzer/releases):

| Platform | File |
|---|---|
| Windows 10 / 11 (x64) | `network-call-windows-x64.zip` |
| Linux / Kali (x64) | `network-call-linux-x64.tar.gz` |
| Any system with Python 3.9+ | `Network-Call-<version>-source.zip` |

Unzip it and run it from a terminal (on Windows you can also drag a `.pcap`
file onto `network-call.exe`):

```
network-call capture.pcap
```

Network-Call is offline and read-only, needs no admin rights and never opens a
network connection. See [SECURITY.md](SECURITY.md) for how to verify a
download (checksums, build attestation) and what to do if Windows Defender or
SmartScreen warns about a new unsigned program.

## Run from source

**Kali / Linux**

```bash
git clone https://github.com/Glitch953/Network-Call-Network-Traffic-Analyzer.git
cd Network-Call-Network-Traffic-Analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py captures/demo_incident.pcap
```

(`packaging/install-kali.sh` installs a `network-call` command for your user
only, without root.)

**Windows (PowerShell)**

```powershell
git clone https://github.com/Glitch953/Network-Call-Network-Traffic-Analyzer.git
cd Network-Call-Network-Traffic-Analyzer
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
py main.py captures\demo_incident.pcap
```

## One command, everything

```
python main.py CAPTURE            # full investigation
python main.py CAPTURE --quick    # text report only
python main.py CAPTURE --show-secrets   # keep passwords visible in reports
python main.py --verify MANIFEST [CAPTURE]
python main.py --version
```

A normal run writes all of this into `reports/` (change with `-o DIR`):

| File | Content |
|---|---|
| `<name>_report.html` | Self-contained, easy-to-read report for any browser |
| `<name>_report.txt` | Traffic overview, findings, timeline, protocol details |
| `<name>_report.json` | All results, findings, overview and timeline |
| `<name>_timeline.txt` | Full timeline (the reports show the first 200-300 events) |
| `<name>_evidence.json` | Hashes + artifacts + packet numbers |

Passwords and tokens found in the traffic are replaced with `[REDACTED]` in
the reports unless you pass `--show-secrets`. Existing files are never overwritten (`_2`, `_3`, ... is added).
Example: `python main.py case042.pcap`, and later on any machine
`python main.py --verify reports/case042_evidence.json case042.pcap`, which
fails if the capture or the manifest was modified (exit code `0` verified,
`2` not verified).

## Features

| Area | What Network-Call does |
|---|---|
| Input | PCAP and PCAPNG, read packet by packet (memory stays flat on big files); a truncated capture still gives results for the packets before the damage |
| Overview | Top IP addresses by packets/bytes (sent vs received, private vs public), conversations between endpoints, busiest services |
| DNS | Query/response matching; NXDOMAIN, unanswered and unmatched lookups |
| TCP | Handshake / close / reset tracking, mid-capture connections, retransmissions, duplicate ACKs, out-of-order data, sequence wraparound, port reuse |
| HTTP | Requests, responses and transactions (keep-alive, `100 Continue`, `103 Early Hints`), with the TCP packet numbers behind each message |
| TLS | ClientHello detection, SNI and ALPN, fragmented hellos, out-of-order segments, separate connections kept separate |
| FTP / SMTP / SMB | FTP logins, failures and file transfers; SMTP senders, recipients, cleartext AUTH; SMBv1 and SMB2/3 share connections (admin shares). Passwords are never stored. |
| Timeline | One time-ordered list of all events; a connection is linked to an earlier DNS answer only when the IP really matches |
| TLS needs | The `cryptography` package (in `requirements.txt`); without it TLS is skipped and Network-Call says so |
| Detection | Every finding says **why** it was raised and lists the supporting **packets** |
| Evidence | SHA-256 / SHA-1 of the capture, every artifact with packet numbers, tamper check for capture and manifest |

### What the detectors look for

Beaconing (regular DNS lookups or connections), DNS tunneling, fast-flux
domains, TXT/NULL abuse, credentials and Basic auth over HTTP, FTP password
guessing, cleartext FTP/SMTP logins, mass mailing, scanner and scripting user
agents, executable downloads over HTTP, requests to raw IPs, TLS without SNI /
IP as SNI / random-looking server names, port scans and host sweeps, SMBv1,
admin-share access and lateral movement, suspicious and cleartext-service
ports, and retransmission storms.

These are **indicators, not proof**. Each one shows the rule that fired so you
can confirm or dismiss it in Wireshark.

## Tests

```bash
python -m pytest
```

The timeline, detection, overview, service, evidence, HTML and packaging
tests use hand-built data and do not need Scapy. The protocol tests use
generated captures (see the `create_*.py` scripts). CI runs everything on
Linux and Windows and builds the real packages on every push.

## Build the programs yourself

```bash
pip install -r requirements.txt pyinstaller
python packaging/build.py     # builds, smoke-tests and archives into dist/
```

Releases are produced the same way by GitHub Actions when a `v*` tag is pushed.

## Limitations

- TLS content is not decrypted; only the first ClientHello of each connection
  is read (SNI, ALPN).
- HTTP/2 and HTTP/3 are not parsed; only HTTP/1.x in cleartext.
- FTP, SMTP and SMB are read packet by packet, not reassembled, so a command
  split across two packets can be missed. SMB support covers the connection
  and share level, not file contents.
- Detection uses fixed thresholds (see `detection.py`). Expect false positives
  on CDNs, update agents, monitoring tools and administrators.
- Beaconing needs at least six repeats with a steady interval.
- The standalone builds are unsigned (see [SECURITY.md](SECURITY.md)).

## Author

Created by Ahmad Alhalawani

## License

MIT. See the [LICENSE](LICENSE) file.
