# Changelog

## 0.2.0 - Investigation release

### Added
- **HTML report** (`<name>_report.html`): self-contained page with findings,
  top talkers, conversations, timeline and evidence hashes. All capture data
  is escaped and the page forbids scripts and external resources.
- **FTP / SMTP / SMB analysis** (`services.py`): FTP logins, failures and file
  transfers; SMTP senders, recipients and cleartext AUTH; SMBv1 and SMB2/3
  share connections. New detectors: FTP password guessing, cleartext FTP and
  SMTP logins, mass mailing, SMBv1, admin-share access, lateral movement.
  Passwords are never stored.
- **Large capture support**: captures are read packet by packet; a truncated
  or damaged file still produces results for the packets read.
- **Standalone programs**: `network-call-windows-x64.zip` and
  `network-call-linux-x64.tar.gz` (Kali) built by GitHub Actions, with icon,
  Windows file properties, `SHA256SUMS.txt` and a build attestation.
  `packaging/build.py` builds them locally; `packaging/install-kali.sh`
  installs from source without root.
- `SECURITY.md`: what the tool does and does not do, how to verify a
  download, and how to handle antivirus false positives.
- **Traffic overview** (`overview.py`): top IP addresses by packets and bytes
  (sent / received, private / public), conversations between endpoints and
  busiest services; shown first in the report and in the console summary.
- **One command runs everything**: the JSON report, timeline and evidence
  manifest are now written by default. `--quick` writes only the text report.
- **Investigation timeline**: DNS, TCP, HTTP and TLS merged into one ordered
  list with packet numbers. A connection is linked to an earlier DNS answer
  only when its destination IP was really returned by that answer.
  (also included in the text and JSON report)
- **Forensic evidence manifest** (on by default): SHA-256/SHA-1 of the capture,
  every extracted artifact with its packet numbers, and a hash of the
  manifest itself. `--verify MANIFEST [PCAP]` re-checks both later.
- **Advanced detection** (new `detection.py`): beaconing (DNS and TCP),
  DNS tunneling, fast-flux, TXT/NULL abuse, cleartext credentials and Basic
  auth, scanner/script user agents, executable downloads over HTTP,
  raw-IP requests, TLS without SNI / IP as SNI / random-looking SNI, host
  sweeps, suspicious and cleartext-service ports, retransmission storms.
  Every finding explains **why** it was raised and lists supporting packets.
- DNS transactions now store query/response packet numbers and timestamps;
  TCP connections store their first and last packet numbers.
- HTTP requests record the Authorization *scheme* only (never the secret).
- `--version`, `--quick`, UTF-8-safe console output on Windows.

### Fixed
- `report.py` used an f-string that only compiles on Python 3.12+; on 3.9-3.11
  the program crashed at start-up. It now runs on Python 3.9 - 3.13.
- TLS analysis silently returned zero handshakes when the `cryptography`
  package was missing. It is now a requirement, and Network-Call prints a
  warning and adds a finding if it is absent.
- Passwords in HTTP request bodies were copied into the JSON and text
  reports. Credential values are now redacted by default (`--show-secrets`
  to keep them).
- Service ports in conversations no longer list the client's temporary port.
- Documentation address ranges (e.g. 203.0.113.0/24) are no longer labelled
  "private".

### Changed
- Findings in the JSON/text report carry `why`, `packets` and `category`.

### Housekeeping
- Removed empty stray files from the repository root.
- Added CI on Linux and Windows (tests and real package builds) and a
  tag-driven release workflow.

## 0.1.0 - First public version
- PCAP/PCAPNG reading, DNS transactions, TCP tracking and reassembly,
  HTTP requests/responses/transactions, TLS ClientHello (SNI, ALPN),
  text and JSON reports.
