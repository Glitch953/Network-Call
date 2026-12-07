<p align="center"><img src="assets/banner.png" alt="Network-Call" width="720"></p>

<p align="center">
<img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
<img src="https://img.shields.io/badge/Scapy-Network_Analysis-green?style=for-the-badge" alt="Scapy">
<img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT">
<img src="https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Kali-supported-blue?style=for-the-badge" alt="Platforms">
</p>

# Network-Call

A small tool I made for looking at PCAP files without going through every
packet by hand. You give it a capture, and it gives you a report with the
busiest hosts, anything that looks suspicious, and a timeline of what happened.

It runs offline, only reads your file, and never touches the network.
Works on Windows and Kali / Linux.

## What it does

- Reads `.pcap` and `.pcapng` files, even big ones
- Shows who talked the most and to whom
- Follows DNS, TCP, HTTP, TLS, FTP, SMTP and SMB
- Flags things like beaconing, DNS tunneling, port scans, cleartext logins and
  executable downloads, and tells you *why* each one was flagged and which
  packets it came from
- Builds one timeline of all the events
- Saves a hash of the capture so you can prove later that nothing was changed
- Hides passwords and tokens in the reports by default

The detections are hints, not proof. Check them in Wireshark before you trust them.

## Download

Get the latest build from the
[Releases page](https://github.com/Glitch953/Network-Call/releases):

- Windows: `network-call-windows-x64.zip`
- Linux / Kali: `network-call-linux-x64.tar.gz`

Unzip it and run:

```
network-call capture.pcap
```

Windows may warn about an unknown app because the program is not signed.
See [SECURITY.md](SECURITY.md) for how to check the download.

## Run from source

You need Python 3.9 or newer.

```bash
git clone https://github.com/Glitch953/Network-Call.git
cd Network-Call
pip install -r requirements.txt
python main.py captures/demo_incident.pcap
```

## Usage

```
python main.py CAPTURE                  # full report
python main.py CAPTURE --quick          # text report only
python main.py CAPTURE --show-secrets   # don't hide passwords
python main.py CAPTURE -o DIR           # choose the output folder
python main.py --verify MANIFEST [CAPTURE]
```

Reports go to the `reports/` folder: an HTML report, a text report, a JSON
file, the full timeline, and an evidence file. Existing files are never
overwritten.

To check later that a capture was not modified:

```
python main.py --verify reports/case042_evidence.json case042.pcap
```

## Limitations

- It does not decrypt TLS. It only reads the first ClientHello (SNI, ALPN).
- Only plain HTTP/1.x is parsed, not HTTP/2 or HTTP/3.
- FTP, SMTP and SMB are read packet by packet, so a command split across two
  packets can be missed.
- Detection uses fixed thresholds, so expect false positives on CDNs, update
  services and admin tools.
- The Windows and Linux builds are not signed.

## Tests

```
python -m pytest
```

## Author

Ahmad Alhalawani

## License

MIT, see [LICENSE](LICENSE).
