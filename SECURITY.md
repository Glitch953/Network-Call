# Security and trust

## What Network-Call does and does not do

Network-Call is an offline, read-only analysis tool.

- It **reads** the capture file you give it and **writes** report files into
  the output folder (`reports/` by default). It never changes the capture.
- It **never opens a network connection**, sends no data anywhere, and has no
  telemetry or auto-update. The source contains no socket, HTTP-client or
  subprocess code you can check with:
  `grep -rnE "import (socket|requests|urllib|subprocess)" *.py`
- It needs **no administrator / root rights** and installs nothing system-wide.
- It never executes anything found inside a capture.
- Passwords and tokens found in traffic are **redacted by default**: the
  value of fields such as `password=`, `token`, `api_key` is replaced with
  `[REDACTED]` in every report (FTP and SMTP passwords are never stored at
  all). The packets still contain the originals. Use `--show-secrets` only
  when you need the values in the report, and protect that report.

## Verify a download

Every release contains `SHA256SUMS.txt`. Check your file against it:

```bash
sha256sum -c SHA256SUMS.txt          # Linux / Kali
```
```powershell
Get-FileHash .\network-call-windows-x64.zip -Algorithm SHA256   # Windows
```

Release files are built by GitHub Actions from the tagged source and carry a
build-provenance attestation. With the GitHub CLI you can confirm a file was
built from this repository:

```bash
gh attestation verify network-call-windows-x64.zip --repo Glitch953/Network-Call-Network-Traffic-Analyzer
```

The safest option is always to run from source (`pip install -r
requirements.txt`, then `python main.py ...`): you can read every line.

## Windows SmartScreen / Defender

Programs built with PyInstaller are sometimes flagged by antivirus products
even when they are harmless (a "false positive"), and a brand-new unsigned
program triggers SmartScreen's "unrecognized app" warning. This project
reduces the chance by:

- shipping a one-folder build instead of a self-extracting one-file exe,
- not packing or obfuscating the executable (no UPX),
- embedding the icon and file properties (name, version, licence),
- requesting no elevated rights and hiding no windows,
- building publicly in GitHub Actions so the result can be reproduced.

None of this can **guarantee** a clean scan. If Defender flags a release:

1. Confirm the SHA-256 against `SHA256SUMS.txt`.
2. Submit the file as a false positive at
   <https://www.microsoft.com/en-us/wdsi/filesubmission>.
3. Or run from source with Python.

Code-signing the exe with a trusted certificate is the real fix for the
SmartScreen warning; it requires a certificate that this project does not have
yet.

## Handling untrusted captures

Captures often come from compromised machines. Network-Call treats everything
inside them as untrusted: the HTML report escapes all values and forbids
scripts and external resources (Content-Security-Policy), and parsers bound
their reads. Still, open captures from unknown sources in a VM or a
disposable analysis machine.

## Reporting a vulnerability

Please open a GitHub issue marked **security** (without exploit details) or
contact the author through the GitHub profile, and allow time for a fix.
