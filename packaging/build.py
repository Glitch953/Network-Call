"""
Build a standalone Network-Call program for the CURRENT operating system.

    pip install -r requirements.txt pyinstaller
    python packaging/build.py            # build + smoke test + archive
    python packaging/build.py --no-test  # skip the smoke test

Result (in dist/):
    Windows -> network-call-windows-x64.zip
    Linux   -> network-call-linux-x64.tar.gz   (works on Kali)

Choices made to keep antivirus false positives down:
  * one-folder build, not one-file: a one-file exe unpacks itself into a temp
    folder at start-up, which is exactly what malware droppers do
  * UPX / executable packing is off
  * Windows file properties (company, version, description) and an icon
  * console program, no hidden windows, no admin rights requested
"""

import os
import platform
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from version import __version__  # noqa: E402

NAME = "network-call"
IS_WINDOWS = os.name == "nt"
ARCH = "x64" if platform.machine().lower() in ("amd64", "x86_64") else platform.machine().lower()


def write_version_file(path):
    """Windows 'Details' tab of the .exe (shown in Explorer and Defender)."""

    major, minor, patch = (int(p) for p in __version__.split("."))
    numeric = f"({major}, {minor}, {patch}, 0)"
    text = f"{__version__}.0"

    content = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={numeric}, prodvers={numeric}, mask=0x3f,
    flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'Network-Call (open source, MIT)'),
      StringStruct('FileDescription', 'Network-Call - PCAP forensic analyzer'),
      StringStruct('FileVersion', '{text}'),
      StringStruct('InternalName', 'network-call'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', 'network-call.exe'),
      StringStruct('ProductName', 'Network-Call'),
      StringStruct('ProductVersion', '{text}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ])
"""

    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def run(command):

    print("+", " ".join(command))
    subprocess.run(command, cwd=ROOT, check=True)


def build():

    work = os.path.join(ROOT, "build")
    dist = os.path.join(ROOT, "dist")

    for folder in (work, dist):
        shutil.rmtree(folder, ignore_errors=True)

    command = [
        sys.executable, "-m", "PyInstaller", "main.py",
        "--name", NAME,
        "--onedir", "--noconfirm", "--clean", "--noupx",
        "--collect-all", "scapy",
        "--collect-submodules", "cryptography",
        "--exclude-module", "tkinter",
        "--specpath", work,
        "--workpath", work,
        "--distpath", dist,
        "--paths", ROOT,
    ]

    if IS_WINDOWS:
        version_file = os.path.join(work, "version_info.txt")
        os.makedirs(work, exist_ok=True)
        write_version_file(version_file)
        command += [
            "--icon", os.path.join(ROOT, "assets", "icon.ico"),
            "--version-file", version_file,
        ]

    run(command)

    return os.path.join(dist, NAME)


def smoke_test(folder):

    exe = os.path.join(folder, NAME + (".exe" if IS_WINDOWS else ""))
    out = os.path.join(ROOT, "build", "smoke")
    shutil.rmtree(out, ignore_errors=True)

    sample = os.path.join(ROOT, "captures", "demo_incident.pcap")

    for arguments in (["--version"], [sample, "-o", out]):
        print("+", exe, *arguments)
        subprocess.run([exe, *arguments], check=True)

    expected = [
        "demo_incident_report.txt", "demo_incident_report.json",
        "demo_incident_report.html", "demo_incident_timeline.txt",
        "demo_incident_evidence.json",
    ]

    missing = [f for f in expected if not os.path.isfile(os.path.join(out, f))]

    if missing:
        raise SystemExit(f"Smoke test failed, missing outputs: {missing}")

    # TLS parsing needs the 'cryptography' package: prove it is inside the
    # build by reading SNI/ALPN from a capture with two TLS connections.
    tls_out = os.path.join(ROOT, "build", "smoke_tls")
    shutil.rmtree(tls_out, ignore_errors=True)
    tls_pcap = os.path.join(ROOT, "captures", "tls_demo.pcap")
    subprocess.run([exe, tls_pcap, "-o", tls_out], check=True)

    import json

    with open(os.path.join(tls_out, "tls_demo_report.json"),
              encoding="utf-8") as handle:
        hellos = json.load(handle)["tls_client_hellos"]

    if sorted(h["sni"] for h in hellos) != ["example.com", "test.org"]:
        raise SystemExit(f"Smoke test failed: TLS metadata missing: {hellos}")

    manifest = os.path.join(out, "demo_incident_evidence.json")
    subprocess.run([exe, "--verify", manifest, sample], check=True)

    print("Smoke test passed.")


def package(folder):

    dist = os.path.dirname(folder)

    for extra in ("README.md", "LICENSE", "CHANGELOG.md"):
        shutil.copy(os.path.join(ROOT, extra), folder)

    os.makedirs(os.path.join(folder, "captures"), exist_ok=True)
    for sample in ("demo_incident.pcap", "tls_demo.pcap"):
        shutil.copy(
            os.path.join(ROOT, "captures", sample),
            os.path.join(folder, "captures"),
        )

    if IS_WINDOWS:
        archive = shutil.make_archive(
            os.path.join(dist, f"{NAME}-windows-{ARCH}"), "zip", dist, NAME)
    else:
        archive = shutil.make_archive(
            os.path.join(dist, f"{NAME}-linux-{ARCH}"), "gztar", dist, NAME)

    print("Created", archive)

    return archive


if __name__ == "__main__":

    folder = build()

    if "--no-test" not in sys.argv:
        smoke_test(folder)

    package(folder)
