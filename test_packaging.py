import importlib.util
import os
import re

from version import __version__

ROOT = os.path.dirname(os.path.abspath(__file__))


def load_build():
    spec = importlib.util.spec_from_file_location(
        "build_script", os.path.join(ROOT, "packaging", "build.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_windows_version_file_has_current_version(tmp_path=None):
    import tempfile
    build = load_build()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "v.txt")
        build.write_version_file(path)
        text = open(path, encoding="utf-8").read()
    major, minor, patch = __version__.split(".")
    assert f"({major}, {minor}, {patch}, 0)" in text
    assert f"'{__version__}.0'" in text
    assert "network-call.exe" in text


def test_icons_exist_and_ico_has_standard_sizes():
    assets = os.path.join(ROOT, "assets")
    for name in ("icon.png", "icon.ico", "banner.png"):
        assert os.path.getsize(os.path.join(assets, name)) > 1000
    with open(os.path.join(assets, "icon.ico"), "rb") as handle:
        header = handle.read(6)
    assert header[:4] == b"\x00\x00\x01\x00"          # ICO signature
    assert int.from_bytes(header[4:6], "little") >= 4  # several sizes


def test_release_workflow_publishes_expected_files():
    text = open(os.path.join(ROOT, ".github", "workflows", "release.yml"),
                encoding="utf-8").read()
    for name in ("network-call-windows-x64.zip", "network-call-linux-x64.tar.gz",
                 "SHA256SUMS.txt"):
        assert name in text


def test_app_code_has_no_network_or_subprocess_use():
    """SECURITY.md promises this; keep it true."""
    pattern = re.compile(
        r"^\s*(import|from)\s+(socket|requests|urllib|http\.client|"
        r"subprocess|ftplib|smtplib|telnetlib)\b", re.M)
    for name in os.listdir(ROOT):
        if name.endswith(".py") and not name.startswith(
                ("test_", "create_", "generate_", "inspect_")):
            source = open(os.path.join(ROOT, name), encoding="utf-8").read()
            assert not pattern.search(source), name
