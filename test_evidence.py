import json
import os
import tempfile

from synthetic_results import sample_incident
from evidence import (
    build_manifest, hash_file, load_manifest, manifest_digest,
    save_manifest, verify_manifest,
)
from investigation import generate_findings
import main as cli


def make_capture(directory, content=b"fake pcap bytes"):
    path = os.path.join(directory, "case.pcap")
    with open(path, "wb") as handle:
        handle.write(content)
    return path


def make_manifest(directory):
    results = sample_incident()
    pcap = make_capture(directory)
    manifest = build_manifest(
        results, generate_findings(results), pcap, packet_count=12)
    path = save_manifest(manifest, os.path.join(directory, "case_evidence.json"))
    return pcap, path, manifest


def test_hash_file_matches_known_value():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a.bin")
        with open(path, "wb") as h:
            h.write(b"abc")
        digests = hash_file(path)
    assert digests["sha256"] == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert digests["size"] == 3


def test_manifest_records_source_and_items():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, manifest = make_manifest(d)
    assert manifest["source"]["sha256"] == hash_file_value(b"fake pcap bytes")
    assert manifest["source"]["packet_count"] == 12
    assert manifest["item_count"] == len(manifest["items"]) > 0
    ids = [i["id"] for i in manifest["items"]]
    assert ids[0] == "E-0001" and len(set(ids)) == len(ids)


def hash_file_value(content):
    import hashlib
    return hashlib.sha256(content).hexdigest()


def test_every_finding_item_keeps_its_packets():
    with tempfile.TemporaryDirectory() as d:
        _, _, manifest = make_manifest(d)
    findings = [i for i in manifest["items"] if i["type"] == "finding"]
    assert findings
    assert any(i["packets"] == [5] for i in findings)


def test_verify_ok_roundtrip_through_file():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, _ = make_manifest(d)
        ok, messages = verify_manifest(path, pcap)
    assert ok, messages


def test_verify_detects_modified_capture():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, _ = make_manifest(d)
        with open(pcap, "ab") as h:
            h.write(b"tampered")
        ok, messages = verify_manifest(path, pcap)
    assert not ok
    assert any("SHA-256 differs" in m for m in messages)


def test_verify_detects_edited_manifest():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, _ = make_manifest(d)
        data = load_manifest(path)
        data["items"][0]["description"] = "edited by someone"
        with open(path, "w", encoding="utf-8") as h:
            json.dump(data, h)
        ok, messages = verify_manifest(path, pcap)
    assert not ok
    assert any("edited after" in m for m in messages)


def test_verify_without_capture_fails_clearly():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, _ = make_manifest(d)
        os.remove(pcap)
        ok, messages = verify_manifest(path)
    assert not ok
    assert any("not found" in m for m in messages)


def test_verify_rejects_garbage_manifest():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "bad.json")
        with open(path, "w") as h:
            h.write("not json")
        ok, _ = verify_manifest(path)
    assert not ok


def test_saving_never_overwrites():
    with tempfile.TemporaryDirectory() as d:
        _, first, manifest = make_manifest(d)
        second = save_manifest(manifest, first)
    assert first != second


def test_manifest_digest_ignores_its_own_field():
    with tempfile.TemporaryDirectory() as d:
        _, _, manifest = make_manifest(d)
    assert manifest["manifest_sha256"] == manifest_digest(manifest)


def test_cli_verify_exit_codes():
    with tempfile.TemporaryDirectory() as d:
        pcap, path, _ = make_manifest(d)
        assert cli.main(["--verify", path, pcap]) == 0
        with open(pcap, "ab") as h:
            h.write(b"x")
        assert cli.main(["--verify", path, pcap]) == 2
