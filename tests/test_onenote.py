"""Files embedded in OneNote notebooks are scanned. Generated samples only."""
import pytest

from zscan.analysis import detect_type
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR, benign_pe, build_onenote


@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def test_detects_onenote():
    assert detect_type(build_onenote([])) == "onenote"


def test_embedded_eicar_is_found(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "notes.one", build_onenote([b"\x89PNG\r\n\x1a\n" + b"0" * 100, EICAR]))
    assert rep.verdict == "malicious"
    assert any(c.path.endswith("!embedded-file-2") for c in rep.children)


@pytest.mark.parametrize("payload,kind", [
    (b'<html><head><HTA:APPLICATION id="x"/><script>var a=1;</script></head></html>', "HTA"),
    (b"@echo off\r\nstart notepad\r\n", "batch file"),
])
def test_embedded_script_is_flagged(scanner, tmp_path, payload, kind):
    rep = scan(scanner, tmp_path, "Invoice.one", build_onenote([b"\x89PNG\r\n\x1a\n" + b"0" * 64, payload]))
    hit = [f for f in rep.findings if f.title == "OneNote notebook embeds a program or script"]
    assert hit and kind in hit[0].detail
    assert rep.verdict != "clean"


def test_embedded_program_is_flagged(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "a.one", build_onenote([benign_pe()]))
    assert any(f.title == "OneNote notebook embeds a program or script" and "(pe)" in f.detail for f in rep.findings)


def test_pictures_only_is_clean(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "trip.one", build_onenote([b"\xff\xd8\xff\xe0" + b"1" * 300, b"plain note text"]))
    assert rep.verdict == "clean" and len(rep.children) == 2


def test_lengths_past_the_end_are_reported(scanner, tmp_path):
    data = build_onenote([b"abcdefgh"])
    i = data.index(b"abcdefgh") - 20
    bad = data[:i] + (10**9).to_bytes(8, "little") + data[i + 8:]
    rep = scan(scanner, tmp_path, "bad.one", bad)
    assert any("past the end" in u for u in rep.unscanned)
