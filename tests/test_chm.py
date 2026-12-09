"""Compiled HTML Help files. Generated harmless samples."""
import pytest

from zscan import chm
from zscan.analysis import detect_type
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR, build_chm


@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def test_listing_and_stored_files():
    data = build_chm({"/": (0, b""), "/#SYSTEM": (0, b"sys"), "/index.html": (1, b"x" * 300),
                      "/readme.txt": (0, b"hello help")})
    assert detect_type(data) == "chm"
    entries, _ = chm.listing(data)
    assert [e[0] for e in entries] == ["/", "/#SYSTEM", "/index.html", "/readme.txt"]


def test_help_file_with_a_program(scanner, tmp_path):
    data = build_chm({"/index.html": (1, b"x" * 500), "/tools/e.com": (0, EICAR)})
    rep = scan(scanner, tmp_path, "manual.chm", data)
    assert "Help file carries programs or scripts" in [f.title for f in rep.findings]
    assert [c.path.split("!", 1)[1] for c in rep.children] == ["tools/e.com"]
    assert rep.verdict == "malicious"
    assert any("LZX-compressed" in u for u in rep.unscanned)


def test_plain_help_file_is_clean_but_not_fully_scanned(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "help.chm", build_chm({"/index.html": (1, b"x" * 500), "/a.css": (1, b"y")}))
    assert rep.verdict == "clean" and rep.partly_scanned


def test_damaged_chm(scanner, tmp_path):
    data = bytearray(build_chm({"/a.txt": (0, b"hi")}))
    data[0x60 + 0x18:0x60 + 0x18 + 4] = b"XXXX"
    rep = scan(scanner, tmp_path, "bad.chm", bytes(data))
    assert any("unreadable CHM" in u for u in rep.unscanned)
