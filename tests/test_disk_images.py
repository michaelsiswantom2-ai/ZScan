"""ISO 9660 disk images are opened (in memory, by libarchive) and their files scanned."""
import pytest

from zscan import libarchive
from zscan.analysis import detect_type
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR, benign_pe, build_iso, build_lnk

needs_iso = pytest.mark.skipif(not libarchive.available("iso"), reason="libarchive with ISO 9660 support")


@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def test_detects_iso_and_udf():
    assert detect_type(build_iso({"a.txt": b"hello"})) == "iso"
    # pycdlib's UDF images are ISO/UDF bridges, readable as ISO 9660.
    assert detect_type(build_iso({"a.txt": b"hello"}, udf=True)) == "iso"
    udf_only = bytearray(0x9000)
    udf_only[0x8001:0x8006] = b"BEA01"
    udf_only[0x8801:0x8806] = b"NSR02"
    assert detect_type(bytes(udf_only)) == "udf"


@needs_iso
def test_finds_malware_inside_an_iso(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "invoice.iso", build_iso({"readme.txt": b"hi", "eicar.com": EICAR}))
    assert rep.file_type == "iso"
    assert rep.verdict == "malicious"
    assert any(c.path.endswith("!eicar.com") for c in rep.children)


@needs_iso
def test_small_image_with_a_shortcut_is_suspicious(scanner, tmp_path):
    lnk = build_lnk(r"C:\Windows\System32\cmd.exe", "/c start notepad")
    rep = scan(scanner, tmp_path, "scan_0042.img", build_iso({"Document.lnk": lnk, "data.bin": b"\0" * 100}))
    assert "Small disk image carrying a shortcut or script" in [f.title for f in rep.findings]
    assert rep.verdict == "suspicious"


@needs_iso
def test_small_image_with_a_program_is_only_a_hint(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "driver.iso", build_iso({"setup.exe": benign_pe(), "readme.txt": b"x"}))
    assert "Small disk image carrying a program" in [f.title for f in rep.findings]
    assert rep.verdict == "clean"


@needs_iso
def test_photos_on_a_disc_are_fine(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "photos.iso", build_iso({"a.jpg": b"\xff\xd8\xff" + b"0" * 500}))
    assert rep.verdict == "clean" and not rep.unscanned


def test_udf_only_image_is_reported_not_silently_clean(scanner, tmp_path):
    udf_only = bytearray(0x9000)
    udf_only[0x8001:0x8006] = b"BEA01"
    udf_only[0x8801:0x8806] = b"NSR03"
    rep = scan(scanner, tmp_path, "disk.iso", bytes(udf_only))
    assert any("UDF" in u for u in rep.unscanned)
