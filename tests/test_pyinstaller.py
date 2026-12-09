"""PyInstaller bundles: the files inside are found and scanned, from harmless generated samples."""
import marshal
import struct

import pytest

from zscan import pyinstaller
from zscan.archives import Budget, Limits
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR, build_elf, build_pyinstaller, build_pyz


@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def paths(rep):
    return [n.path.split("!", 1)[1] for n in rep.iter_tree() if n is not rep]


@pytest.mark.parametrize("as_dict", [True, False])
def test_finds_eicar_in_a_bundled_module(scanner, tmp_path, as_dict):
    pyz = build_pyz({"app.helpers": b"harmless module body " * 20, "app.payload": EICAR}, as_dict=as_dict)
    exe = build_pyinstaller([("pyimod01_archive", "m", b"loader module", True),
                             ("main", "s", b"print('hello')", True),
                             ("PYZ.pyz", "z", pyz, False),
                             ("base_library.zip", "x", b"just data", False)])
    rep = scan(scanner, tmp_path, "app.exe", exe)
    assert rep.verdict == "malicious"
    assert "PYZ.pyz/app.payload.pyc" in paths(rep)
    assert "main.pyc" in paths(rep)
    assert any(f.title == "Python program bundled by PyInstaller" for f in rep.findings)
    assert any("app.payload" in f.detail for f in rep.findings if f.title == "Contains malicious file")


def test_linux_bundle_and_old_short_cookie(scanner, tmp_path):
    exe = build_pyinstaller([("data/readme.txt", "x", EICAR, True)], stub=build_elf(), lib_name=False)
    rep = scan(scanner, tmp_path, "app", exe)
    assert rep.file_type == "elf"
    assert rep.verdict == "malicious"
    assert paths(rep) == ["data/readme.txt"]


def test_clean_bundle_is_clean_and_not_called_packed(scanner, tmp_path):
    import os
    noise = os.urandom(200_000)      # compresses badly, like a real bundle's libraries
    exe = build_pyinstaller([("libfoo.so", "b", noise, False), ("main", "s", b"print('hi')", True)])
    rep = scan(scanner, tmp_path, "tool.exe", exe)
    assert rep.verdict == "clean"
    assert not any(f.title == "Very high file entropy" for f in rep.findings)
    assert not rep.unscanned


def test_encrypted_and_damaged_members_are_reported(scanner, tmp_path):
    exe = build_pyinstaller([("ok", "x", b"fine", True), ("broken", "x", b"zz", False)])
    # Mark the second entry compressed although it is not a zlib stream.
    toc_at = exe.rindex(b"broken") - 18
    exe = exe[:toc_at + 16] + b"\x01" + exe[toc_at + 17:]
    rep = scan(scanner, tmp_path, "x.exe", exe)
    assert any("broken" in u and "damaged" in u for u in rep.unscanned)


def test_hostile_cookies_do_not_crash(scanner, tmp_path):
    magic = b"MEI\014\013\012\013\016"
    for fields in [(2**32 - 1, 0, 100, 0), (50, 2**31, 10, 0), (100, 0, 0, 0), (10, 0, 2**31, 0)]:
        data = b"MZ" + b"\0" * 200 + magic + struct.pack("!IIII", *fields) + b"\0" * 64
        assert pyinstaller.find(data) is None
    # A TOC entry pointing past the archive is refused as a whole.
    exe = build_pyinstaller([("a", "x", b"abc", False)])
    toc_at = exe.rindex(b"a\0") - 18
    bad = exe[:toc_at + 4] + struct.pack("!I", 10**6) + exe[toc_at + 8:]
    assert pyinstaller.find(bad) is None
    assert scan(scanner, tmp_path, "bad.exe", bad).verdict in ("clean", "suspicious")


def test_pyz_with_hostile_table_of_contents():
    budget = Budget(Limits())
    # A code object in the table of contents is refused, never built.
    code = marshal.dumps(compile("x = 1", "f", "exec"))
    pyz = b"PYZ\0" + b"\0" * 4 + struct.pack("!i", 12) + code
    (m,) = list(pyinstaller.pyz_members(pyz, "PYZ.pyz", budget))
    assert m.data is None and "unreadable" in m.note
    # Offsets outside the archive and wrong shapes are reported, not followed.
    toc = marshal.dumps([("a", (0, 10**9, 5)), ("b", "nonsense")])
    pyz = b"PYZ\0" + b"\0" * 4 + struct.pack("!i", 12) + toc
    notes = [m.note for m in pyinstaller.pyz_members(pyz, "PYZ.pyz", budget)]
    assert any("outside" in n for n in notes) and any("not understood" in n for n in notes)


def test_safe_unmarshal_matches_marshal_on_plain_values():
    value = {"a.b": (0, 12, 34), "c": (1, 46, 0), "unié": [None, True, False, -5, b"raw"]}
    for version in range(2, marshal.version + 1):
        data = marshal.dumps(value, version)
        got = pyinstaller.SafeUnmarshal(data, 0).load()
        assert {k: list(v) for k, v in got.items()} == {k: list(v) for k, v in value.items()}


def test_member_limit(scanner):
    budget = Budget(Limits(max_members=3))
    exe = build_pyinstaller([(f"f{i}", "x", b"x", False) for i in range(10)])
    arc = pyinstaller.find(exe)
    got = list(pyinstaller.members(exe, arc, budget))
    assert got[0].note.startswith("only the first 3 of 10")
    assert len([m for m in got if m.data is not None]) == 3
