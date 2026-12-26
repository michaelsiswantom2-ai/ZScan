"""Cpio archives (cpio.py), as bsdtar, 7-Zip and GNU cpio read them. What is expected of odd ones is what these programs were
seen to do with archives of the same form."""
import gzip
import io
import struct

import pytest

from zscan import analysis, cpio, macpkg
from zscan.archives import Budget, Limits, iter_members
from zscan.links import HARD, THROUGH
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import build_cpio, build_pbzx

KINDS = "odc", "newc", "afio", "<", ">"
FILE, LINK, DEVICE = 0o100644, 0o120777, 0o020644


def read(*files, fmt="odc", **limits) -> list:
    """The names in an archive of these files, each with its contents, its target ("->"), the file that has its contents
    ("="), or with what is said about it."""
    data, out = files[0] if isinstance(files[0], bytes) else build_cpio(files, fmt), []
    for m in iter_members(data, "cpio", Budget(Limits(**limits))):
        if m.data is not None or not m.link or m.note:
            out.append((m.name, m.data if m.data is not None else m.finding.detail if m.finding else m.note))
        if m.link:
            out.append((m.name, f"{'=' if m.link.hard else '->'} {m.link.target}{' or a file' * m.link.file}"))
    return out


def odd(what: str) -> tuple:
    return "", f"it has {what}; read all the same"


JUNK = odd("something else in front of a header")


# ---------------------------------------------------------------- what is one

@pytest.mark.parametrize("fmt", KINDS)
def test_what_is_a_cpio_archive(fmt):
    assert analysis.detect_type(build_cpio([("./a", b"x")], fmt)) == "cpio"


def test_what_only_starts_like_one():
    """The mark can also be a date, or only two bytes. So a program has to find something with a name."""
    old = build_cpio([("./a", b"x")], "<", end=False)
    assert cpio.starts(old) and cpio.starts(old[:30])
    for wrong in old[:2] + bytes(500), old[:20] + bytes(500), old[:2] + b"\xff" * 500, old[:28] + b"\0", old[:29], \
            old[:28] + b"\1x" + old[30:]:
        assert not cpio.starts(wrong) and analysis.detect_type(wrong) == "data"
    log = b"070701 10:00:05 mysqld started\n070702 11:12:13 Version: '5.0.41'\n" * 9
    for wrong in log, log + b"\0" + log:
        assert not cpio.starts(wrong) and analysis.detect_type(wrong) != "cpio"
    assert not cpio.starts(b"0707." + old) and not cpio.starts(b"0707." + build_cpio([("./a", b"x")]))


@pytest.mark.parametrize("fmt", KINDS)
def test_an_archive_in_which_no_name_has_an_end(fmt):
    """bsdtar takes them as they are."""
    a, b = (build_cpio([(name, name.encode() * 3)], fmt, end=False).replace(f"{name}\0".encode(), f"{name}X".encode())
            for name in "ab")
    for data, found in (a, [("aX", b"aaa")]), (a + b, [("aX", b"aaa"), ("bX", b"bbb")]):
        assert analysis.detect_type(data) == "cpio" and read(data) == found
    # The numbers of the oldest kind don't have to have a zero in them.
    old = struct.pack("<13H", 0o070707, 0x1111, 0x1111, FILE, *[0x1111] * 6, 0x101, 0x101, 0x101) + b"n" * 0x101
    assert b"\0" not in old and cpio.starts(old)


def test_every_digit_of_a_header():
    def head(*parts):
        return b"".join(part.encode() for part in parts)

    odc = head("070707", device := "123456", number := "234567", mode := "104644", "111111", "222222", names := "345671",
               "333333", "44444444444", named := "456712", size := "71234567123")
    fields = (int(x, 8) for x in (device, number, mode, names, named, size))
    assert cpio._header(odc + b"77", b"070707", False) == (b"070707", *fields)
    new = head("070701", number := "a1b2c3d4", mode := "000081a4", "11111111", "22222222", names := "b2c3d4e5", "33333333",
               size := "c3d4e5f6", "00000089", "00ab00cd", "44444444", "55555555", named := "d4e5f6a7", "66666666")
    for mark in b"070701", b"070702":
        fields = (int(x, 16) for x in (number, mode, names, named, size))
        assert cpio._header(new + b"ff", mark, False) == (mark, (0x89, 0xab00cd), *fields)
    afio = head("070727", device := "a1b2c3d4", number := "b2c3d4e5f6a7b8c9", "m", mode := "104644", "11111111", "22222222",
                names := "c3d4e5f6", "33333333", "4444444444444444", "n", named := "d4e5", "5555", "6666", "s",
                size := "e5f6a7b8c9d1e2f3", ":")
    assert cpio._header(afio + b"ff", b"070727", False) == (
        b"070727", int(device, 16), int(number, 16), int(mode, 8), *(int(x, 16) for x in (names, named, size)))
    for fmt in "<", ">":
        old = struct.pack(fmt + "13H", 0o070707, 0x1234, 0x2345, 0o104644, 1, 2, 0x3456, 3, 4, 5, 0x4567, 0x5678, 0x6789)
        assert cpio._header(old + b"ff", old[:2], False) == (old[:2], 0x1234, 0x2345, 0o104644, 0x3456, 0x4567, 0x56786789)


@pytest.mark.parametrize("fmt", KINDS)
def test_a_first_header_that_makes_no_sense(fmt):
    """Only 7-Zip wants more of it than its mark."""
    whole = build_cpio([("a", b"1"), ("b", b"22")], fmt)
    for more in (bytes(24),) if fmt in ("<", ">") else (bytes(200), b"junk" * 30, b"junk" * 30_000):
        data = whole[:26 - len(more) if fmt in ("<", ">") else 6] + more + whole
        assert analysis.detect_type(data) == "cpio"
        *notes, a, b = sorted(read(data))
        assert (a, b) == (("a", b"1"), ("b", b"22")) and len(notes) == (len(more) > 24)
        assert not notes or notes[0][1].startswith("it has something else in front of a header")
    other = build_cpio([("a", b"1")], "newc" if fmt in ("odc", "afio") else "odc")
    kind = "cpio" if fmt == "afio" else "data"                          # they look for its kind, if they know that
    assert analysis.detect_type(whole[:6] + b"junk" * 30 + other) == kind


# ---------------------------------------------------------------- the files

@pytest.mark.parametrize("fmt", KINDS)
def test_every_kind(fmt):
    files = [("a", b"1"), ("./b.txt", b"22"), ("cc", b""), ("/d/e", b"4444"), ("\u00fc", b"5" * 70_001), ("fff", b"333")]
    assert read(*files, ("d", None), ("last", b"6"), fmt=fmt) == [
        ("a", b"1"), ("b.txt", b"22"), ("cc", b""), ("d/e", b"4444"), ("\u00fc", b"5" * 70_001), ("fff", b"333"),
        ("last", b"6")]


@pytest.mark.parametrize("fmt", KINDS)
def test_what_is_a_file(fmt):
    """Programs unpack what has a type that they don't know as a file, and 7-Zip devices as well."""
    for kind in range(16):
        out = {4: [], 10: [("x", "-> in x")]}.get(kind, [("x", b"in x")])
        assert read(("x", b"in x", kind << 12 | 0o755), ("a", b"1"), fmt=fmt) == [*out, ("a", b"1")]
        assert read(("x", b"", kind << 12 | 0o755), ("a", b"1"), fmt=fmt) == [("x", b"")] * (kind == 8) + [("a", b"1")]


@pytest.mark.parametrize("fmt", KINDS)
def test_links(fmt):
    """The target ends at a NUL. 7-Zip makes a file of what has 4,096 bytes or more, and the others a link all the same, if
    its target isn't too long."""
    long = b"d" * 4096
    assert read(("x", long[1:], LINK), ("y", long, LINK), ("z", b"\0a", LINK), fmt=fmt) == [
        ("x", "-> " + "d" * 4095), ("y", long), ("z", b"\0a")]
    for size in 4095, 4096, 50_000, 300_000:
        body = b"/etc" + b"\0" * (size - 4)
        assert read(("x", body, LINK), ("a", b"1"), fmt=fmt) == (
            [("x", body), ("x", "-> /etc or a file")] if size > 4095 else [("x", "-> /etc")]) + [("a", b"1")]
    # It is a link also if there is no room for the file.
    body, small = b"/etc" + b"\0" * 5000, {"max_member_bytes": 100, "max_total_bytes": 102}
    files = ("b", b"22", FILE), ("x", body, LINK), ("y", body[:9], LINK), ("z", body[4:99], LINK), ("a", b"1")
    assert read(*files, fmt=fmt, **small) == [
        ("b", b"22"), ("x", cpio.SKIPPED), ("x", "-> /etc or a file"), ("y", "-> /etc"), ("z", body[4:99]), ("a", b"1")]
    assert read(("b", b"22", FILE), ("x", body, LINK), fmt=fmt, max_total_bytes=2) == [
        ("b", b"22"), ("x", cpio.SKIPPED), ("x", "-> /etc or a file")]


@pytest.mark.parametrize("fmt", KINDS)
def test_a_link_that_was_cut(fmt):
    """7-Zip makes a file of what is there, and the others nothing."""
    for more in b"", b"\0" * 5000:
        whole = build_cpio([("a", b"1"), ("x", b"../notes.txt" + more, LINK)], fmt)
        for size in (5, 12) if more else (5,):
            assert read(whole[:whole.index(b"../n") + size]) == [("a", b"1"), ("x", b"../notes.txt"[:size])]


@pytest.mark.parametrize("fmt", KINDS)
def test_files_without_a_name(fmt):
    """7-Zip gives such a file the name of the archive."""
    for name in "", "./", "/", ".", "\0a":
        assert read((name, b"in x"), ("a", b"1"), fmt=fmt) == [("", b"in x"), ("a", b"1")] and read((name, b"")) == []
        packed = macpkg.cpio_members(build_cpio([(name, b"in x")], fmt), "Payload", Budget(Limits()))
        assert [(m.name, m.data) for m in packed] == [("Payload/", b"in x")]


@pytest.mark.parametrize("fmt", KINDS)
def test_names(fmt):
    assert read(("a.exe\0.txt", b"1"), ("b", b"2"), fmt=fmt) == [("a.exe", b"1"), ("b", b"2")]
    for length in 4095, 4096, 5000, 65_000:
        assert read(("n" * length, b"1"), ("b", b"2"), fmt=fmt) == [("n" * length, b"1"), ("b", b"2")]
    if fmt in ("odc", "newc"):              # the others can't have one that is so long
        (name, data), *rest = read(("n" * 200_000, b"1"), ("b", b"2"), fmt=fmt)
        assert set(name) == {"n"} and len(name) >= 65_000 and data == b"1" and rest == [("b", b"2")]


def test_a_name_of_more_than_a_mebibyte():
    """New versions of bsdtar go no further. Others do."""
    _, note = odd("files that only GNU cpio finds")
    for length, found in ((1 << 20) - 1, [b"1", b"2", b"3"]), (1 << 20, [b"1", b"3", note]):
        assert [what for _, what in read(("a", b"1"), ("n" * length, b"2"), ("b", b"3"), fmt="newc")] == found


@pytest.mark.parametrize("fmt", KINDS)
def test_wherever_a_header_is(fmt):
    """An archive is read in parts, and a header can be in two of them."""
    a, b = (build_cpio([(name, name.encode() * 3)], fmt, end=False) for name in "ab")
    for size in range(65_536 - 230, 65_540):
        assert read(("a", b"x" * size), ("b", b"bbb"), fmt=fmt) == [("a", b"x" * size), ("b", b"bbb")]
    for part in 65_536, 65_536 + (1 << 20):             # what isn't looked at is passed over in parts as well
        for size in range(part - a.index(b"aaa") - 2, part - a.index(b"aaa") + 3):
            found = read(("a", b"x" * size), ("b", b"bbb"), fmt=fmt, max_member_bytes=1000)
            assert found == [("a", cpio.SKIPPED), ("b", b"bbb")]
    junk, step = {"afio": (b"j", 6), "<": (b"\0", 26), ">": (b"\0", 26)}.get(fmt, (b"j", 1))     # what all find it behind
    for size in range(65_536 - 250, 65_540, step):
        assert read(a + junk * size + b) == [("a", b"aaa"), ("b", b"bbb"), JUNK]
        assert fmt == "afio" or ("b", b"bbb") in read(a + b"j" * (size + 1) + b)


def test_wherever_a_header_of_another_kind_is():
    """GNU cpio doesn't read these, so what is here was found in libarchive's way."""
    def crc(name: str, data: bytes) -> bytes:
        return build_cpio([(name, data)], "newc", end=False).replace(b"070701", b"070702", 1)

    a, last = (build_cpio([(name, name.encode() * 3)], fmt, end=False) for name, fmt in (("a", "newc"), ("b", "afio")))
    kinds, both = odd("headers of several kinds"), odd("something else in front of a header, headers of several kinds")
    for size in range(65_536 - 250, 65_540):
        big = b"x" * size
        assert read(build_cpio([("a", big)], "odc", end=False) + last) == [("a", big), ("b", b"bbb"), kinds]
        assert read(a + b"j" + crc("b", big) + crc("c", b"ccc")) == [("a", b"aaa"), ("b", big), ("c", b"ccc"), both]
        assert size % 6 > 1 or read(a + big + crc("b", b"bbb")) == [("a", b"aaa"), ("b", b"bbb"), both]


@pytest.mark.parametrize("fmt", KINDS)
def test_a_file_that_was_cut(fmt):
    """7-Zip leaves on the disk what is there of it."""
    body = b"0123456789" * 50
    whole = build_cpio([("a", b"1"), ("b", body)], fmt)
    cut = whole[:whole.index(b"0123") + 123]
    for limit in 1000, 123:                 # it would be too large, but isn't
        m = list(iter_members(cut, "cpio", Budget(Limits(max_member_bytes=limit))))[1]
        assert (m.name, m.data, m.damage) == ("b", body[:123], "only its first 123 bytes could be read")
    assert read(cut, max_member_bytes=122)[1] == ("b", "too large or archive size budget used up, skipped")
    assert read(whole[:whole.index(b"0123")])[1:] == [("b", b"")]
    assert read(whole[:whole.index(b"0123") - 3]) == [("a", b"1")]


# ---------------------------------------------------------------- the end

@pytest.mark.parametrize("fmt", KINDS)
def test_the_end(fmt):
    """Nobody reads on behind it."""
    assert read(("a", b"1"), ("TRAILER!!!", b"more"), ("b", b"2"), fmt=fmt) == [("a", b"1")]
    others = ("TRAILER!!!!", b"1"), ("d/TRAILER!!!", b"2"), ("trailer!!!", b"3"), ("b", b"4")
    assert read(*others, fmt=fmt) == [*others]
    assert read(build_cpio([("a", b"1")], fmt, end=False)) == read(("a", b"1"), fmt=fmt) == [("a", b"1")]


@pytest.mark.parametrize("fmt", KINDS)
def test_what_only_looks_like_the_end(fmt):
    """bsdtar goes on if there is more in its name, behind a NUL."""
    end = odd("an entry that only looks like its end")
    for more in "\0", "\0x":
        assert read(("a", b"1"), ("TRAILER!!!" + more, b"in it"), ("b", b"2"), fmt=fmt) == [
            ("a", b"1"), ("TRAILER!!!", b"in it"), ("b", b"2"), end]
        assert read(("a", b"1"), ("TRAILER!!!" + more, b""), fmt=fmt) == [("a", b"1")]          # nothing is hidden behind


# ---------------------------------------------------------------- files with the same number

@pytest.mark.parametrize("fmt", KINDS)
def test_an_empty_file_with_the_number_of_another(fmt):
    """7-Zip gives it what is in the next one."""
    a, b, c, x = ("a", b"", FILE, 7), ("b", b"in b", FILE, 7), ("c", b"in c", FILE, 7), ("x", b"1")
    assert read(a, x, b, c, fmt=fmt) == [("a", b""), x, ("b", b"in b"), ("a", "= b"), ("c", b"in c")]
    assert read(a, ("d", b"", FILE, 7), b, fmt=fmt) == [("a", b""), ("d", b""), ("b", b"in b"), ("a", "= b"), ("d", "= b")]
    assert read(b, a, fmt=fmt) == [("b", b"in b"), ("a", b"")]
    assert read(a, ("b", b"in b", FILE, 8), fmt=fmt) == [("a", b""), ("b", b"in b")]
    for kind in 1, 2, 6, 7:                 # a pipe or device becomes a file
        assert read(("a", b"", kind << 12, 7), b, fmt=fmt) == [("b", b"in b"), ("a", "= b")]
    assert read(("d", None, None, 7), b, fmt=fmt) == [("b", b"in b")]
    assert read(("", b"", FILE, 7), b, fmt=fmt) == [("b", b"in b")]
    assert read(a, ("", b"in b", FILE, 7), fmt=fmt) == [("a", b""), ("", b"in b"), ("a", b"in b")]
    assert read(a, ("", b"in b", FILE, 7), x, fmt=fmt, max_total_bytes=7) == [
        ("a", b""), ("", b"in b"), ("a", cpio.SKIPPED), x]
    for kind in 0o100000, 0o010000:         # one without a name gets it as well
        assert read(("", b"", kind, 7), ("x", b"calc", LINK, 7), fmt=fmt) == [("x", "-> calc"), ("", b"calc")]


@pytest.mark.parametrize("fmt", KINDS)
def test_links_with_the_number_of_another(fmt):
    """What is in one of them is a target for the other, or the other way round."""
    a, link = ("a", b"", FILE, 7), ("a", b"", LINK, 7)
    assert read(a, ("b", b"z.txt", LINK, 7), fmt=fmt) == [("a", b""), ("b", "-> z.txt"), ("a", b"z.txt")]
    assert read(link, ("b", b"/etc\0x", FILE, 7), fmt=fmt) == [("b", b"/etc\0x"), ("a", "-> /etc"), ("b", "-> /etc")]
    assert read(link, ("", b"/etc", FILE, 7), fmt=fmt) == [("", b"/etc"), ("a", "-> /etc"), ("", "-> /etc")]
    assert read(("", b"", LINK, 7), ("b", b"/etc", LINK, 7), fmt=fmt) == [("b", "-> /etc"), ("", "-> /etc")]
    assert read(link, ("b", b"/etc", LINK, 7), fmt=fmt) == [("b", "-> /etc"), ("a", "-> /etc")]
    assert read(link, ("b", b"1" * 4096, FILE, 7), fmt=fmt) == [("b", b"1" * 4096), ("a", "= b")]
    # This one is a link for bsdtar and a file for 7-Zip, which gives its contents to the others.
    long = ("b", b"/etc" + b"\0" * 5000, LINK, 7)
    assert read(a, ("c", b"", LINK, 7), long, fmt=fmt) == [
        ("a", b""), ("b", long[1]), ("b", "-> /etc or a file"), ("a", long[1]), ("c", "= a")]
    assert read(a, long, fmt=fmt, max_member_bytes=5000) == [("a", b""), ("b", cpio.SKIPPED), ("b", "-> /etc or a file")]
    assert read(link, ("b", b"in b", FILE, 8), fmt=fmt) == [("b", b"in b")] and read(link, fmt=fmt) == []
    # With several names each it is no file for GNU cpio, so it doesn't get the contents of others.
    assert read(("a", b"1", FILE, 7, 2), ("x", b"", LINK, 7, 2), ("b", b"\0", FILE, 7, 2), fmt=fmt) == [
        ("a", b"1"), ("x", "= a"), ("b", b"\0"), ("x", "= b"), ("b", "= a"), ("a", "= b")]
    assert read(("a", b"1", FILE, 7, 2), ("x", b"", LINK, 7, 2), ("b", b"/etc", FILE, 7, 2), fmt=fmt) == [
        ("a", b"1"), ("x", "= a"), ("b", b"/etc"), ("x", "-> /etc"), ("b", "-> /etc"), ("b", "= a"), ("a", "= b")]


@pytest.mark.parametrize("fmt", KINDS)
def test_which_kind_all_of_them_are(fmt):
    """7-Zip makes those without contents, and then the one that has some, names of the first of them. That is a link if
    it is marked as one and what is in the last one can be its target, and otherwise a file. The last one stays a link if
    there is no NUL in it. Somebody can also unpack only one of them."""
    a, x, p, nameless = ("a.txt", b"", FILE, 7), ("x.js", b"", LINK, 7), ("p.js", b"", DEVICE, 7), ("", b"", FILE, 7)
    text, link, nul = ("b", b"calc", FILE, 7), ("b", b"calc", LINK, 7), ("b", b"calc\0z", LINK, 7)
    for files, found in (
            ((a, x, text), [("b", b"calc"), ("x.js", "-> calc"), ("a.txt", "= b"), ("x.js", "= b")]),
            ((x, a, text), [("b", b"calc"), ("x.js", "-> calc"), ("a.txt", "-> calc"), ("b", "-> calc"), ("a.txt", "= b")]),
            ((a, x, link), [("b", "-> calc"), ("x.js", "-> calc"), ("a.txt", b"calc"), ("x.js", "= a.txt")]),
            ((x, a, link), [("b", "-> calc"), ("x.js", "-> calc"), ("a.txt", "-> calc"), ("a.txt", b"calc")]),
            ((a, nul), [("b", "-> calc"), ("a.txt", b"calc\0z"), ("b", "= a.txt")]),
            ((x, a, nul), [("b", "-> calc"), ("x.js", "-> calc"), ("a.txt", "-> calc"), ("a.txt", b"calc\0z")]),
            ((p, x, link), [("b", "-> calc"), ("x.js", "-> calc"), ("p.js", b"calc"), ("x.js", "= p.js")]),
            ((nameless, x, link), [("b", "-> calc"), ("x.js", "-> calc"), ("", b"calc"), ("x.js", b"calc")]),
            ((x, nul), [("b", "-> calc"), ("x.js", "-> calc")]),
            # A folder isn't one of them.
            ((("d", b"", 0o040755, 7), text), [("b", b"calc")]),
            ((a, ("d", b"d", 0o040755, 7), text), [("b", b"calc"), ("a.txt", "= b")])):
        assert [entry for entry in read(*files, fmt=fmt) if entry != ("a.txt", b"")] == found
    packed = list(macpkg.cpio_members(build_cpio([nul], fmt), "P", Budget(Limits())))
    assert [(m.name, m.data, m.link.target) for m in packed] == [("P/b", None, "calc")]


def test_other_devices():
    """It is only the same number on the same one."""
    for fmt, at, device, other in (("odc", 6, b"000001", b"000101"), ("afio", 6, b"00000001", b"00000101"),
                                   ("<", 2, b"\0\1", b"\1\0"),
                                   ("newc", 62, b"00000000", b"00000001"), ("newc", 70, b"00000000", b"00000001"),
                                   ("newc", 62, b"00000001", b"00000002"), ("newc", 70, b"00000001", b"00010001")):
        first, second = (build_cpio([f], fmt, end=False) for f in (("a", b"", FILE, 7), ("b", b"in b", FILE, 7)))
        end = at + len(device)
        for one, two, same in (device, device, True), (device, other, False), (other, device, False), (other, other, True):
            got = read(first[:at] + one + first[end:] + second[:at] + two + second[end:])
            assert got == [("a", b""), ("b", b"in b")] + [("a", "= b")] * same


def test_devices_that_are_the_same_for_bsdtar():
    """Windows' own tar has less room for the number of a device, and the Mac's puts it together in another way."""
    first, second = (build_cpio([f], "newc", end=False) for f in (("a", b"", FILE, 7), ("b", b"in b", FILE, 7)))
    none = b"0" * 16
    for one, two in (b"0000010000000000", none), (b"0000000000000100", none), (b"0000000100000000", b"0000000001000000"):
        assert read(first[:62] + one + first[78:] + second[:62] + two + second[78:])[-1] == ("a", "= b")


@pytest.mark.parametrize("fmt", KINDS)
def test_a_file_with_several_names(fmt):
    """For bsdtar and GNU cpio it is one if both say that they have more than one. The contents of any of them can be
    what ends up in all."""
    def files(*bodies, names=2):
        return [(name, body, FILE, 7, names) for name, body in zip("abcd", bodies)]

    assert read(*files(b"1", b"2"), fmt=fmt) == [("a", b"1"), ("b", b"2"), ("b", "= a"), ("a", "= b")]
    assert read(*files(b"1", b""), fmt=fmt) == [("a", b"1"), ("b", b""), ("b", "= a")]
    assert read(*files(b"", b"2"), fmt=fmt) == [("a", b""), ("b", b"2"), ("b", "= a"), ("a", "= b")]
    assert read(*files(b"1", b"1", b"1"), fmt=fmt) == [         # some programs write what is in it each time
        ("a", b"1"), ("b", b"1"), ("b", "= a"), ("c", b"1"), ("c", "= a")]
    assert read(*files(b"", b"2", b"", b"4", names=9), fmt=fmt) == [
        ("a", b""), ("b", b"2"), ("b", "= a"), ("a", "= b"), ("c", b""), ("c", "= a"), ("c", "= b"),
        ("d", b"4"), ("d", "= a"), ("c", "= d"), ("d", "= b"), ("a", "= d"), ("b", "= d")]
    for names in 0, 1:
        assert read(*files(b"1", b"2", names=names), fmt=fmt) == [("a", b"1"), ("b", b"2")]
        assert read(*files(b"1", names=2), ("b", b"2", FILE, 7, names), fmt=fmt) == [("a", b"1"), ("b", b"2")]


@pytest.mark.parametrize("fmt", KINDS)
def test_the_first_of_several_names(fmt):
    """bsdtar makes the others hard links to it, also if it is a link or a device. It counts how many there are."""
    link, a, b, c = ("x", b"/etc", LINK, 7, 2), ("a", b"1", FILE, 7, 2), ("b", b"1", FILE, 7, 2), ("c", b"1", FILE, 7, 2)
    assert read(link, a, fmt=fmt) == [("x", "-> /etc"), ("a", b"1"), ("a", "= x")]
    assert read(a, link, fmt=fmt) == [("a", b"1"), ("x", "-> /etc"), ("x", "= a")]
    assert read(link, a, b, c, fmt=fmt) == [("x", "-> /etc"), ("a", b"1"), ("a", "= x"), ("b", b"1"), ("b", "= a"),
                                            ("c", b"1"), ("c", "= b"), ("c", "= a")]
    assert read(a, b, link, c, fmt=fmt)[-2:] == [("c", "= x"), ("c", "= a")]            # the third is the first again
    three = [(name, body, mode, 7, 3) for name, body, mode, *_ in (link, a, b, c)]
    assert [entry for entry in read(*three, fmt=fmt) if str(entry[1]).startswith("=")] == [
        ("a", "= x"), ("b", "= x"), ("b", "= a"), ("c", "= a")]
    assert read(("x", b"", DEVICE, 7, 2), a, fmt=fmt) == [("a", b"1"), ("a", "= x"), ("x", "= a")]
    # A folder becomes another name as well, but nothing can be another name of it.
    folder = "d", None, None, 7, 2
    assert read(a, folder, fmt=fmt) == [("a", b"1"), ("d", "= a")]
    assert read(link, folder, fmt=fmt) == [("x", "-> /etc"), ("d", "= x")]
    assert read(a, ("d/", *folder[1:]), fmt=fmt) == [("a", b"1"), ("d/", "= a")]
    assert read(folder, ("e", *folder[1:]), fmt=fmt) == [] == read(a, (".", *folder[1:]), fmt=fmt)[1:]
    assert read(folder, a, fmt=fmt) == [("a", b"1")]
    assert read(folder, a, link, b, fmt=fmt) == [("a", b"1"), ("x", "-> /etc"), ("b", b"1"), ("b", "= x"), ("b", "= a")]
    assert read(("", b"in x", FILE, 7, 2), a, fmt=fmt) == [("", b"in x"), ("a", b"1")]
    assert read(("", b"1", FILE, 7, 3), a, ("b", b"", FILE, 7, 3), fmt=fmt) == [
        ("", b"1"), ("a", b"1"), ("b", b""), ("b", "= a")]
    for name in "", "./", "/", ".":
        top, empty, full = (name, *folder[1:]), (name, b"", FILE, 7, 2), (name, b"1", FILE, 7, 2)
        for files in (a, top), (top, a), (a, empty), (full, a):
            for prefix in "", "Payload":
                got = [m for m in macpkg.cpio_members(build_cpio(files, fmt), prefix, Budget(Limits())) if m.link]
                assert not got or name == "." and files[1][1] is not None


@pytest.mark.parametrize("fmt", KINDS)
def test_what_is_in_a_folder_that_is_another_name_of_a_file(fmt):
    """bsdtar writes it into that file, and so into all others with its number."""
    a, d, c = ("a.txt", b"text", FILE, 7, 3), ("run.js", b"in it", 0o040755, 7, 3), ("c", b"", FILE, 7, 3)
    assert read(a, d, fmt=fmt) == [("a.txt", b"text"), ("run.js", b"in it"), ("run.js", "= a.txt"), ("a.txt", "= run.js")]
    assert read(("a.txt", b"", FILE, 7, 3), d, c, fmt=fmt) == [
        ("a.txt", b""), ("run.js", b"in it"), ("run.js", "= a.txt"), ("a.txt", "= run.js"),
        ("c", b""), ("c", "= a.txt"), ("c", "= run.js")]
    assert read(("x", b"/etc", LINK, 7, 3), d, fmt=fmt) == [("x", "-> /etc"), ("run.js", b"in it"), ("run.js", "= x")]
    # It isn't written anywhere if the first with this number is a folder or has no name, or if this one has none.
    assert read(d, a, fmt=fmt) == [("a.txt", b"text")] and read(d, ("e", *d[1:]), fmt=fmt) == []
    for prefix in "", "P":
        for name in "", ".", "./", "/":
            for files in ((name, b"1", FILE, 7, 3), d), (a, (name, *d[1:])), (("e", *d[1:]), d, a):
                got = list(macpkg.cpio_members(build_cpio(files, fmt), prefix, Budget(Limits())))
                assert [m.data for m in got] == [files[0][1] if files[0][2] == FILE else b"text"]
    # 7-Zip stops there, so nothing without contents gets these.
    assert read(("w", b"", FILE, 7), ("d", b"in it", 0o040755, 7), fmt=fmt) == [("w", b"")]
    assert read(("w", b"", DEVICE, 7, 1), a, d, fmt=fmt)[:3] == [("a.txt", b"text"), ("w", "= a.txt"), ("run.js", b"in it")]


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def test_what_is_made_of_them(scanner, tmp_path):
    def scan(*files):
        (tmp_path / "a.cpio").write_bytes(build_cpio(files, "newc"))
        return scanner.scan_file(tmp_path / "a.cpio")

    rep = scan(("run.vbs", b"", FILE, 7), ("notes.txt", b"x = 1\r\n" * 9, FILE, 7))
    assert [(c.path.rsplit("!", 1)[1], c.size) for c in rep.children] == [("run.vbs", 0), ("notes.txt", 63), ("run.vbs", 63)]
    rep = scan(("notes.txt", b"", FILE, 7), ("run.vbs", b"", LINK, 7), ("x", b"x = 1\r\n" * 9, LINK, 7))      # in the link
    assert [(c.path.rsplit("!", 1)[1], c.size) for c in rep.children] == [
        ("notes.txt", 0), ("notes.txt", 63), ("run.vbs", 0), ("run.vbs", 63)]
    rep = scan(("a.txt", b"x = 1\r\n" * 9, FILE, 7, 2), ("run.vbs", None, None, 7, 2))
    assert [(c.path.rsplit("!", 1)[1], c.size) for c in rep.children] == [("a.txt", 63), ("run.vbs", 63)]
    rep = scan(("a.vbs", b"x", FILE, 7, 2), ("d", b"x = 1\r\n" * 9, 0o040755, 7, 2))
    assert [(c.path.rsplit("!", 1)[1], c.size) for c in rep.children] == [("a.vbs", 1), ("d", 63), ("a.vbs", 63)]
    # The second one is another name of the link, and what is in it could be written to where that leads.
    rep = scan(("a", b"/etc/passwd", LINK, 7, 2), ("b", b"root::0:0::/:/bin/sh\n", FILE, 7, 2))
    assert [f.title for f in rep.findings if f.severity == 4] == [THROUGH]
    rep = scan(("a", b"/etc", LINK, 7, 2), ("b", None, None, 7, 2), ("b/passwd", b"root::0:0::/:/bin/sh\n"))
    assert [f.title for f in rep.findings if f.severity == 4] == [THROUGH]
    rep = scan(("a", b"1", FILE, 7, 2), ("b", b"1", FILE, 7, 2), ("c", b"a", LINK))
    assert not {f.title for f in rep.findings} & {THROUGH, HARD} and rep.verdict == "clean"


# ---------------------------------------------------------------- odd ones

@pytest.mark.parametrize("fmt", KINDS[:3])
def test_junk_in_front_of_a_header(fmt):
    """bsdtar doesn't find all headers behind it, but GNU cpio does. That can't read afio's."""
    a, b = (build_cpio([(name, name.encode() * 3)], fmt, end=False) for name in "ab")
    for junk in [b"j" * n for n in (*range(1, 14), 65_500, 200_000)] + [bytes(n) for n in range(1, 14)] + [
            b"0707.", b"070707.", b"070701.", b"070727." * 30, a[:40] + b"."]:
        # The last one looks like a header to GNU cpio.
        lost = junk != b"070707." and len(junk) in (1, 7, 13) if fmt == "afio" else fmt == "newc" and junk == b"070701."
        assert read(a + junk + b) == [("a", b"aaa")] + [("b", b"bbb"), JUNK] * (not lost), junk[:50]
        assert read(a + b + junk) == [("a", b"aaa"), ("b", b"bbb")]             # what comes last hides nothing


def test_what_only_gnu_cpio_finds():
    """bsdtar jumps over a header of this kind if there are two bytes in front of it."""
    def one(*file):
        return build_cpio([file], "newc", end=False)

    a, b, c, end = one("a", b"aaa"), one("b", b"bbb"), one("c", b"ccc"), build_cpio([], "newc")
    assert read(a + b"jj" + b + b"j" + c + end) == [("a", b"aaa"), ("c", b"ccc"), ("b", b"bbb"), JUNK]
    # It doesn't go on behind this entry, and doesn't make a file another name of a link.
    assert read(a + one("TRAILER!!!\0x", b"") + b"jj" + b + end) == [("a", b"aaa")]
    assert read(one("x", b"/etc", LINK, 7, 2) + b"jj" + one("b", b"in b", FILE, 7, 2) + end) == [
        ("x", "-> /etc"), ("b", b"in b"), JUNK]


def test_an_archive_is_only_read_twice_if_it_is_odd():
    def times(data):
        opened = []
        list(cpio.members(lambda: opened.append(1) or io.BytesIO(data), "", Budget(Limits())))
        return len(opened)

    for fmt in KINDS:
        plain = (("d", None), ("a", b"1"), ("b", b""), ("x", b"a", LINK), ("p", b"", 0o010644), ("e", b"2", FILE, 7, 2),
                 ("f", b"", FILE, 7, 2))
        assert times(build_cpio(plain, fmt)) == 1
        for odd_one in ("d", b"in it", 0o040755), ("p", b"in it", 0o010644), ("TRAILER!!!\0x", b""):
            assert times(build_cpio([*plain, odd_one], fmt)) == 2
        assert times(build_cpio(plain, fmt, end=False)) == 2


def test_headers_of_two_kinds():
    one = {fmt: build_cpio([(fmt, b"in " + fmt.encode())], fmt, end=False) for fmt in KINDS}
    one["crc"] = one["newc"].replace(b"070701", b"070702")
    found = {fmt: (fmt, b"in " + fmt.encode()) for fmt in KINDS} | {"crc": ("newc", b"in newc")}
    for first, second in ("newc", "crc"), ("crc", "newc"), ("odc", "afio"), ("afio", "odc"):
        assert read(one[first] + one[second]) == [found[first], found[second], odd("headers of several kinds")]
    for first, second in ("newc", "odc"), ("odc", "newc"), ("newc", "afio"):
        assert read(one[first] + one[second] + one[first]) == [found[first], found[first], JUNK]
    # GNU cpio reads both of these
    assert read(one["<"] + one[">"]) == [found["<"], found[">"], odd("headers of several kinds")]


@pytest.mark.parametrize("fmt", ["odc", "newc", "crc", "<", ">"])
def test_what_is_behind_a_header_from_afio(fmt):
    """GNU cpio doesn't know its mark, and goes by the first one that it does."""
    a, b, c, d = (build_cpio([(name, name.encode() * 4)], {"crc": "newc"}.get(kind, kind), end=False)
                  for name, kind in zip("abcd", ("afio", fmt) * 2))
    if fmt == "crc":
        b, d = b.replace(b"070701", b"070702"), d.replace(b"070701", b"070702")
    *files, note = read(a + b + c + d)
    assert sorted(files) == [(name, name.encode() * 4) for name in "abcd"]
    assert ("files that only GNU cpio finds" in note[1]) == (fmt != "odc")
    *files, note = read(b"070727" + b"junk" * 30 + b + b"junk" + d)
    assert files == [("b", b"bbbb"), ("d", b"dddd")]


def test_an_old_header_without_its_mark():
    """bsdtar takes whatever comes next for one."""
    a, b, c = (build_cpio([(name, name.encode() * 3)], "<", end=False) for name in "abc")
    assert read(a + b"??" + b[2:] + c) == [("a", b"aaa"), ("b", b"bbb"), ("c", b"ccc"), odd("headers without their mark")]
    # GNU cpio looks for the next one that has it.
    assert ("b", b"bbb") in read(a + b"junk!" + b + c)
    assert read(a + bytes(512)) == [("a", b"aaa")] and read(a + bytes(520) + b) == [("a", b"aaa"), ("b", b"bbb"), JUNK]
    # If a part of the next one is behind the last zeros, that is taken for one with other numbers.
    b = struct.pack("<13H", 0o070707, 0, 18, 0, 4, 0x6261, 0x63, 0, 0, 0, 2, 0, 3) + b"b\0bbb\0"
    assert read(a + bytes(78 + 16) + b + c)[:4] == [("a", b"aaa"), ("abc", b"bbb\0"), ("c", b"ccc"), ("b", b"bbb")]


@pytest.mark.parametrize("fmt, at, size", [("odc", 65, 11), ("newc", 54, 8)])
def test_numbers_that_only_gnu_cpio_reads(fmt, at, size):
    a, x, b = (build_cpio([(name, name.encode() * 4, FILE, n)], fmt, end=False) for n, name in enumerate("axb"))
    zeros = b"0" * size
    ten = 8 if fmt == "odc" else 16
    for number, value in ((b" " * (size - 1) + b"4", 4), (zeros[2:] + b"4\0", 4), (zeros[4:] + b"4\0+3", 4),
                          (zeros[1:] + b"9", 9), (zeros[1:] + b"+", 0), (zeros[3:] + b"1_0", ten),
                          (b"4" + b"\0" * (size - 1), 4), (b" " * size, 0), (zeros[1:] + b"A", 10), (zeros[1:] + b"a", 10),
                          (zeros[1:] + b"G", 0), (zeros[2:] + b"1G", ten)):
        got = read(a + x[:at] + number + x[at + size:] + b"." * 40 + b)
        assert sorted(got[:-1]) == [("a", b"aaaa"), ("b", b"bbbb"), ("x", (b"xxxx" + b"." * 40)[:value])], number
        assert ("files that only GNU cpio finds" in got[-1][1]) == (fmt == "odc" or value not in (9, 10))
    assert analysis.detect_type(x[:at] + b" " * (size - 1) + b"4" + x[at + size:]) == "cpio"


@pytest.mark.parametrize("fmt", ["odc", "newc", "<", ">"])
def test_what_is_in_a_folder_or_a_device(fmt):
    """GNU cpio doesn't pass over it, and can find a file there."""
    inner, a = build_cpio([("inner", b"in it")], fmt, end=False), ("a", b"1")
    for kind in range(16):
        found = ("inner", b"in it") in read(("x", b"..." + inner, kind << 12 | 0o755), a, fmt=fmt)
        assert found == (kind in (1, 2, 4, 6, 12))
    assert read(("d", b"nothing in there", 0o40755), a, fmt=fmt) == [a]
    assert read(("d", inner, 0o40755), a, fmt=fmt) == [a, ("inner", b"in it"), odd("files that only GNU cpio finds")]
    assert read(("d", b"nothing in there", 0o40755), a, ("e", inner, 0o40755), fmt=fmt) == [
        a, ("inner", b"in it"), odd("files that only GNU cpio finds")]


@pytest.mark.parametrize("fmt", KINDS)
def test_a_name_without_an_end(fmt):
    """bsdtar takes it as it is, and GNU cpio passes over the file."""
    a, b = (build_cpio([(name, name.encode() * 3)], fmt, end=False) for name in ("a", "b.txt"))
    assert read(b.replace(b"txt\0", b"txtX") + a) == [("b.txtX", b"b.txt" * 3), ("a", b"aaa")]
    end = build_cpio([], fmt).replace(b"!!!\0", b"!!!X")
    more = [("b.txt", b"b.txt" * 3), odd("files that only GNU cpio finds")]
    assert read(a + end + b) == [("a", b"aaa")] + more * (fmt != "afio")


def test_the_mode_of_a_file_from_afio():
    """bsdtar reads it up to the first digit that isn't octal, so this is no folder."""
    data = build_cpio([("a", b"1", 0o40755)], "afio")
    assert read(data) == []
    for mode in b"038000", b"980000", b"f40755":
        assert read(data.replace(b"m040755", b"m" + mode)) == [("a", b"1")]


def test_what_is_said_about_an_odd_one():
    a, b = (build_cpio([(name, b"1")], end=False) for name in "ab")
    *_, last = iter_members(a + b"junk" + b, "cpio", Budget(Limits()))
    assert (last.name, last.finding.severity, last.finding.title) == ("", 1, cpio.ODD)


# ---------------------------------------------------------------- limits

def test_only_so_many_files():
    two = [("a", b"x"), ("b", b"x")]
    assert read(("c", None), *two, ("d", None), max_members=2) == two           # there are no more than that
    for third in ("c", b"d", LINK), ("c", b"d"), ("c", b""), ("c", b"", DEVICE):
        assert read(*two, third, max_members=2) == [*two, ("", "only the first 2 files scanned")]
    many = build_cpio([(f"./f{i}", b"x") for i in range(30)])
    got = [(m.name, m.note) for m in macpkg.cpio_members(many, "Payload", Budget(Limits(max_members=10)))]
    assert got[-1] == ("", "only the first 10 files of Payload scanned") and len(got) == 11


def test_only_so_many_links():
    """Files go on all the same."""
    files = [(f"{n}", b"%d" % n, FILE, 7, 99) for n in range(9)]
    got = read(*files, max_members=9)
    assert [x for x in got if isinstance(x[1], bytes)] == [(f"{n}", b"%d" % n) for n in range(9)]
    assert got.count(("", "only the first 9 links followed")) == 1 and len(got) == 9 + 9 + 1
    same = [(f"{n}", b"1", FILE, 7, 99) for n in range(9)]
    assert len(read(*same, max_members=9)) == 9 + 8


def test_files_that_are_too_large():
    skipped = "too large or archive size budget used up, skipped"
    for most in 10, 20_000:
        found = read(("a", b"x" * (most + 1)), ("b", b"x" * most), max_member_bytes=most)
        assert found == [("a", skipped), ("b", b"x" * most)]
    assert read(("a", b"x" * 11), ("b", b"x" * 10), ("c", b"x" * 5), max_total_bytes=16) == [
        ("a", b"x" * 11), ("b", skipped), ("c", b"x" * 5)]


def test_only_so_much_work():
    """A small pbzx Payload that unpacks to a lot: reading stops at the limit."""
    big = build_cpio([(f"./f{i}", b"\0" * (4 << 20)) for i in range(20)])
    payload = build_pbzx(big, chunk=1 << 22)
    assert len(payload) < len(big) // 100
    got = list(macpkg.cpio_members(payload, "Payload", Budget(Limits(max_work_bytes=32 << 20))))
    assert got[-1].note.startswith("Payload: stopped after unpacking")
    assert 7 * (4 << 20) <= sum(len(m.data or b"") for m in got) <= 32 << 20
    # Going past a header is work, and so is looking for the next one, in all the ways to do it.
    folders = build_cpio([(f"./d{i}", None) for i in range(5000)])
    old = build_cpio([("a", b"")], "<", end=False)
    for data in folders, build_cpio([("a", b"")], end=False) + b"0" * 80_000, build_cpio([("d", b"j" * 200_000, 0o40755)]), \
            old + bytes(200_000) + old:
        assert len(data) < 500_000
        assert read(data, max_work_bytes=1_500_000)[-1][1].startswith("cpio: stopped after unpacking")
        assert not any("stopped" in str(what) for _, what in read(data))


def test_a_damaged_payload():
    data = build_cpio([("./a", b"hello"), ("./b", b"world")])
    assert [(m.name, m.data or m.note) for m in macpkg.cpio_members(data[:82], "P", Budget(Limits()))] == [("P/a", b"he")]
    packed = build_pbzx(data + b"\0" * 5000, chunk=100)
    got = [(m.name, m.data or m.note) for m in macpkg.cpio_members(packed[:300], "P", Budget(Limits()))]
    assert got[-1][0] == "" and got[-1][1].startswith("P: unreadable from here on (")
    for garbage in b"garbage", gzip.compress(b"garbage"), build_pbzx(b"garbage"):
        member, = macpkg.cpio_members(garbage, "P", Budget(Limits()))
        assert (member.name, member.note) == ("P", "not a cpio archive, not unpacked")


def test_sizes_of_more_than_there_is():
    """No number that a header can hold makes it read on for long."""
    for fmt, at, number in ("odc", 65, b"7" * 11), ("newc", 54, b"f" * 8), ("afio", 99, b"f" * 16), ("<", 22, b"\xff" * 4):
        data = bytearray(build_cpio([("a", b"1"), ("b", b"2")], fmt))
        data[at:at + len(number)] = number
        (name, body), *rest = read(bytes(data))
        assert name == "a" and body.startswith(b"1") and len(body) > 50 and not rest
    for fmt, at, number in ("odc", 59, b"7" * 6), ("newc", 94, b"f" * 8), ("afio", 86, b"f" * 4), ("<", 20, b"\xff\xff"):
        data = bytearray(build_cpio([("a", b"1"), ("b", b"2")], fmt))
        data[at:at + len(number)] = number
        assert read(bytes(data)) in ([], [("", "not a cpio archive, not unpacked")])
