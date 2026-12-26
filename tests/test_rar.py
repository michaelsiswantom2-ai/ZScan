"""RAR archives as WinRAR reads them (rar.py): their files, the NTFS streams that WinRAR doesn't show,
and headers that keep other programs out or show them something else."""
import random
import struct
import time
import zlib
from email.message import EmailMessage

import pytest

from zscan import libarchive, rar
from zscan.archives import Budget, Limits, Work, iter_members
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from rar_samples import (FIVE, LINES, LOCKED5, NEXT3, NEXT5, NORMAL, OLD, PACKED3, PACKED5, REAL, SOLID, STREAM,
                         WINDOW, Block, block3, block5, file3, file5, folder3, folder5, lines3, lines5, link5, number,
                         quick_open, rar3, rar5, record, stream2, stream3, stream5, unicode3)
from samples import CODE_RX, DATA_RW, EICAR, benign_pe, build_pe, make_zip

unpacks = pytest.mark.skipif(not libarchive.available("rar"), reason="libarchive not found")
TEXT = b"a harmless text\r\n"
PDF = b"%PDF-1.4 a harmless page\n%%EOF\n"
A, B = file5("a.txt", TEXT), file5("b.txt", TEXT)
A3, B3 = file3("a.txt", TEXT), file3("b.txt", TEXT)             # the same for RAR 3
BOTH = [("a.txt", TEXT), ("b.txt", TEXT)]
UP = ":..\\..\\..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"

ESCAPES = "Hidden stream climbs out of the folder it unpacks to (WinRAR CVE-2025-8088)"
IN_STREAM = "Program hidden in an NTFS stream of another file"
CLIMBS = "Member name climbs out of the folder it unpacks to"
SWAPPED = "RAR archive that shows other files in WinRAR than in other programs"
UNLISTED = "RAR archive that unpacks files it doesn't list"
HIDES = "RAR structure that keeps some scanners out"
ODD = "Damaged or unusual RAR structure"
DAMAGED = "Damaged archive members, read all the same"
LOCKED = "Password-protected archive members"
ORPHAN = "can't be unpacked without the file in front of it (a solid archive)"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


@pytest.fixture
def opened(monkeypatch) -> list:
    """The archives that libarchive is given."""
    given, reader = [], libarchive.Reader
    monkeypatch.setattr(libarchive, "Reader", lambda data, kind: given.append(data) or reader(data, kind))
    return given


def scan(scanner, tmp_path, data, name="a.rar"):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def found(rep) -> dict:
    """What was found: severity by title. On Windows a flagged file on disk also gets a note on its signature."""
    return {f.title: f.severity for f in rep.findings if f.source != "signature"}


def detail(rep, title: str) -> str:
    return next(f.detail for f in rep.findings if f.title == title)


def inside(rep) -> dict:
    return {c.path.split("!", 1)[1]: c for c in rep.children}


def members(data: bytes, **limits) -> list:
    return list(iter_members(data, "rar", Budget(Limits(**limits))))


def read(data: bytes, **limits) -> list:
    return [(m.name, m.data) for m in members(data, **limits) if m.name]


def notes(data: bytes, **limits) -> list:
    return [f"{m.name}: {m.note}" if m.name else m.note for m in members(data, **limits) if m.note]


# ---------------------------------------------------------------- files

@unpacks
def test_real_archives():
    real = {p.stem: p.read_bytes() for p in REAL.glob("*.rar")}
    assert read(real["rar5-solid"]) == [("stest1.txt", LINES), ("stest2.txt", LINES)]
    assert read(real["rar3-comment-plain"]) == [("file1.txt", b""), ("file2.txt", b"")]
    copies = read(real["rar5-dups"])
    assert copies[0][0] == "stest1.txt" and copies[0][1] and len(copies) == 9
    assert all(data is None for _, data in copies[1:]) and notes(real["rar5-dups"]) == []
    assert [(m.name, m.data, m.encrypted) for m in members(real["rar5-psw"])] == [
        ("stest1.txt", None, True), ("stest2.txt", None, True)]
    assert [(m.name, m.encrypted) for m in members(real["rar5-hpsw"])] == [("", True)]


def test_stored_files_are_read_without_libarchive(monkeypatch):
    monkeypatch.setattr(libarchive, "_load", lambda: None)
    assert read(rar5(A, B, file5("empty"))) == BOTH + [("empty", b"")]
    assert read(rar3(A3, B3)) == BOTH
    assert notes(rar5(A, B, file5("e", info=NORMAL))) == [] and notes(rar5(A, lines5(), lines5("c"))) == [
        "RAR archive: 2 compressed member(s) not scanned (libarchive not found)"]


@unpacks
@pytest.mark.parametrize("data", [
    rar5(lines5()), rar5(lines5(info=NORMAL)), rar5(lines5(info=5 << 7 | 15 * WINDOW)),
    rar5(lines5(info=NORMAL | 1 | 20 * WINDOW | 1 << 20)),          # RAR 7's header, RAR 5's way to pack
    rar5(lines5(host=1)), rar5(lines5(name="lines.txt", extra=record(3, bytes(9)))),
    rar5(lines5(about=0)), rar3(lines3()), rar3(lines3(method=5)), rar3(lines3(host=3))])
def test_compressed_files(data):
    assert read(data) == [("lines.txt", LINES)] and notes(data) == []


@unpacks
def test_solid_archives():
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW}
    solid = block5(1, number(4))
    assert read(rar5(lines5("a"), lines5("b", **follows), main=solid)) == [("a", LINES), ("b", LINES)]
    # A stored file, a stream or a link in between changes nothing, and a file that isn't solid starts anew.
    data = rar5(lines5("a"), file5("b", TEXT), lines5("c", **follows), stream5(":s", TEXT), link5("d", 5, "a"),
                lines5("e", **follows), lines5("f"), lines5("g", **follows), main=solid)
    assert read(data) == [("a", LINES), ("b", TEXT), ("c", LINES), ("c:s", TEXT), ("d", None), ("e", LINES),
                          ("f", LINES), ("g", LINES)]


@unpacks
def test_only_the_first_file_of_a_solid_rar3_can_be_unpacked():
    follows = {"packed": NEXT3, "flags": 0x90}
    data = rar3(lines3("a"), lines3("b", **follows), file3("c", TEXT), lines3("d", **follows), lines3("e"), flags=8)
    assert read(data) == [("a", LINES), ("b", None), ("c", TEXT), ("d", None), ("e", LINES)]
    assert notes(data) == ["b: a solid archive of RAR 4 or older, which libarchive unpacks only the first file of",
                           "d: a solid archive of RAR 4 or older, which libarchive unpacks only the first file of"]


@pytest.mark.parametrize("data, why", [
    (rar3(lines3("x", version=20)), "packed by RAR 2 or older, which can't be read yet"),
    (rar5(lines5("x", info=NORMAL | 1)), "packed in a way that can't be read yet"),
    (rar5(lines5("x", info=NORMAL | 2)), "packed in a way that can't be read yet"),
    (rar5(lines5("x", info=NORMAL | 2 | 1 << 20)), "packed in a way that can't be read yet"),
    (rar5(lines5("x", flags=0x10)), "continues in another part of a multi-part archive, not read"),
    (rar5(lines5("x", flags=0x08)), "begins in an earlier part of a multi-part archive, not read"),
    (rar3(lines3("x", flags=0x82)), "continues in another part of a multi-part archive, not read"),
    (rar3(file3("x", TEXT, flags=1)), "begins in an earlier part of a multi-part archive, not read")])
def test_what_cannot_be_read_is_said(data, why):
    assert read(data) == [("x", None)] and notes(data) == [f"x: {why}"]


def test_the_whole_files_in_a_later_part_of_an_archive_are_read():
    part2 = rar5(file5("big.iso", TEXT, flags=0x08), A, file5("next.iso", TEXT, flags=0x10),
                 main=block5(1, number(3) + number(1)))
    assert read(part2) == [("big.iso", None), ("a.txt", TEXT), ("next.iso", None)]


@unpacks
def test_solid_files_after_one_that_cannot_be_read():
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW}
    part2 = rar5(lines5("big.iso", flags=0x08), lines5("b", **follows), lines5("c", **follows), lines5("d"), A)
    assert read(part2) == [("big.iso", None), ("b", None), ("c", None), ("d", LINES), ("a.txt", TEXT)]
    assert notes(part2)[1:] == [f"{n}: {ORPHAN}" for n in "bc"]
    data = rar5(lines5("a", packed=PACKED5[:20]), lines5("b", **follows), lines5("c", **follows),
                lines5("d", extra=LOCKED5), A)
    assert notes(data) == ["a: unreadable: its data makes no sense", f"b: {ORPHAN}", f"c: {ORPHAN}",
                           "d: password-protected"]
    data = rar5(lines5("a", extra=LOCKED5), lines5("b", **follows), lines5("c", extra=LOCKED5, **follows),
                lines5("d", **follows))
    assert notes(data) == ["a: password-protected", f"b: {ORPHAN}", "c: password-protected", f"d: {ORPHAN}"]
    # One that breaks behind the part that is read.
    data = rar5(lines5("a", 3, packed=lines5("", 2).data[:58] + bytes(58)), lines5("b", **follows))
    assert notes(data, max_member_bytes=2047) == ["a: larger than 0 MiB, skipped", f"b: {ORPHAN}"]


@unpacks
@pytest.mark.parametrize("bad, own", [
    ({"packed": bytes(9)}, False), ({"packed": bytes(16), "extra": LOCKED5}, False), ({"flags": 8}, False),
    ({"info": NORMAL | 2}, False), ({"flags": 8}, True), ({"info": NORMAL | 2}, True)],
    ids=["broken", "locked", "begun", "newer", "begun, not solid", "newer, not solid"])
def test_solid_files_that_do_without_one_in_front(bad, own):
    """What WinRAR can't unpack leaves nothing behind, and it goes on with the next file."""
    follows, info = {"info": NORMAL | SOLID | 3 * WINDOW}, bad.get("info", NORMAL)
    data = rar5(lines5("a", **bad), lines5("b", **follows), lines5("c", packed=NEXT5, **follows))
    assert read(data) == [("a", None), ("b", LINES), ("c", LINES)] and len(notes(data)) == 1
    data = rar5(lines5("a"), lines5("b", **{**bad, "info": info if own else info | SOLID}),
                lines5("c", packed=NEXT5, **follows))
    assert read(data) == [("a", LINES), ("b", None), ("c", LINES)] and len(notes(data)) == 1


@unpacks
def test_unchecked_files_behind_one_that_cannot_be_read():
    """Nothing says whether they are right, so what comes out of them is taken."""
    data = rar5(lines5("a", packed=bytes(9)), lines5("b", size=5000, about=0, info=NORMAL | SOLID))
    _, b = members(data)
    assert (b.data, b.damage) == (LINES, "only its first 2,048 bytes could be read")
    for kw in {"about": 0}, {}:
        data = rar5(lines5("a", packed=bytes(9)), lines5("b", info=NORMAL | SOLID, **kw))
        assert notes(data, max_member_bytes=1000)[1:] == ["b: larger than 0 MiB, skipped"]
    # The same goes for one that breaks off, if it only follows an unchecked one.
    _, b = members(rar5(lines5("a", about=0), lines5("b", 3, packed=lines5("", 3).data[:-30], info=NORMAL | SOLID)))
    assert (b.data, b.damage) == (LINES * 2, "only its first 4,096 bytes could be read")


@unpacks
def test_solid_files_behind_an_older_version(monkeypatch):
    """WinRAR passes over it, if the archive isn't marked as solid, so the next file builds on the one in front of it.
    Other programs don't."""
    follows, older = {"packed": NEXT5, "info": NORMAL | SOLID}, {"extra": record(4, number(0) + number(1))}
    for info in NORMAL, NORMAL | SOLID:
        half = lines5("b", packed=PACKED5[:30] + bytes(28), info=info, **older)
        a, _, c, *_ = members(rar5(lines5("a"), half, lines5("c", **follows)))
        assert (a.data, c.name, c.data, c.damage) == (LINES, "c", LINES, "")
        for flags in 0, 4:
            data = rar5(lines5("a", packed=bytes(9)), lines5("b", info=info, **older), lines5("c", **follows),
                        main=block5(1, number(flags)))
            assert {("b", LINES), ("c", LINES)} <= set(read(data))
    data = rar5(lines5("a"), lines5("b", **follows, **older), lines5("c", **follows))
    assert read(data)[:3] == [("a", LINES), ("b", LINES), ("c", LINES)]
    data = rar5(lines5("a", extra=LOCKED5), lines5("b", **follows, **older), lines5("c", **follows))
    assert set(notes(data)[1:]) == {f"b: {ORPHAN}", f"c: {ORPHAN}"}
    # In an archive marked as solid, WinRAR unpacks it, too, also in the data of a folder.
    data = rar5(folder5("docs", lines5("b", **older), lines5("c", **follows)), main=block5(1, number(4)))
    assert read(data) == [("b", LINES), ("c", LINES)]
    # Going both ways counts as work.
    monkeypatch.setattr(rar, "WORK", 4 << 20)
    data = rar5(lines5("a"), *[lines5("b", **follows)] * 500, *[lines5("c", **follows, **older)] * 500)
    assert notes(data, max_members=9)[0] == "too many headers: the rest is not read"


@unpacks
def test_a_libarchive_that_does_not_know_rar_5(monkeypatch):
    monkeypatch.setitem(libarchive.FORMATS, "rar", (libarchive.FORMATS["rar"][0], []))
    follows = {"packed": NEXT5, "info": NORMAL | SOLID}
    a, b, c = members(rar5(lines5("a"), lines5("b", **follows), B))
    assert (a.data, b.data, c.data) == (None, None, TEXT) and a.note.startswith("unreadable: ") and b.note == a.note


def test_locked_files():
    same = record(1, number(1 << 32) + LOCKED5[3:])         # WinRAR cuts the version of the encryption to 32 bits
    for data in (rar5(file5("x", TEXT, extra=LOCKED5), B), rar3(file3("x", TEXT, flags=4), B3),
                 rar5(file5("x", TEXT, extra=same), B)):
        assert [(m.name, m.data, m.encrypted, m.note) for m in members(data)] == [
            ("x", None, True, "password-protected"), ("b.txt", TEXT, False, None)]
    for data in (FIVE + bytes(block5(4, number(0) * 2 + bytes(17))) + bytes(99), rar3(flags=0x80) + bytes(99)):
        assert [(m.name, m.encrypted, m.note) for m in members(data)] == [
            ("", True, "password-protected, even the member names")]


@unpacks
def test_files_that_only_claim_to_be_locked():
    """WinRAR doesn't know this kind of encryption. It says so, and unpacks them as if there were none."""
    claim = record(1, number(1) + LOCKED5[3:])
    data = rar5(file5("x", PDF, extra=claim), lines5("y", extra=claim), B)
    assert read(data) == [("x", PDF), ("y", LINES), BOTH[1]] and not any(m.encrypted for m in members(data))
    # But then these may be encrypted all the same.
    data = rar5(file5("x", PDF, crc=1, extra=claim), lines5("y", packed=bytes(PACKED5[::-1]), extra=claim), B,
                stream5(":s", TEXT, crc=1, extra=claim))
    assert [(m.name, m.stream, m.data, m.encrypted, m.note, m.damage) for m in members(data)] == [
        ("x", "", None, True, "password-protected", ""), ("y", "", None, True, "password-protected", ""),
        ("b.txt", "", TEXT, False, None, ""), ("b.txt:s", ":s", None, True, "password-protected", "")]


def test_records_about_encryption_that_do_not_count():
    """One that is longer than the header, one that is a part of the name, and one behind the end of the records."""
    about = number(4) + number(len(TEXT)) + number(0) + struct.pack("<I", zlib.crc32(TEXT)) + number(0) * 2
    in_name = block5(2, about + number(1 + len(LOCKED5)) + b"x", TEXT, extra=LOCKED5)
    for data in (rar5(file5("x", TEXT, extra=number(200) + LOCKED5[1:]), B), rar5(in_name, B),
                 rar5(file5("x", TEXT, extra=b"\0" + LOCKED5), B)):                # WinRAR stops at an empty one
        assert [(m.name[:1], m.data, m.encrypted) for m in members(data)] == [("x", TEXT, False), ("b", TEXT, False)]


def test_folders_and_links(scanner, tmp_path):
    for data in (rar5(folder5("dir"), A), rar3(folder3("dir"), A3)):
        assert read(data) == BOTH[:1] and found(scan(scanner, tmp_path, data)) == {}
    # A link's name is still checked. What it leads to isn't in it, or stands under another name.
    linked = rar5(*(link5(f"l{kind}", kind, "a.txt") for kind in range(1, 6)), A)
    assert read(linked) == [(f"l{kind}", None) for kind in range(1, 6)] + BOTH[:1] and notes(linked) == []
    # RAR 3 has the target as the link's data.
    assert read(rar3(file3("l", b"a.txt", host=3, mode=0xA1FF))) == [("l", b"a.txt")]
    assert read(rar3(file3("l", host=3, mode=0xA1FF))) == [("l", None)]
    # These two are no links, but empty files: a mode that isn't one of Unix, and one of another kind.
    assert read(rar3(file3("l", host=2, mode=0xA1FF))) == read(rar3(file3("l", host=3, mode=0x61FF))) == [("l", b"")]
    # WinRAR doesn't go into a link that is marked as a folder, nor into a file that only has a folder's attributes.
    for kw in {"flags": 0xE0, "host": 3, "mode": 0xA1FF}, {"mode": 0x10}:
        data = rar3(A3, file3("x", bytes(file3("cv.pdf", PDF)), **kw), B3)
        assert [name for name, _ in read(data)] == ["a.txt", "x", "b.txt"]
    # Windows links to folders are marked as folders, too.
    assert read(rar5(link5("dir", 3, "C:/x", folder5), A)) == [("dir", None)] + BOTH[:1]


def test_files_that_look_like_links():
    """In RAR 5 a link has no data. If it has some, WinRAR passes over them, but 7-Zip may unpack them. And if the name
    of the target makes no sense, or the kind of link is 0, WinRAR does so, too."""
    def redirect(kind: int, length: int) -> bytes:
        return record(5, number(kind) + number(0) + number(length) + b"x")
    for kind, length in ((2, 1), (9, 1), (2, 0), (2, 0x10000), (1 << 32, 1), (0, 1)):
        assert read(rar5(A, file5("x", PDF, extra=redirect(kind, length)), B)) == [BOTH[0], ("x", PDF), BOTH[1]]
        if (kind, length) not in ((2, 1), (9, 1)) and libarchive.available("rar"):      # the next file can build on it
            data = rar5(lines5("a", extra=redirect(kind, length)), lines5("b", packed=NEXT5, info=NORMAL | SOLID))
            assert read(data) == [("a", LINES), ("b", LINES)]


@unpacks
def test_links_with_data_in_a_solid_archive():
    """WinRAR doesn't unpack them, so the files behind them build on the ones in front."""
    for link in ({"packed": NEXT5, "info": NORMAL | SOLID}, {"packed": bytes(9)}):
        data = rar5(lines5("a"), link5("l", 2, "a", lines5, **link), lines5("b", packed=NEXT5, info=NORMAL | SOLID))
        assert [(m.name, m.data) for m in members(data) if m.name != "l"] == [("a", LINES), ("b", LINES)]


@unpacks
def test_an_empty_file_in_a_solid_archive():
    """RAR only stores empty files, but the next one can be unpacked also if it doesn't."""
    follows = {"info": NORMAL | SOLID}
    for kw, damage in (({}, ""), ({"size": 5000}, "a size or checksum about it is wrong"), ({"extra": LOCKED5}, "")):
        data = rar5(lines5("a"), file5("e", packed=b"", **kw, **follows), lines5("b", packed=NEXT5, **follows))
        a, e, b = members(data)
        assert (a.data, e.damage, b.data, b.damage) == (LINES, damage, LINES, "")
    # In RAR 3 only the first one can be unpacked, but one without data doesn't count.
    assert read(rar3(file3("e", method=3), lines3("a", flags=0x90))) == [("e", b""), ("a", LINES)]


@pytest.mark.parametrize("name, sample", [
    ("dir/ä€漢.txt", rar5(file5("dir/ä€漢.txt", TEXT))),
    ("dir/ä€漢.txt", rar3(file3(data=TEXT, **unicode3("dir\\ä€漢.txt")))),
    ("dir/a.txt", rar3(file3("dir\\a.txt", TEXT))),
    ("ä.txt", rar3(file3("ä.txt".encode(), TEXT, flags=0x200))),        # UTF-8, as RAR for Unix wrote it
    ("ä.txt", rar3(file3("ä.txt".encode("cp437"), TEXT))),
    ("a.exe", rar3(file3(b"a.exe\0.txt", TEXT))),
    ("a.txt", rar5(file5(b"a.txt\0.exe", TEXT))),
    # WinRAR ends a name at what isn't UTF-8, but takes letters that are written in more bytes than they need.
    ("a.exe", rar5(file5(b"a.exe\xff.txt", TEXT))),
    ("a.exe", rar5(file5(b"a.exe\xc3.txt", TEXT))),
    ("a.exe", rar5(file5(b"\xe0\x81\xa1.e\xc1\xb8e", TEXT))),
    ("a.exe", rar5(file5(b"a.exe\xc0\x80.txt", TEXT))),
    ("ä\U0001F600.exe", rar5(file5(b"\xc3\xa4\xed\xa0\xbd\xed\xb8\x80.\xc1\xa5xe\xf8.txt", TEXT))),
    ("a.exe", rar5(file5(b"a.\xf7\xbf\xbf\xbf\xc1\xa5xe", TEXT))),
    ("\U0001F600.exe", rar5(file5(b"\xf0\x9f\x98\x80.\xc1\xa5xe", TEXT)))])
def test_names(name, sample):
    assert read(sample) == [(name, TEXT)]


@pytest.mark.parametrize("plain, coded, name", [
    (b"????", b"\x04\x15" b"1\x38\x3d\x3e", "1ино"),                 # a low byte, then three with the high byte 4
    (b"??.exe", b"\x04\xac" b"\x38\x04" b"\xac\x20" b"\x02", "и€.exe"),            # two whole letters, 4 plain ones
    (b"abc.exe", b"\x04\xf0" b"\x81\xd0" b"\x02", "бвг.exe"),        # 3 letters plus D0, with the high byte 4
    (b"\xf0\xf1.exe", b"\x04\xf0" b"\x80\x40" b"\x02", "аб.exe"),
    (b"cv.exe", b"\x04\xc0" b"\x7f" b".txt", "cv.exe"),                # more letters than the plain name has
    (b"cv.exe", b"\x04\xc0" b"\x05" b".txt", "cv.exe"),
    (b"cv.exe", b"\x04\xea" b"\x04" b"s", "cv.exe"),                   # half a letter at the end
    (b"cv.exe.txt", b"\x04\xf0" b"\x04" b"\x82", "cv.exe"),           # it doesn't say how much to add
    (b"cv.exe", b"\x04\x00" b"a\0bc", "a"),
    (b"cv.exe", b"\x04", "cv.exe")])
def test_unicode_names_of_old_archives(plain, coded, name):
    """UnRAR, too, reads them like this."""
    assert read(rar3(file3(plain + b"\0" + coded, TEXT, flags=0x200))) == [(name, TEXT)]


@unpacks
def test_old_files_packed_in_other_ways():
    data = rar3(lines3("a", method=1), lines3("b", method=2), file3("c", TEXT, version=20),
                file3("d", TEXT, version=36))
    assert read(data) == [("a", LINES), ("b", LINES), ("c", TEXT), ("d", TEXT)]


@unpacks
def test_files_with_the_same_name_are_told_apart():
    assert read(rar5(file5("a", b"1"), lines5("a"), file5("a", b"2"))) == [("a", b"1"), ("a", LINES), ("a", b"2")]


# ---------------------------------------------------------------- what other readers give up at

STRANGE = {
    "unknown block": rar5(A, block5(6), B),
    "unknown block with data": rar5(A, block5(6, data=b"x" * 50), B),
    "unknown block first": FIVE + bytes(block5(9)) + rar5(A, B)[8:],
    "unknown block, RAR 3": rar3(A3, block3(0x7F), B3),
    "unknown system": rar5(file5("a.txt", TEXT, host=7), B),
    "unknown hash": rar5(file5("a.txt", TEXT, extra=record(2, b"\x05" + bytes(8))), B),
    "unknown record": rar5(file5("a.txt", TEXT, extra=record(99, b"x")), B),
    "broken records": rar5(file5("a.txt", TEXT, extra=b"\x00\x7f\x01"), B),
    "record longer than the header": rar5(file5("a.txt", TEXT, extra=b"\x7f\x05"), B),
    "RAR 7's record about the archive": rar5(A, B, main=block5(1, number(0), extra=record(2, b"\x01\x03abc"))),
    "file version": rar5(file5("a.txt", TEXT, extra=record(4, b"\x00\x00")), B),
    "stored by a later version": rar5(file5("a.txt", TEXT, info=9), B),
    "time in the header": rar5(file5("a.txt", TEXT, about=6), B),
    "numbers with idle bytes": rar5(block5(3, number(0) + number(0, 9) + number(0), b""), A, B),
    "size of more than 64 bits": rar5(A, block5(9, number((1 << 64) + 4), flags=6), Block(b"data"), B),
    "unknown block with data, RAR 3": rar3(A3, block3(0x7F, 0x8000, struct.pack("<I", 9), b"some data"), B3),
    "recovery record, RAR 3": rar3(A3, block3(0x78, 0x100, struct.pack("<I", 9) + b"\1" * 40, b"some data"), B3),
    "longer main header, RAR 3": OLD + bytes(block3(0x73, 0x8000, struct.pack("<I", 17) + b"more")) + rar3(A3, B3)[20:],
    "comment, RAR 3": rar3(A3, block3(0x75, 0x8000, struct.pack("<I", 17) + bytes(6)), B3),
    "header that is too short": rar3(A3, block3(0x74, 0x8000, b"\x05\x00"), B3),
    "two main headers": rar5(A, block5(1, number(0)), B),
    "no main header": FIVE + bytes(A) + bytes(B) + bytes(block5(5, number(0))),
}


@pytest.mark.parametrize("name", STRANGE)
def test_files_are_read_past_it(name):
    assert read(STRANGE[name]) == BOTH


def test_headers_that_make_no_sense():
    """WinRAR stops there, too."""
    short = [Block(struct.pack("<I", zlib.crc32(raw)) + raw) for raw in (b"\1\2", b"\x80\x80\0")]
    for block in Block(bytes(20)), *short, block5(6, number(500), flags=1), block5(6, number(8), flags=1):
        assert read(rar5(A, block, B)) == BOTH[:1]
        assert notes(rar5(A, block, B)) == ["a header makes no sense: the rest of the archive is not read"]
    data = rar3(A3, Block(struct.pack("<HBHH", 0, 0x74, 0, 6) + bytes(20)), B3)
    assert read(data) == BOTH[:1] and notes(data) == ["a header makes no sense: the rest of the archive is not read"]
    for rest in b"\x12\x34\x56", struct.pack("<HBHH", 0, 0x74, 0, 500) + bytes(30):
        data = rar3(A3, end=False) + rest
        assert read(data) == BOTH[:1] and notes(data) == ["the end of the archive is missing"]


def test_old_blocks_that_do_not_say_that_they_have_data():
    """WinRAR knows that these kinds of blocks have some."""
    def unmarked(b: Block) -> Block:
        return block3(b.head[2], int.from_bytes(b.head[3:5], "little") & 0x7FFF, b.head[7:], b.data)
    recovery = block3(0x78, 0, struct.pack("<I", 9) + bytes(12), b"some data")
    data = rar3(unmarked(file3("x", PDF)), unmarked(stream3(":s", TEXT)), unmarked(stream2(":t")), recovery, B3)
    assert read(data) == [("x", PDF), ("x:s", TEXT), ("x:t", None), BOTH[1]]


def test_old_files_of_4_gb_and_more():
    """They have the upper halves of their sizes in a place of their own."""
    data = rar3(file3("x", PDF, high=(0, 0)), stream3(":s", TEXT, high=(0, 0)), B3)
    assert read(data) == [("x", PDF), ("x:s", TEXT), BOTH[1]]
    for name, block in ("x", file3("x", PDF, high=(1, 0))), ("a.txt:s", stream3(":s", PDF, high=(1, 0))):
        data = rar3(A3, block, B3)
        assert read(data)[-1] == (name, PDF) and notes(data) == ["the end of the archive is missing"]
    unknown = 0xFFFFFFFF
    for size, high, right in ((None, (0, 1), False), (unknown, (0, 0), False), (unknown, (0, unknown), True),
                              (unknown, (), True)):
        x, b = members(rar3(file3("x", PDF, size=size, high=high), B3))
        assert (x.data, x.damage == "", b.data) == (PDF, right, TEXT)


def test_a_file_without_a_data_area_is_empty():
    assert read(rar5(file5("a", area=False), B)) == [("a", b""), BOTH[1]]


def test_long_names():
    assert read(rar5(file5("n" * 3000 + ".txt", TEXT), B)) == [("n" * 3000 + ".txt", TEXT), BOTH[1]]
    assert read(rar5(file5("n" * 70_000 + ".txt", TEXT), B)) == [("n" * 0x10000, TEXT), BOTH[1]]        # as in WinRAR


def test_blocks_no_version_of_rar_writes_are_reported(scanner, tmp_path):
    for name in ("unknown block", "unknown block, RAR 3"):
        rep = scan(scanner, tmp_path, STRANGE[name])
        assert found(rep) == {HIDES: 2} and detail(rep, HIDES) == "it has a block of an unknown kind; read all the same"
    for name in ("RAR 7's record about the archive", "file version", "two main headers", "longer main header, RAR 3"):
        assert found(scan(scanner, tmp_path, STRANGE[name])) == {}
    # A new kind of block that older programs may pass over says so.
    assert found(scan(scanner, tmp_path, rar5(A, block5(6, flags=4), B))) == {}
    assert found(scan(scanner, tmp_path, rar3(A3, block3(0x7F, 0x4000), B3))) == {}
    # One that is damaged says nothing about its kind.
    assert found(scan(scanner, tmp_path, rar5(A, block5(6, crc=1), B))) == {ODD: 1}
    assert found(scan(scanner, tmp_path, rar5(A, block5(6), file5("b.txt", TEXT, head_crc=1)))) == {HIDES: 2, ODD: 1}


@pytest.mark.parametrize("archive", [
    rar5(A, file5("x", PDF, kind=(1 << 32) + 2), B),
    rar3(A3, file3("x", PDF, kind=2), B3)], ids=["RAR 5", "RAR 3"])
def test_files_that_only_winrar_finds(scanner, tmp_path, archive):
    """It keeps only half of the number that says what kind of block it is, and takes RAR 5's numbers in older
    archives, too. Others give up there."""
    assert read(archive) == [BOTH[0], ("x", PDF), BOTH[1]]
    rep = scan(scanner, tmp_path, archive)
    assert found(rep) == {SWAPPED: 4}
    assert detail(rep, SWAPPED) == '"x" stands in a block that only WinRAR takes for a file'


def test_a_file_that_only_winrar_finds_with_a_usual_copy(scanner, tmp_path):
    """The other programs go by the header."""
    odd = file5("x", PDF, kind=(1 << 32) + 2)
    usual = odd.head[4:].replace(number((1 << 32) + 2), number(2, 5))
    data = quick_open([A, odd, B], {1: struct.pack("<I", zlib.crc32(usual)) + usual})
    assert read(data) == [BOTH[0], ("x", PDF), BOTH[1]] and found(scan(scanner, tmp_path, data)) == {SWAPPED: 4}


def test_damage_that_makes_a_file_look_so_is_no_alarm(scanner, tmp_path):
    data = rar3(file3("a.txt", TEXT, kind=2, head_crc=1), B3)
    assert read(data) == BOTH and found(scan(scanner, tmp_path, data)) == {ODD: 1}


def test_other_blocks_that_only_winrar_knows(scanner, tmp_path):
    old, end = A3, block3(5, 0x4000)
    for data, inside_it in (
            (rar5(A, stream5(":s", PDF, kind=(1 << 32) + 3)), BOTH[:1] + [("a.txt:s", PDF)]),
            (rar3(old, stream3(":s", PDF, kind=3)), BOTH[:1] + [("a.txt:s", PDF)]),
            (rar5(A, block5((1 << 32) + 5, number(0)), B), BOTH[:1]), (rar3(old, end, B3), BOTH[:1]),
            (FIVE + bytes(block5((1 << 32) + 1, number(0))) + rar5(A)[16:], BOTH[:1]),
            (OLD + bytes(block3(1, 0, bytes(6))) + bytes(old) + bytes(end), BOTH[:1])):
        assert read(data) == inside_it and found(scan(scanner, tmp_path, data)) == {HIDES: 2}
    locked = rar5(A, block5((1 << 32) + 4, number(0) * 2 + bytes(17)), bytes(99))
    assert read(locked) == BOTH[:1] and [m.encrypted for m in members(locked) if not m.name and not m.finding] == [True]


def test_an_archive_that_does_not_begin_right(scanner, tmp_path):
    for data in (STRANGE["no main header"], rar5(A, B, main=block5(1, number(0), crc=1)),
                 rar3(A3, B3)[:7] + bytes(A3) + bytes(B3)):
        rep = scan(scanner, tmp_path, data)
        assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", "b.txt"] and rep.unscanned == []
        assert detail(rep, ODD) == "its main header is missing or damaged; read all the same"
    for data in (FIVE + bytes(range(256)), FIVE, FIVE + bytes(100), OLD, OLD + b"\x12\x34\x7b\0\0\x07\0",
                 b"Rar!\x1a\x07\x02\0" + bytes(100)):
        rep = scan(scanner, tmp_path, data)
        assert found(rep) == {}
        assert rep.unscanned == ["RAR archive without a readable main header: nothing in it could be read"]


def test_empty_archives(scanner, tmp_path):
    for data in (rar5(), rar3(), rar3(end=False)):
        rep = scan(scanner, tmp_path, data)
        assert found(rep) == {} and rep.unscanned == [] and rep.children == []


def test_damaged_headers(scanner, tmp_path):
    for data in (rar5(file5("a.txt", TEXT, head_crc=1), B), rar3(file3("a.txt", TEXT, head_crc=1), B3)):
        rep = scan(scanner, tmp_path, data)
        assert read(data) == BOTH and found(rep) == {ODD: 1}
        assert detail(rep, ODD) == "a header's checksum is wrong; read all the same"


def test_old_headers_whose_checksum_leaves_something_out():
    """RAR 2 put comments into headers and left them out of the checksum, and didn't fill in one for a signature."""
    comment = bytes(block3(0x75, fields=bytes(6) + b"packed comment"))
    first, body = file3("a.txt", TEXT, flags=8)
    first = first[:5] + struct.pack("<H", len(first) + len(comment)) + first[7:]
    first = struct.pack("<H", zlib.crc32(first[2:]) & 0xFFFF) + first[2:]
    main = struct.pack("<BHH", 0x73, 2, 13 + len(comment)) + bytes(6)
    main = struct.pack("<H", zlib.crc32(main) & 0xFFFF) + main
    # A comment in a block of its own, somebody's name, access rights, and a signature.
    more = [Block(bytes(block3(0x75, fields=bytes(6)))[:5] + b"\x11\0" + bytes(10)),
            block3(0x76, fields=b"author", crc=0), stream2("", kind=0x101, crc=0),
            block3(0x79, fields=b"signature", crc=0)]
    head = more[0].head
    more[0] = Block(struct.pack("<H", zlib.crc32(head[2:13]) & 0xFFFF) + head[2:])
    data = OLD + main + comment + first + comment + body + b"".join(map(bytes, more)) + bytes(B3)
    assert read(data) == BOTH and not [m for m in members(data) if m.finding or m.note]


# ---------------------------------------------------------------- damage, and sizes that lie

@unpacks
def test_one_damaged_file_does_not_keep_the_others_from_being_read():
    bad5, bad3 = PACKED5[:9] + b"\xff" * 30 + PACKED5[39:], PACKED3[:20] + b"\xff" * 30 + PACKED3[50:]
    for data in (rar5(lines5("bad", packed=bad5), lines5("good")), rar3(lines3("bad", packed=bad3), lines3("good"))):
        got = members(data)
        assert [m.name for m in got] == ["bad", "good"] and (got[1].data, got[1].damage) == (LINES, "")
        assert got[0].damage or got[0].note.startswith("unreadable")
    for kw in ({}, {"about": 0}):                                   # with a checksum and without one
        bad, b = members(rar5(lines5("bad", packed=bytes(9), **kw), B))
        assert (bad.data, b.data) == (None, TEXT) and bad.note.startswith("unreadable"), kw


@unpacks
def test_a_wrong_checksum(scanner, tmp_path):
    for data in (rar5(file5("x", TEXT, crc=1)), rar3(file3("x", TEXT, crc=1)), rar5(lines5("x", crc=1)),
                 rar3(lines3("x", crc=1))):
        rep = scan(scanner, tmp_path, data)
        assert inside(rep)["x"].size in (len(TEXT), len(LINES)) and found(rep) == {DAMAGED: 1}
        assert detail(rep, DAMAGED) == "1, e.g. x: a size or checksum about it is wrong" and rep.unscanned == []


@unpacks
@pytest.mark.parametrize("make, more", [
    (lines5, 1 << 40), (lines5, 5000), (lines5, (1 << 64) - 1), (lines3, 0xFFFFFFFE), (lines3, 5000)])
def test_a_size_that_is_too_large(make, more):
    """WinRAR takes what is there and gives no warning."""
    archive = rar5 if make is lines5 else rar3
    x, = members(archive(make("x", size=more)))
    assert (x.data, x.damage, x.bomb) == (LINES, "a size or checksum about it is wrong", 0)


@unpacks
def test_a_size_that_is_too_small():
    """WinRAR gives a warning, but may have written more than that by then."""
    for size in (0, 1, 100, 2047):
        for data in (rar5(lines5("x", size=size), B), rar3(lines3("x", size=size), B3)):
            got = members(data)
            assert [(m.name, m.data) for m in got] == [("x", LINES), BOTH[1]], size
            assert got[0].damage == "a size or checksum about it is wrong"


@unpacks
def test_files_that_claim_to_be_empty():
    """Without a checksum, or with the one of an empty file, too."""
    for data in (rar5(lines5("x", size=0, crc=0), B), rar5(lines5("x", size=0, about=0), B),
                 rar3(lines3("x", size=0, crc=0), B3)):
        got = members(data)
        assert [(m.name, m.data) for m in got] == [("x", LINES), BOTH[1]]
        assert got[0].damage == "a size or checksum about it is wrong"


# These are BLAKE2sp hashes, as 7-Zip gives them. RAR can take them in place of its usual checksums.
HASHES = {TEXT: "aefb3f2615ec2ad5cd9ffd566b381dc9fcabb68119c22e53dcf826cc0a878baf",
          LINES[:65]: "115faab02231203ffae4c1c2e953bfefbf5f9c60ad7adc80f501e14227d6f192",
          LINES: "7cd5c1ac31f0cf58844a57fb9072c44768dbea1456e37c21e491f4853982ede0"}


def hashed(contents: bytes, kind: int = 0) -> dict:
    return {"about": 0, "extra": record(2, number(kind) + bytes.fromhex(HASHES[contents]))}


@unpacks
def test_blake2_hashes():
    x, y, z = members(rar5(lines5("x", **hashed(LINES)), file5("y", TEXT, **hashed(TEXT)), file5("z", TEXT, about=0)))
    assert (x.data, y.data, z.data) == (LINES, TEXT, TEXT) and not (x.damage or y.damage or z.damage)
    x, = members(rar5(file5("x", LINES[:65], **hashed(LINES[:65]))))
    assert x.data == LINES[:65] and not x.damage
    x, = members(rar5(lines5("x", **hashed(TEXT, kind=1))))             # an unknown kind of hash
    assert x.data == LINES and not x.damage
    cut = record(2, number(0) + bytes(20))                              # with a CRC-32 that is right, but doesn't count
    for bad in (lines5("x", **hashed(TEXT)), file5("x", LINES, **hashed(TEXT)), lines5("x", size=5, **hashed(LINES)),
                file5("x", LINES, extra=cut),
                lines5("x", size=0, **hashed(LINES)), lines5("x", size=5000, **hashed(LINES)),
                lines5("x", size=5, **hashed(LINES, kind=1))):          # an unknown kind of hash
        x, b = members(rar5(bad, B))
        assert (x.data, x.damage, b.data) == (LINES, "a size or checksum about it is wrong", TEXT)


@unpacks
def test_solid_files_with_blake2_hashes(opened):
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW, **hashed(LINES)}
    got = members(rar5(lines5("a", **hashed(LINES)), *(lines5(name, **follows) for name in "bcd")))
    assert [(m.name, m.data, m.damage) for m in got] == [(name, LINES, "") for name in "abcd"] and len(opened) == 1


@unpacks
def test_what_libarchive_is_given(opened):
    """A plain archive for each run of files that build on each other. They get the largest window that one of them
    needs, but no larger one than for all that should come out of them."""
    follows, large = {"packed": NEXT5, "info": NORMAL | SOLID}, NORMAL | 15 * WINDOW
    data = rar5(lines5("a", 512, info=NORMAL), lines5("b", packed=NEXT5, info=follows["info"] | 2 * WINDOW),
                lines5("c", **follows), lines5("d", 512, info=NORMAL), lines5("e", 512, info=large),
                lines5("f", info=large), lines5("g", info=large, about=0), lines5("h", 129, info=large),
                lines5("i", 512, info=large), lines5("j", 512, info=NORMAL | SOLID))
    times = {"a": 512, "b": 1, "c": 1, "d": 512, "e": 512, "f": 1, "g": 1, "h": 129, "i": 512, "j": 512}
    assert read(data) == [(name, LINES * n) for name, n in times.items()]
    given = [rar._Walk(memoryview(plain), 0, Work(1 << 20)).go() for plain in opened]
    assert [(walk.solid, [(f.name, f.window, f.solid) for f in walk.files]) for walk in given] == [
        (True, [("0", 2, False), ("1", 2, True), ("2", 2, True)]),
        *((False, [("0", n, False)]) for n in (1, 3, 0, 9, 2)), (True, [("0", 4, False), ("1", 4, True)])]
    assert read(rar3(lines3())) == [("lines.txt", LINES)]
    with libarchive.Reader(opened[-1], "rar") as reader:
        assert [entry.read(9999) for entry in reader.entries()] == [LINES]          # nothing in it is wrong


@unpacks
def test_what_is_right_is_unpacked_only_once(opened):
    """Even if libarchive finds something wrong, such as a size."""
    follows = {"packed": NEXT5, "info": NORMAL | SOLID}
    for data, times in ((rar5(lines5("a"), lines5("b", **follows), lines5("c", **follows)), 1), (rar3(lines3("a")), 1),
                        (rar5(lines5("a", size=5000), lines5("b", **follows), lines5("c", **follows)), 2),
                        (rar3(lines3("a", size=5000)), 1), (rar5(lines5("a", about=0), lines5("b", **follows)), 2)):
        opened.clear()
        assert {body for _, body in read(data)} == {LINES} and len(opened) == times
    # What can't be read, or is too large, isn't tried in the same way again, nor are locked files tried at all.
    locked = lines5("b", packed=bytes(9), extra=LOCKED5, info=NORMAL | SOLID)
    for data, times in ((rar5(lines5("a", packed=bytes(9), about=0)), 1), (rar5(lines5("a", crc=1)), 1),
                        (rar5(lines5("a"), locked, lines5("c", **follows)), 1)):
        opened.clear()
        read(data, max_member_bytes=1000 if data == rar5(lines5("a", crc=1)) else 1 << 20)
        assert len(opened) == times


@unpacks
def test_solid_files_after_one_with_a_wrong_size():
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW}
    for size in (100, 5000):
        data = rar5(lines5("a", size=size), lines5("b", **follows), lines5("c", size=size, **follows),
                    lines5("d", **follows))
        assert read(data) == [(name, LINES) for name in "abcd"]


@unpacks
def test_packed_data_that_lack_their_end():
    """WinRAR reads on behind their end, and a file whose last bits are zeros is still right."""
    short = {"packed": PACKED5[:-1]}
    assert PACKED5[-1] == 0
    for size in None, 100, 5000, 0:
        data = rar5(lines5("a", **short, size=size), lines5("b", packed=NEXT5, info=NORMAL | SOLID), B)
        assert read(data) == [("a", LINES), ("b", LINES), BOTH[1]]
    a, = members(rar5(lines5("a", **short)))
    assert not a.damage
    more = lines5("a", 3).data
    a, b = members(rar5(lines5("a", 3, packed=more[:-1]), B))       # several blocks
    assert (a.data, a.damage) == (LINES * 3, "")
    for width in 1, 2:                                              # with a longer number for the block's size
        first = bytes((PACKED5[0] | width << 3, PACKED5[1] ^ width << 3, PACKED5[2])) + bytes(width)
        assert read(rar5(lines5("a", packed=(first + PACKED5[3:])[:-1]))) == [("a", LINES)]
    a, b = members(rar5(lines5("a", 3, packed=more[:-30]), B))
    assert (a.data, a.damage, b.data) == (LINES * 2, "only its first 4,096 bytes could be read", TEXT)
    a, b = members(rar3(lines3("a", packed=PACKED3[:-1]), B3))
    assert (a.data, a.damage, b.data) == (LINES, "", TEXT)


@unpacks
def test_solid_files_after_one_whose_size_is_not_known():
    follows = {"packed": NEXT5, "info": NORMAL | SOLID}
    for a in lines5("a", size=0, about=12), lines5("a", about=0):
        data = rar5(a, lines5("b", **follows), lines5("c", **follows, about=0), lines5("d", **follows))
        assert read(data) == [(name, LINES) for name in "abcd"]
    # What is behind one that breaks off may do without it.
    a = lines5("a", 3, packed=lines5("", 3).data[:-30])
    data = rar5(a, lines5("b", info=NORMAL | SOLID), lines5("c", **follows))
    assert read(data) == [("a", LINES * 2), ("b", LINES), ("c", LINES)]


@unpacks
def test_an_unknown_size():
    for data in (rar5(lines5("x", size=0, about=12), B), rar3(lines3("x", size=0xFFFFFFFF), B3)):
        got = members(data)
        assert [(m.name, m.data, m.damage) for m in got] == [("x", LINES, ""), ("b.txt", TEXT, "")]


def test_stored_files_with_a_wrong_size():
    got = members(rar5(file5("more", TEXT, size=1 << 40), file5("less", TEXT, size=5), B))
    assert [(m.name, m.data, bool(m.damage), m.bomb) for m in got] == [
        ("more", TEXT, True, 0), ("less", TEXT[:5], True, 0), ("b.txt", TEXT, False, 0)]


@unpacks
@pytest.mark.parametrize("whole", [
    rar5(A, lines5(), B), rar3(A3, lines3(), B3),
    rar5(A, stream5(":s", TEXT), B), rar3(A3, stream3(":s", TEXT), B3)])
def test_an_archive_that_breaks_off(whole):
    full = read(whole)
    for end in range(8, len(whole)):
        got = members(whole[:end])
        known = [m for m in got if m.name]
        for m, (name, data) in zip(known, full):
            assert m.name == name and (m.data is None or data.startswith(m.data))
            assert m.data == data or m.damage.startswith("only its first") or m.note or not m.data
        whole_ones = [m for m in known if m.data and not m.damage]
        assert len(known) - len(whole_ones) <= 1
        if any(m.damage or m.data is None for m in known):
            assert "the end of the archive is missing" in [m.note for m in got], end


# ---------------------------------------------------------------- limits

@unpacks
def test_limits():
    three = rar5(lines5("a"), file5("b", LINES), lines5("c"))
    assert read(three, max_members=2) == [("a", LINES), ("b", LINES)] and notes(three, max_members=3) == []
    assert notes(three, max_members=2) == ["only the first 2 of 3 members scanned"]
    assert read(three, max_member_bytes=2047) == [("a", None), ("b", None), ("c", None)]
    assert notes(three, max_member_bytes=2047)[0] == "a: larger than 0 MiB, skipped"
    assert read(three, max_member_bytes=2048) == [("a", LINES), ("b", LINES), ("c", LINES)]
    assert read(three, max_total_bytes=5000) == [("a", LINES), ("b", LINES), ("c", None)]
    assert notes(three, max_total_bytes=5000) == ["c: archive size budget used up, skipped"]
    assert notes(rar5(lines5("a"), lines5("b", 2)), max_total_bytes=3000, max_member_bytes=2500) == [
        "b: larger than 0 MiB, skipped"]
    assert notes(rar5(lines5("a", size=0, about=12)), max_member_bytes=2000) == ["a: larger than 0 MiB, skipped"]
    assert notes(rar5(lines5("a")), max_work_bytes=1000) == ["a: not read: more than 0 MiB would have to be unpacked"]
    # Checking whether files are really as large as they say doesn't take all the work that the others need.
    many = rar5(*[lines5("a", 40)] * 100, lines5("b"))
    assert read(many, max_member_bytes=40_000, max_work_bytes=1_000_000)[-1] == ("b", LINES)


@unpacks
def test_solid_files_behind_a_large_one():
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW}
    data = rar5(lines5("a"), lines5("b", **follows), lines5("c", **follows), A)
    assert read(data, max_member_bytes=2047) == [("a", None), ("b", None), ("c", None), ("a.txt", TEXT)]
    assert read(data, max_work_bytes=20_000) == [("a", LINES), ("b", LINES), ("c", None), ("a.txt", TEXT)]
    assert notes(data, max_work_bytes=20_000) == [
        "c: solid archive: reading on would mean unpacking more than 0 MiB, not read"]
    # What was read is kept if there is no room for another try.
    assert read(rar5(lines5("a", size=5000, crc=1)), max_work_bytes=10_000) == [("a", LINES)]
    # A large one without a checksum may have another size than it says. The next one can be read if it doesn't, or
    # if it does without the large one.
    for size, own in ((4096, False), (4096, True), (0, True), (5000, True)):
        a, b = lines5("a", 2, size=size, about=0), lines5("b", **({"info": NORMAL | SOLID} if own else follows))
        assert read(rar5(a, b), max_member_bytes=3000) == [("a", None), ("b", LINES)], (size, own)
    assert notes(rar5(lines5("a", 2, about=8), lines5("b", **follows)), max_member_bytes=3000)[1:] == [f"b: {ORPHAN}"]


@unpacks
def test_large_solid_archives():
    """What is in front of a file is only unpacked again if that is needed, and all of it counts as work."""
    for kw, limit, right in (({}, 9 << 20, 8), ({}, 5 << 20, 4), ({"about": 0}, 9 << 20, 3)):
        data = rar5(lines5("0", 512, **kw), *[lines5(str(n), 512, info=NORMAL | SOLID, **kw) for n in range(1, 8)])
        got = [body == LINES * 512 for _, body in read(data, max_work_bytes=limit)]
        assert got == [True] * right + [False] * (8 - right), (kw, limit)


@unpacks
def test_large_windows_count_as_work():
    """libarchive has to wipe them, which takes about as long as unpacking 1/64 as many bytes."""
    for n, right in ((7, 3), (4, 26)):
        data = rar5(*[lines5("x", size=1 << 17 + n, info=NORMAL | 15 * WINDOW)] * 30)
        got = [body == LINES for _, body in read(data, max_work_bytes=1 << 20)]
        assert got == [True] * right + [False] * (30 - right)


def test_many_blocks_of_packed_data_take_no_time():
    t = time.perf_counter()
    assert read(rar5(lines5("a", packed=bytes(60_000_000))), max_work_bytes=100_000_000) == [("a", None)]
    assert time.perf_counter() - t < 4


@unpacks
def test_many_solid_files_take_no_time():
    data, t = rar5(lines5("a"), *[lines5("b", packed=NEXT5, info=NORMAL | SOLID)] * 9999), time.perf_counter()
    assert read(data, max_work_bytes=100_000) == [("a", None)] + [("b", None)] * 9999
    assert time.perf_counter() - t < 3


@unpacks
def test_large_files():
    for size in (None, 0, 5000, 300_000, 1 << 19, (1 << 20) - 1, (1 << 20) + 1, 1 << 40):
        for kw in ({}, {"about": 0}):
            x, b = members(rar5(lines5("x", 512, size=size, **kw), B))
            assert x.data == LINES * 512 and bool(x.damage) == (size is not None) and b.data == TEXT


@unpacks
def test_what_was_unpacked_in_vain_counts_as_work(monkeypatch):
    """Files of 1 MB that say that they are empty."""
    got = []

    def read_on(self, limit, real=libarchive.Entry.read):
        got.append(real(self, limit))
        return got[-1]
    monkeypatch.setattr(libarchive.Entry, "read", read_on)
    data = rar5(*[lines5("x", 512, size=0, info=NORMAL)] * 100)
    assert read(data, max_work_bytes=700_000) == [("x", None)] * 100 and 400_000 < sum(map(len, got)) < 700_000


@unpacks
def test_bombs():
    small = {"max_member_bytes": 1000, "bomb_bytes": 2000, "max_ratio": 5}
    data = rar5(lines5("x"))
    ratio = 2048 // len(data)
    assert [(m.name, m.bomb, m.note) for m in members(data, **small)] == [
        ("x", 3, f"expands to 0.0 GiB ({ratio}:1), not unpacked"),
        ("", 3, f"the whole archive expands to 0.0 GiB ({ratio}:1); only what fits the limits is read")]
    # What stands in front of the archive doesn't count.
    assert [m.bomb for m in members(bytes(5000) + data, **small) if not m.finding] == [3, 3]
    for kw in {"bomb_bytes": 2049}, {"max_ratio": 100}:
        assert [m.bomb for m in members(data, **{**small, **kw})] == [0]
    # Many files that are small enough are one, too, whether all of them are read or not.
    follows = {"packed": NEXT5, "info": NORMAL | SOLID}
    data = rar5(lines5("a"), *[lines5("b", **follows)] * 99)
    for kw in {}, {"max_work_bytes": 20_000}:
        assert [m.bomb for m in members(data, bomb_bytes=200_000, max_ratio=5, **kw)] == [0] * 100 + [3]
    # A size that is a lie makes no bomb.
    assert [(m.name, m.data, m.bomb) for m in members(rar5(lines5("x", size=1 << 40)))] == [("x", LINES, 0)]


@unpacks
def test_many_files_do_not_stay_open(monkeypatch):
    """Each one that libarchive unpacks takes memory as large as its dictionary."""
    now, most = 0, 0
    enter, leave = libarchive.Reader.__enter__, libarchive.Reader.__exit__

    def opened(self):
        nonlocal now, most
        now += 1
        most = max(most, now)
        return enter(self)

    def closed(self, *exc):
        nonlocal now
        now -= 1
        leave(self, *exc)
    monkeypatch.setattr(libarchive.Reader, "__enter__", opened)
    monkeypatch.setattr(libarchive.Reader, "__exit__", closed)
    follows = {"packed": NEXT5, "info": NORMAL | SOLID | 3 * WINDOW}
    data = rar5(*[lines5("a"), lines5("b", extra=LOCKED5, **follows), lines5("c", **follows), lines5("d"),
                  stream5(":s", LINES, packed=PACKED5, info=NORMAL), lines5("e", **follows)] * 20)
    assert sum(m.data == LINES for m in members(data)) == 100 and most == 2 and now == 0
    few = iter_members(data, "rar", Budget(Limits()))
    next(few)
    assert now == 1
    few.close()
    assert now == 0


def test_folders_whose_data_make_no_sense_take_no_time():
    """Each of them leads to a header of 2 MB, with and without so much data behind it."""
    folders, t = [folder5("docs", b"\xff" * 6 + b"\x7f")] * 75_000, time.perf_counter()
    assert not read(rar5(*folders)) and time.perf_counter() - t < 5
    data, t = rar5(*folders, Block(bytes(2 << 20))), time.perf_counter()
    assert notes(data) == ["too many headers: the rest is not read"] and time.perf_counter() - t < 5


def test_many_ways_through_an_archive_take_no_time(monkeypatch):
    """Folders in each other. Behind the data of each, at another place, stands what looks like a header of 2 MB."""
    monkeypatch.setattr(rar, "WORK", 12 << 20)

    def folder(size: int) -> bytes:
        return block5(2, number(size, 4) + number(1) + number(0) * 4 + number(1) + b"d", flags=2).head
    n = 13_000
    folders = b"".join(folder((n - 1 - i) * len(folder(0)) + 3 * i + 2) for i in range(n))
    data, t = rar5(Block(folders, b"\xff\xff\x7f" * (n + (1 << 20)))), time.perf_counter()
    assert notes(data) == ["too many headers: the rest is not read"] and time.perf_counter() - t < 5


def test_odd_names_count_as_work(monkeypatch):
    monkeypatch.setattr(rar, "WORK", 4 << 20)
    long = file3(data=TEXT, **unicode3("ä" * 15_000))
    for data in rar5(*[file5(b"\xc1\xb8" * 30_000, TEXT)] * 3), rar3(*[long] * 6):
        assert len(read(data)[0][0]) in (30_000, 15_000) and notes(data) == ["too many headers: the rest is not read"]


def test_many_blocks_take_no_time():
    t = time.perf_counter()
    data = rar5(*[block5(3, number(0))] * (1 << 20), A)
    assert notes(data) == ["too many headers: the rest is not read"]
    records = record(99) * 500_000
    data = rar5(*[file5("a.txt", TEXT, extra=records)] * 8)
    assert read(data)[0] == BOTH[0] and notes(data) == ["too many headers: the rest is not read"]
    assert time.perf_counter() - t < 10


# ---------------------------------------------------------------- NTFS streams

@pytest.mark.parametrize("archive", [
    rar5(file5("cv.pdf", PDF), stream5(":notes", TEXT)),
    rar5(file5("cv.pdf", PDF), stream5(":notes", TEXT, short=True)),            # RAR 5.21 and older
    rar5(file5("cv.pdf", PDF), stream5(":notes:$DATA", TEXT, extra=record(3, bytes(9)))),
    rar5(file5("cv.pdf", PDF), stream5(":notes:$data", TEXT)),
    rar5(file5("cv.pdf", PDF), file5(STREAM, TEXT, kind=3, extra=record(7, b":notes") + record(3, bytes(9)))),
    rar3(file3("cv.pdf", PDF), stream3(":notes", TEXT))])
def test_streams_are_read(archive):
    assert read(archive) == [("cv.pdf", PDF), ("cv.pdf:notes", TEXT)]


def test_odd_names_of_streams():
    """The second one is the file itself, and WinRAR doesn't take the first one."""
    data = rar5(A, stream5("s", TEXT), stream5("::$DATA", PDF))
    assert read(data) == [BOTH[0], ("a.txt:s", TEXT), ("a.txt::$DATA", PDF)]
    # A name ends at a zero.
    data = rar3(A3, stream3(":s\0.txt", TEXT), stream2(":t\0.txt"))
    assert read(data) == [BOTH[0], ("a.txt:s", TEXT), ("a.txt:t", None)]


def test_other_blocks_about_a_file_are_no_streams():
    assert read(rar5(A, file5("CMT", TEXT, kind=3), file5("ACL", TEXT, kind=3), B)) == BOTH
    assert read(rar3(A3, stream2("rights", kind=0x104), file3("CMT", TEXT, kind=0x7A), B3)) == BOTH


@unpacks
def test_compressed_streams_are_read():
    for archive in (rar5(file5("cv.pdf", PDF), stream5(":notes", LINES, packed=PACKED5, info=NORMAL | 3 * WINDOW)),
                    rar3(file3("cv.pdf", PDF), stream3(":notes", LINES, packed=PACKED3, method=3, flags=0x80))):
        assert read(archive) == [("cv.pdf", PDF), ("cv.pdf:notes", LINES)]


def test_streams_that_look_like_something_else():
    """Only a file can be a folder or a link. And WinRAR reads "STM" also when it is written in an odd way."""
    link = record(5, number(2) + number(0) + number(1) + b"x")
    odd = file5(b"S\xc1\x94M\xff", PDF, kind=3, extra=record(7, b":u"))
    assert read(rar5(A, stream5(":s", PDF, about=5), stream5(":t", PDF, extra=link), odd)) == \
        [BOTH[0], ("a.txt:s", PDF), ("a.txt:t", PDF), ("a.txt:u", PDF)]


def test_the_names_of_streams_that_cannot_be_read():
    assert read(rar3(file3("cv.pdf", PDF), stream2(":notes"))) == [("cv.pdf", PDF), ("cv.pdf:notes", None)]
    for locked in (rar5(file5("cv.pdf", PDF), stream5(":notes", TEXT, extra=LOCKED5)),
                   rar3(file3("cv.pdf", PDF), stream3(":notes", TEXT, salt=b"8 bytes.", flags=0x404))):
        assert [(m.name, m.encrypted) for m in members(locked)] == [("cv.pdf", False), ("cv.pdf:notes", True)]


def test_a_stream_that_is_written_somewhere_else(scanner, tmp_path):
    for archive in (rar5(file5("cv.pdf", PDF), stream5(f"{UP}updater.lnk", TEXT)),
                    rar3(file3("cv.pdf", PDF), stream3(f"{UP}updater.lnk", TEXT)),
                    rar3(file3("cv.pdf", PDF), stream2(f"{UP}updater.lnk")),
                    rar5(file5("cv.pdf", PDF), stream5(f"{UP}updater.lnk", TEXT, extra=LOCKED5)),
                    rar5(file5("cv.pdf", PDF), stream5(":../../x/updater.lnk", TEXT)),
                    rar5(file5("cv.pdf", PDF), *[stream5(f":{i}\\..\\..\\x.txt", TEXT) for i in range(20)])):
        rep = scan(scanner, tmp_path, archive)
        assert rep.verdict == "malicious" and found(rep)[ESCAPES] == 5
        assert not {CLIMBS, IN_STREAM} & set(found(rep))
    assert detail(rep, ESCAPES) == "20 members, e.g. cv.pdf:0\\..\\..\\x.txt"


def test_programs_in_streams(scanner, tmp_path):
    for name, content in ((":notes", benign_pe()), (":update.exe", TEXT), (":update.js", TEXT),
                          (":update.exe", benign_pe()), (":notes", b"#!/bin/sh\necho hello\n"),
                          (":notes", b'<script>alert("hello")</script>\n'),
                          (":notes", b"L\0\0\0\x01\x14\2\0" + bytes(100))):
        rep = scan(scanner, tmp_path, rar5(file5("cv.pdf", PDF), stream5(name, content)))
        assert found(rep)[IN_STREAM] == 3 and f"cv.pdf{name}" in inside(rep), (name, content)
        assert detail(rep, IN_STREAM) == f"cv.pdf{name}"


def test_streams_that_only_run_elsewhere_are_no_programs(scanner, tmp_path):
    rep = scan(scanner, tmp_path, rar5(A, stream5(":x.desktop", TEXT), stream5(":y.tool", TEXT)))
    assert found(rep) == {} and len(rep.children) == 3


def test_what_streams_hold_is_scanned(scanner, tmp_path):
    rep = scan(scanner, tmp_path, rar5(file5("cv.pdf", PDF), stream5(":notes", EICAR)))
    assert inside(rep)["cv.pdf:notes"].verdict == rep.verdict == "malicious"
    rep = scan(scanner, tmp_path, rar5(file5("cv.pdf", PDF), stream5(":notes", TEXT)))
    assert found(rep) == {} and list(inside(rep)) == ["cv.pdf", "cv.pdf:notes"]


def test_the_mark_of_the_web_is_no_alarm(scanner, tmp_path):
    mark = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/\r\nHostUrl=https://example.com/a.exe\r\n"
    for name in (":Zone.Identifier", ":Zone.Identifier:$DATA"):
        rep = scan(scanner, tmp_path, rar5(file5("setup.exe", benign_pe()), stream5(name, mark)))
        assert not {f.title for f in rep.findings if f.severity > 1} and rep.verdict == "clean"
        assert list(inside(rep)) == ["setup.exe", "setup.exe:Zone.Identifier"]


# ---------------------------------------------------------------- the copies of headers that WinRAR goes by

README, HIDDEN = file5("readme.txt", TEXT), file5("hidden.scr", TEXT)
TWO_LISTS = "it has two lists of its files; WinRAR usually goes by the second, where "


def cover5(b: Block) -> Block:
    """An unknown block that is as long as this one."""
    cover = block5(9, bytes(len(b.head) - len(block5(9, data=b.data).head)), b.data)
    assert len(cover.head) == len(b.head)
    return cover


def test_true_copies_of_headers_change_nothing(scanner, tmp_path):
    blocks = [README, B, stream5(":notes", TEXT)]
    data = quick_open(blocks, {n: b.head for n, b in enumerate(blocks)})
    assert found(scan(scanner, tmp_path, data)) == {}
    assert read(data) == [("readme.txt", TEXT), ("b.txt", TEXT), ("b.txt:notes", TEXT)]


def test_other_names_in_the_copies(scanner, tmp_path):
    data = quick_open([B, README], {0: B.head, 1: HIDDEN.head})
    rep = scan(scanner, tmp_path, data)
    assert found(rep) == {SWAPPED: 4} and list(inside(rep)) == ["b.txt", "hidden.scr", "readme.txt"]
    assert detail(rep, SWAPPED) == TWO_LISTS + '"readme.txt" is "hidden.scr"'


def test_other_names_in_the_copies_of_a_file_that_only_winrar_finds(scanner, tmp_path):
    odd, hidden = (file5(name, TEXT, kind=(1 << 32) + 2) for name in ("readme.txt", "hidden.scr"))
    rep = scan(scanner, tmp_path, quick_open([odd], {0: hidden.head}))
    assert found(rep) == {SWAPPED: 4} and detail(rep, SWAPPED).endswith('"readme.txt" is "hidden.scr"')


def test_other_contents_in_the_copies():
    other = file5("readme.txt", b"other content\r\n..")
    data = quick_open([README, B], {0: bytes(other)})
    assert read(data) == [("readme.txt", b"other content\r\n.."), ("b.txt", TEXT), ("readme.txt", TEXT)]
    assert [m.finding.title for m in members(data) if m.finding] == [SWAPPED]


@unpacks
def test_solid_files_behind_one_that_only_the_copies_show():
    """In other programs, the last file builds on the first one."""
    last = lines5("b", packed=NEXT5, info=NORMAL | SOLID)
    data = quick_open([lines5("a"), lines5("x", packed=bytes(9), kind=3), last], {1: lines5("x", packed=bytes(9)).head})
    assert [name for name, _ in read(data)] == ["a", "x", "b", "b"] and ("b", LINES) in read(data)
    # Or it is the same file, but with other data.
    data = quick_open([lines5("aa"), last], {0: lines5("a", packed=bytes(1) + PACKED5).head})
    assert ("aa", LINES) in read(data) and ("b", LINES) in read(data)


def test_a_file_that_only_the_copies_show():
    """The headers say that it is part of an unknown block."""
    data = quick_open([README, cover5(HIDDEN)], {1: HIDDEN.head})
    assert read(data) == [("readme.txt", TEXT), ("hidden.scr", TEXT)]
    assert [m.finding.title for m in members(data) if m.finding] == [SWAPPED, HIDES]
    data = quick_open([README, HIDDEN], {1: cover5(HIDDEN).head})           # and the other way round
    assert read(data) == [("readme.txt", TEXT), ("hidden.scr", TEXT)]
    assert [(m.finding.title, m.finding.detail) for m in members(data) if m.finding] == [
        (SWAPPED, TWO_LISTS + '"hidden.scr" is missing')]


def test_damaged_headers_are_read_from_their_copies(scanner, tmp_path):
    damaged = file5("r\0\0\0\0\0.txt", TEXT, head_crc=int.from_bytes(README.head[:4], "little"))
    data = quick_open([damaged, B], {0: README.head, 1: B.head})
    rep = scan(scanner, tmp_path, data)
    assert found(rep) == {ODD: 1} and list(inside(rep)) == ["readme.txt", "b.txt", "r"]
    assert detail(rep, ODD) == "a header is damaged, but not its copy; read all the same"
    # If the copy is damaged, too, there is only the header.
    at = data.rindex(README.head)
    rep = scan(scanner, tmp_path, data[:at] + b"x" + data[at + 1:])
    assert list(inside(rep))[1:] == ["b.txt"] and detail(rep, ODD) == "a header's checksum is wrong; read all the same"
    # A damaged header isn't what other programs show.
    data = quick_open([damaged, file5("cv.pdf", TEXT)], {0: README.head, 1: file5("cv.scr", TEXT).head})
    rep = scan(scanner, tmp_path, data)
    assert list(inside(rep)) == ["readme.txt", "cv.scr", "r", "cv.pdf"] and found(rep)[SWAPPED] == 4
    assert detail(rep, SWAPPED).endswith('where "cv.pdf" is "cv.scr"')


def test_headers_that_are_wiped_out_are_read_from_their_copies(scanner, tmp_path):
    data = quick_open([A, README, B], {0: A.head, 1: README.head, 2: B.head})
    at = data.index(README.head)
    rep = scan(scanner, tmp_path, data[:at] + bytes(len(README.head)) + data[at + len(README.head):])
    assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", "readme.txt", "b.txt"]
    assert detail(rep, ODD) == "a header is damaged, but not its copy; read all the same"


def test_copies_that_winrar_does_not_use():
    copies = {0: HIDDEN.head}
    whole = quick_open([README], copies)
    at = whole.rindex(b"hidden.scr")
    for data in (whole[:at] + b"x" + whole[at + 1:],                    # the checksum over the copy is wrong
                 quick_open([README], {0: (3 << 20, HIDDEN.head)}),     # it says that it is 3 MB long
                 quick_open([README], copies, locator=(2, 1)),          # the record is about something else
                 quick_open([README], copies, locator=(1, 2)),          # or doesn't have that place
                 rar5(README, main=block5(1, number(0), extra=record(1, number(1) + number(20)))),      # no list there
                 quick_open([README], copies, name=b"QX"), quick_open([README], copies, kind=2),    # something else
                 quick_open([README], copies, extra=LOCKED5), quick_open([README], copies, size=20),    # locked, cut
                 quick_open([README], {-20: b"in front", **copies})):   # one that WinRAR never gets past
        assert read(data)[0] == ("readme.txt", TEXT) and "hidden.scr" not in dict(read(data))
        assert not [m for m in members(data) if m.finding]


def test_a_copy_that_begins_in_front_of_the_archive():
    """If it ends in the archive, WinRAR goes on with the next copy."""
    for n in 12, 20:
        data = quick_open([README, B], {-20: bytes(n), 0: HIDDEN.head})
        assert [name for name, _ in read(data)] == ["hidden.scr", "b.txt", "readme.txt"]


def test_copies_that_have_to_do_with_what_stands_in_front_of_the_archive(scanner, tmp_path):
    """WinRAR counts places from the beginning of the file, so the list, or a copy that it goes past, may be there."""
    front, copies = b"some other data " * 20, {0: HIDDEN.head}
    for data in quick_open([README, B], copies, front=True), quick_open([README, B], {-99: b"x", **copies}):
        rep = scan(scanner, tmp_path, front + data)
        assert found(rep) == {SWAPPED: 4, ODD: 1} and list(inside(rep))[-3:] == ["hidden.scr", "b.txt", "readme.txt"]
    # But it takes a list at the very beginning for none, and doesn't get past a copy from in front of the file.
    for data in quick_open([README], copies, front=True), front + quick_open([README], {-999: b"x", **copies}):
        assert read(data) == [("readme.txt", TEXT)] and SWAPPED not in found(scan(scanner, tmp_path, data))


def test_archives_behind_a_program(scanner, tmp_path):
    """The program unpacks what stands behind it, but WinRAR can open it, too, and takes the first archive in it."""
    def program(inside: bytes, behind: bytes) -> bytes:
        return build_pe([(b".text", b"\x90" * 300, CODE_RX), (b".data", bytes(-len(inside) % 512) + inside, DATA_RW)],
                        overlay=behind)
    front, archive = quick_open([README, B], {0: HIDDEN.head}, front=True).split(FIVE)
    for data, names, rare in (
            (program(b"", rar5(README, B)), ["readme.txt", "b.txt"], []),
            (program(front, FIVE + archive), ["hidden.scr", "b.txt", "readme.txt"], [SWAPPED]),
            (program(rar5(HIDDEN), rar5(README)), ["hidden.scr", "readme.txt"], [])):
        rep = scan(scanner, tmp_path, data, "setup.exe")
        assert list(inside(rep)) == names and len(rep.children) == len(names)
        assert "Self-extracting RAR archive" in found(rep)
        assert [title for title in found(rep) if "RAR" in title and title != "Self-extracting RAR archive"] == rare
    # A signature behind it isn't a part of it. RAR 2 marked no end.
    data = build_pe([(b".text", b"\x90" * 300, CODE_RX)], overlay=rar3(A3, B3, end=False), certificate=b"\x30" * 2000)
    rep = scan(scanner, tmp_path, data, "setup.exe")
    assert list(inside(rep)) == ["a.txt", "b.txt"] and rep.unscanned == []


def test_copies_count_as_work(monkeypatch):
    monkeypatch.setattr(rar, "WORK", 1 << 20)
    for copies in {-n: b"" for n in range(20, 2000)}, {-20: (1 << 20, b"x")}:
        data = quick_open([README], copies)
        assert read(data) == [("readme.txt", TEXT)] and notes(data) == ["too many headers: the rest is not read"]
    # What WinRAR shows is read even if the headers alone are too much.
    data = quick_open([README] * 1200, {0: HIDDEN.head, 1: END.head})
    assert [name for name, _ in read(data)][:2] == ["hidden.scr", "readme.txt"]
    assert notes(data) == ["too many headers: the rest is not read"]
    # All that WinRAR may show or unpack takes no more work together than the headers may.
    for n in 200, 400:
        data = quick_open([README] * n + [folder5("docs", B)], {0: HIDDEN.head})
        assert notes(data) == ["too many headers: the rest is not read"] * (n > 200)


def test_copies_that_are_cut_off(scanner, tmp_path):
    """WinRAR takes the rest of the header from the archive. The checksum is wrong then, but WinRAR reads on."""
    for head in (README.head[:12], HIDDEN.head[:12]):
        data = quick_open([README, B], {0: head})
        assert read(data) == [("readme.txt", TEXT), BOTH[1]] and found(scan(scanner, tmp_path, data)) == {}
    # And if the copy says that it is longer than the list has it, the rest are zeros.
    data = quick_open([README, B], {0: (len(README.head), README.head[:-6])})
    assert read(data) == [("read", TEXT), BOTH[1], ("readme.txt", TEXT)]


@pytest.mark.parametrize("front", [
    [stream5(":s", TEXT, extra=LOCKED5)], [file5("?", TEXT, kind=3, extra=LOCKED5)],
    [file5("CMT", TEXT, kind=3, extra=LOCKED5), file5("?", TEXT, kind=3)]])
@pytest.mark.parametrize("hidden", [
    file5("hidden.scr", PDF, head_crc=1), folder5("dir", file5("hidden.scr", PDF)), file5("hidden.scr", PDF)])
def test_locked_blocks_that_make_winrar_drop_the_copies(scanner, tmp_path, front, hidden):
    """If the last block in front of the first file is locked, or the archive's comment is, WinRAR goes by the headers.
    It then also unpacks files whose header is damaged, or that stand in a folder's data, and copies can hide those."""
    blocks = [*front, README, hidden]
    data = quick_open(blocks, {**{n: b.head for n, b in enumerate(blocks)}, len(front) + 1: cover5(hidden).head})
    assert ("hidden.scr", PDF) in read(data)
    assert {SWAPPED, UNLISTED, ODD} & {*found(scan(scanner, tmp_path, data))}


def test_a_broken_list_makes_winrar_drop_the_copies():
    """It does that when it gets to the zeros, on its way to the first file, and then starts over."""
    hidden, service = file5("hidden.scr", PDF, head_crc=1), file5("some block", PDF, kind=3)
    assert ("hidden.scr", PDF) in read(quick_open([hidden, README], {0: service.head}, tail=bytes(9)))


def test_copies_that_count_again_behind_another_main_header():
    # The copy of the first file's header leads past the rest, but WinRAR drops it.
    hidden, cover, front = file5("hidden.scr", PDF), file5("cv.txt.pdf", PDF), stream5(":s", TEXT, extra=LOCKED5)
    past = block5(9, number(200, 2), flags=2)
    data = quick_open([front, README, {3: hidden.head}, cover], {0: front.head, 1: past.head})
    assert len(past.head) == 9 and data.index(cover.head) - data.index(README.head) < 209
    assert [m for m in read(data) if m[1]] == [("readme.txt", TEXT), ("hidden.scr", PDF), ("cv.txt.pdf", PDF)]


def test_another_main_header_with_another_list():
    """WinRAR takes the copies from that one then."""
    data = quick_open([A, {2: HIDDEN.head}, README], {0: B.head, 2: file5("cv.txt.pdf", TEXT).head})
    assert [name for name, _ in read(data)] == ["b.txt", "hidden.scr", "a.txt", "readme.txt"]


def test_another_main_header_without_a_list():
    """The first list still counts then."""
    for records in b"", record(1, number(1) + number(0)):       # 0: RAR couldn't write where it is
        data = quick_open([A, block5(1, number(0), extra=records), README], {2: HIDDEN.head})
        assert [name for name, _ in read(data)] == ["a.txt", "hidden.scr", "readme.txt"]


def test_a_main_header_that_says_twice_where_its_list_is():
    """The last one counts, if it says something."""
    wrong, empty = record(1, number(1) + number(20)), record(1, number(1) + number(0))
    assert read(quick_open([README], {0: HIDDEN.head}, around=(wrong, empty))) == [
        ("hidden.scr", TEXT), ("readme.txt", TEXT)]


@pytest.mark.parametrize("front, names", [
    ("1", ["hidden.1"]), ("12", ["hidden.2"]), ("1c", ["hidden.1"]), ("1c2", ["hidden.2", "hidden.1"]),
    ("1c2c3", ["hidden.3", "hidden.1"]), ("c1", ["hidden.1"]), ("1e", ["hidden.1"]), ("1ct", ["hidden.1"]),
    ("x1c2", ["hidden.2", "hidden.1"]), ("C1c2", ["hidden.2", "hidden.1"])])
def test_the_list_that_winrar_starts_over_with(scanner, tmp_path, front, names):
    """WinRAR looks for the first file, and for the archive's comment (c), and then starts over behind the first main
    header. It has the list of the last one it came to then, which may show another file there. x: some other block, t:
    a list without copies, C: a comment that the lists hide, e: the end."""
    hidden, comment = [file5(f"hidden.{n}", TEXT) for n in range(4)], file5("CMT", TEXT, kind=3)
    cover = {1: cover5(comment).head} if "C" in front else {}
    marks = {"c": comment, "C": comment, "x": file5("XYZ", TEXT, kind=3), "e": END, "t": {},
             **{f"{n}": {0: hidden[n].head, **cover} for n in range(4)}}
    for rest, kw in ([README], {}), ([], {}), ([README], {"locator": (1, 2)}):          # (1, 2): no list at the first
        data = quick_open([cover5(hidden[0]), *(marks[c] for c in front), *rest], {}, **kw)
        assert [name for name, _ in read(data) if name.startswith("hidden")] == names
        assert detail(scan(scanner, tmp_path, data), SWAPPED) == TWO_LISTS + f'is one more file, "{names[0]}"'


def test_the_list_that_winrar_has_at_the_end():
    """The comment is only in the copies, and the locked block makes WinRAR drop those. So it looks for the comment up
    to the end of the archive, and then starts over with the last list."""
    comment, locked = file5("CMT", TEXT, kind=3), stream5(":s", TEXT, extra=LOCKED5)
    blocks = [cover5(comment), locked, README, cover5(HIDDEN), {3: HIDDEN.head}]
    data = quick_open(blocks, {0: comment.head, 1: locked.head})
    assert [m for m in read(data) if m[1]] == [("readme.txt", TEXT), ("hidden.scr", TEXT)]


# ---------------------------------------------------------------- what WinRAR unpacks, but doesn't list
# RAR gives a folder no data. If it has some, WinRAR passes over them when it lists the archive, but when it
# unpacks it, it reads on in them. Other programs pass over them, too.

END, LOCK = block5(5, number(0)), block5(4, number(0) * 2 + bytes(17))
JUNK = b"nothing that makes sense" * 4
OLDER = {"extra": record(4, number(0) + number(1))}             # an older version of a file or folder


@pytest.mark.parametrize("archive", [
    rar5(A, folder5("docs", file5("docs/cv.pdf", PDF), README), B),
    rar5(A, folder5("docs", file5("docs/cv.pdf", PDF), folder5("docs/more", README)), B),
    rar5(A, folder5("docs", folder5("docs/more", block5(3, bytes(9))), file5("docs/cv.pdf", PDF), README), B),
    rar5(A, link5("docs", 5, "more", folder5, file5("docs/cv.pdf", PDF), README), B),
    rar5(A, folder5("docs", file5("docs/cv.pdf", PDF), README, extra=record(4, number(0) + number(1 << 32))), B),
    rar5(A, folder5("docs", file5("docs/cv.pdf", PDF), README, extra=record(5, bytes([0, 0, 1]) + b"x")), B),
    rar3(A3, folder3("docs", file3("docs\\cv.pdf", PDF), file3("readme.txt", TEXT)), B3),
    rar3(A3, folder3("docs", file3("docs\\cv.pdf", PDF), file3("readme.txt", TEXT), flags=0, version=15), B3)],
    ids=["RAR 5", "nested", "after another", "copy of a folder", "version 0", "link of no kind", "RAR 3", "RAR 1.5"])
def test_files_in_the_data_of_a_folder(scanner, tmp_path, archive):
    assert read(archive) == [("a.txt", TEXT), ("docs/cv.pdf", PDF), ("readme.txt", TEXT), ("b.txt", TEXT)]
    rep = scan(scanner, tmp_path, archive)
    assert found(rep) == {UNLISTED: 4} and rep.unscanned == []
    assert detail(rep, UNLISTED) == \
        '"docs/cv.pdf" stands in the data of a folder, where WinRAR unpacks it, but doesn\'t list it'


@pytest.mark.parametrize("blocks, more", [
    ((file5("x", PDF), END), [("x", PDF)]),                                 # unpacking ends there
    ((file5("x", PDF), JUNK), [("x", PDF)]),     # or can't go on
    ((file5("x", bytes(B)).head,), [("x", bytes(B))])])                     # or takes the next file for data
def test_files_that_are_only_listed(scanner, tmp_path, blocks, more):
    data = rar5(A, folder5("docs", *blocks), B)
    assert read(data) == BOTH[:1] + more + BOTH[1:] and notes(data) == []
    assert found(scan(scanner, tmp_path, data)) == {UNLISTED: 4}


def test_folders_whose_data_hold_no_files(scanner, tmp_path):
    for blocks, more in ((JUNK, []), (block5(3, bytes(9)), []),
                         (stream5(":notes", TEXT), ["docs:notes"])):
        rep = scan(scanner, tmp_path, rar5(A, folder5("docs", blocks), B))
        assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", *more, "b.txt"]
        assert detail(rep, ODD) == "a folder has data; read all the same"


def test_files_in_the_data_of_a_folder_in_an_odd_archive(scanner, tmp_path):
    data = rar5(A, folder5("docs", README), file5("b.txt", TEXT, head_crc=1))
    rep = scan(scanner, tmp_path, data)
    assert found(rep) == {UNLISTED: 4, ODD: 1} and detail(rep, ODD) == "a header's checksum is wrong; read all the same"


def test_links_to_folders_are_passed_over_with_their_data(scanner, tmp_path):
    for kind in range(1, 5):
        data = rar5(A, link5("docs", kind, "more", folder5, README), B)
        assert read(data) == [("a.txt", TEXT), ("docs", b""), ("b.txt", TEXT)]
        assert found(scan(scanner, tmp_path, data)) == {}


def test_damaged_folders(scanner, tmp_path):
    """The size of its data may be wrong. WinRAR then still unpacks the files behind it, but its list ends there."""
    far5, far3 = (bytearray(b.head) for b in (folder5("docs", area=True), folder3("docs")))
    far5[7], far3[10] = 99, 99              # the size of their data
    cv5, cv3 = file5("docs/cv.pdf", PDF), file3("docs\\cv.pdf", PDF)
    for data in (rar5(A, folder5("docs", cv5, head_crc=1), B), rar5(A, far5, cv5, B),
                 rar3(A3, far3, cv3, B3)):
        rep = scan(scanner, tmp_path, data)
        assert read(data) == [("a.txt", TEXT), ("docs/cv.pdf", PDF), ("b.txt", TEXT)] and notes(data) == []
        assert found(rep) == {ODD: 1} and detail(rep, ODD) == "a header's checksum is wrong; read all the same"


def test_damaged_files_in_the_data_of_a_folder(scanner, tmp_path):
    """WinRAR warns of them, and it may be the damage that makes them look like files in there."""
    for data in (rar5(A, folder5("docs", file5("cv.pdf", PDF, head_crc=1)), B),
                 rar3(A3, folder3("docs", file3("cv.pdf", PDF, head_crc=1)), B3)):
        rep = scan(scanner, tmp_path, data)
        assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", "cv.pdf", "b.txt"]


def test_folders_whose_data_only_winrar_knows_of(scanner, tmp_path):
    """Other programs show the file, and WinRAR unpacks it, but it isn't in WinRAR's list."""
    data = quick_open([folder5("docs", area=True), HIDDEN, B], {0: folder5("docs", HIDDEN).head})
    rep = scan(scanner, tmp_path, data)
    assert read(data) == [("hidden.scr", TEXT), ("b.txt", TEXT)]
    assert found(rep) == {SWAPPED: 4, UNLISTED: 4} and rep.score == 35, "one trick counts once"


def test_folders_with_data_that_only_one_list_has(scanner, tmp_path):
    cover, data = cover5(folder5("docs", HIDDEN)), cover5(folder5("docs", JUNK))
    rep = scan(scanner, tmp_path, quick_open([cover, folder5("more", JUNK), B], {0: folder5("docs", HIDDEN).head}))
    assert found(rep) == {UNLISTED: 4, HIDES: 2} and list(inside(rep)) == ["hidden.scr", "b.txt"]
    rep = scan(scanner, tmp_path, quick_open([folder5("docs", JUNK), B], {0: data.head}))
    assert found(rep) == {ODD: 1} and detail(rep, ODD) == "a folder has data; read all the same"


def test_locked_headers_in_the_data_of_a_folder():
    data = rar5(A, folder5("docs", LOCK, bytes(99)), B)
    assert read(data) == BOTH and [m.encrypted for m in members(data) if not m.name and not m.finding] == [True]


@pytest.mark.parametrize("archive", [
    rar5(folder5("old", JUNK, **OLDER), folder5("docs", README), B),
    rar5(folder5("old", END, **OLDER), folder5("docs", README), B),
    rar5(folder5("docs", folder5("old", JUNK, **OLDER), README), B),
    rar5(folder5("old", JUNK, flags=8), folder5("docs", README), B),            # begun in an earlier part
    rar5(folder5("old", JUNK, info=NORMAL | 2), folder5("docs", README), B),    # packed in a way that no version knows
    rar3(folder3("old", JUNK, flags=0x8E0), folder3("docs", file3("readme.txt", TEXT)), B3),
    rar3(folder3("old", JUNK, method=3, version=36), folder3("docs", file3("readme.txt", TEXT)), B3)])
def test_folders_that_winrar_passes_over(scanner, tmp_path, archive):
    """With their data, also when it unpacks the archive. It goes into the ones after them."""
    assert read(archive) == [("readme.txt", TEXT), ("b.txt", TEXT)] and notes(archive) == []
    assert found(scan(scanner, tmp_path, archive)) == {UNLISTED: 4}


def test_files_in_folders_that_winrar_passes_over(scanner, tmp_path):
    """No program unpacks them, but another version of WinRAR might. The same goes for some files in other folders."""
    rep = scan(scanner, tmp_path, rar5(A, folder5("old", README, **OLDER), B))
    assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", "b.txt", "readme.txt"]
    for kw in (OLDER, {"flags": 8}):
        rep = scan(scanner, tmp_path, rar5(A, folder5("docs", file5("x", PDF, **kw)), B))
        assert found(rep) == {ODD: 1} and detail(rep, ODD) == "a folder has data; read all the same"
    # It does go into them in a solid archive, or if one begun in an earlier part isn't the first.
    for data in (rar5(A, folder5("old", README, **OLDER), B, main=block5(1, number(4))),
                 rar5(A, folder5("old", README, flags=8), B),
                 rar3(A3, folder3("old", file3("readme.txt", TEXT), flags=0x8E0), B3, flags=8)):
        assert read(data) == [("a.txt", TEXT), ("readme.txt", TEXT), ("b.txt", TEXT)]
        assert found(scan(scanner, tmp_path, data)) == {UNLISTED: 4}


@unpacks
def test_solid_files_next_to_a_folder_with_data():
    """WinRAR unpacks what is in the folder, other programs don't, and so a solid file may build on different ones."""
    after, junk = lines5("b", packed=NEXT5, info=NORMAL | SOLID), lines5("x", packed=bytes(len(PACKED5)))
    for blocks in ((lines5("a"), folder5("docs", junk), after),                             # right in other programs
                   (junk, folder5("docs", lines5("a")), after),                             # right in WinRAR
                   (lines5("a"), folder5("old", junk, **OLDER), folder5("docs", after))):   # right in WinRAR
        got = read(rar5(*blocks, lines5("c", packed=NEXT5, info=NORMAL | SOLID)))
        assert {("a", LINES), ("b", LINES), ("c", LINES)} <= set(got)
    # If they are the same ones, it is read only once.
    assert read(rar5(lines5("a"), after, folder5("docs", README))) == [("a", LINES), ("b", LINES), ("readme.txt", TEXT)]


def test_listed_files_in_the_data_of_a_folder_are_no_alarm(scanner, tmp_path):
    """The folder in the folder's data claims all that follows, but the list doesn't go there."""
    rep = scan(scanner, tmp_path, rar5(A, folder5("docs", file5("more", packed=bytes(B), about=1).head), B))
    assert found(rep) == {ODD: 1} and list(inside(rep)) == ["a.txt", "b.txt"]


# ---------------------------------------------------------------- behind something else

@pytest.mark.parametrize("front", [
    b"\0junk\xff" * 50, b"not yet: " + FIVE + b"x" * 200 + OLD + b"x" * 200,
    b"nor here: " + FIVE + bytes(block5(9)) + b"x" * 200, b"a text\n", b"\xff\xd8\xff\xe0 not a picture",
    bytes(3 << 20)])
@pytest.mark.parametrize("archive", [
    rar5(B), rar3(B3), FIVE + bytes(block5(9)) + rar5(B)[8:], FIVE + bytes(LOCK) + bytes(99)])
def test_an_archive_behind_other_data(front, archive):
    assert rar.lead(front + archive) == len(front)


def test_what_only_looks_like_an_archive():
    for data in (b"", b"text", FIVE, OLD, rar5(B), b"The magic bytes are " + FIVE, b"x" + FIVE + bytes(500),
                 b"x" + OLD + bytes(500), (FIVE + b"x") * 100_000, bytes(5 << 20) + rar5(B),
                 b"x" + (FIVE + b"1234\xff\xff\x7f") * 3000 + bytes(2 << 20),        # as many headers of 2 MB
                 b"x" + rar3(B3)[:6] + b"\2" + rar3(B3)[7:], b"x" + FIVE + bytes(B)):
        t = time.perf_counter()
        assert rar.lead(data) == 0 and time.perf_counter() - t < 0.5


def test_an_archive_behind_other_data_is_opened(scanner, tmp_path):
    evil = rar5(file5("x.com", EICAR))
    rep = scan(scanner, tmp_path, b"\0junk\xff" * 50 + evil, "a.dat")
    assert rep.verdict == "malicious" and list(inside(rep)) == ["x.com"]
    assert found(rep)[ODD] == 1 and detail(rep, ODD) == "something stands in front of it; read all the same"
    rep = scan(scanner, tmp_path, b"echo hello\n" + evil, "a.bat")
    assert rep.verdict == "malicious" and list(inside(rep)) == ["in-front-of-the-archive", "x.com"]
    rep = scan(scanner, tmp_path, b"\0junk\xff" * 50 + rar5(B), "a.dat")
    assert rep.verdict == "clean" and list(inside(rep)) == ["b.txt"]
    noise = rar5(file5("noise", random.Random(1).randbytes(100_000)))
    rep = scan(scanner, tmp_path, b"\0junk\xff" * 50 + noise, "a.dat")
    assert found(rep) == {ODD: 1}, "no warning about its entropy, which is that of what it packs"


BINARY = b"\0junk\xff" * 50
SEALED = [(REAL / "rar5-hpsw.rar").read_bytes(), rar5(file5("a.exe", bytes(16), extra=LOCKED5))]


@pytest.mark.parametrize("locked, titles", [(SEALED[0], {LOCKED: 1}), (SEALED[1], {LOCKED: 1, ODD: 1})])
def test_a_locked_archive_somewhere_inside_a_file(scanner, tmp_path, locked, titles):
    """Git's packs, disk images and caches have some, and nobody opens those with WinRAR."""
    for name in "pack-1.pack", "ed6d2f1b4bfb", "disk.img", "a.dat", "rar", "my.rar.bak":
        rep = scan(scanner, tmp_path, BINARY + locked + BINARY, name)
        assert (rep.verdict, found(rep)) == ("clean", titles)
        assert len(rep.unscanned) == 1 and "password-protected" in rep.unscanned[0]


@pytest.mark.parametrize("name", ["a.rar", "A.RAR", "a.r00", "a.s01", "a.zip", "a.iso", "a.cab", "a.tgz", "a.001"])
def test_a_locked_archive_that_a_double_click_opens(scanner, tmp_path, name):
    for locked in SEALED:
        assert found(scan(scanner, tmp_path, BINARY + locked, name))[LOCKED] == 3


def test_a_locked_archive_behind_a_script(scanner, tmp_path):
    """The script can unpack it, whatever its name is."""
    rep = scan(scanner, tmp_path, b"@echo off\r\nunrar x -p1234 %0\r\nexit\r\n" + SEALED[1], "a.dat")
    assert found(rep)[LOCKED] == 3


def test_a_locked_archive_in_a_mail_that_has_the_password(scanner, tmp_path):
    mail = EmailMessage()
    mail["Subject"], mail["From"] = "Your order", "shop@example.com"
    mail.set_content("Please open it with WinRAR. The password is 1234.")
    mail.add_attachment(BINARY + SEALED[1], maintype="application", subtype="octet-stream", filename="order.dat")
    rep = scan(scanner, tmp_path, bytes(mail), "a.eml")
    assert found(rep)["Archive attached with its password in the message"] == 3


def test_an_archive_in_an_archive_or_behind_a_program(scanner, tmp_path):
    evil = rar5(A, block5(9), stream5(f"{UP}x.lnk", TEXT))
    outer = rar5(file5("in.rar", evil))
    for data in make_zip({"in.rar": evil}), outer, b"\0junk\xff" * 50 + outer:
        rep = scan(scanner, tmp_path, data)
        assert rep.verdict == "malicious" and {ESCAPES: 5, HIDES: 2}.items() <= found(inside(rep)["in.rar"]).items()
    rep = scan(scanner, tmp_path, build_pe([(b".text", b"\x90" * 300, 0x60000020)], overlay=evil), "setup.exe")
    assert {ESCAPES: 5, HIDES: 2}.items() <= found(rep).items()


# ---------------------------------------------------------------- hostile files

EVERY = [rar5(A, lines5(), stream5(":s", TEXT), link5("l", 4, "a.txt"), B),
         rar5(lines5("a"), lines5("b", packed=NEXT5, info=NORMAL | SOLID)),
         rar3(A3, lines3(), stream3(":s", TEXT), stream2(":t"), file3(data=TEXT, **unicode3("bäc.txt"))),
         quick_open([README, B], {0: HIDDEN.head, 1: B.head})]


@pytest.mark.parametrize("n", range(len(EVERY)))
def test_random_damage(n):
    rng, t = random.Random(n), time.perf_counter()
    for _ in range(400):
        data = bytearray(EVERY[n])
        for _ in range(rng.choice((1, 2, 8))):
            data[rng.randrange(7, len(data))] = rng.randrange(256)
        for m in members(bytes(data)):
            assert "unreadable rar" not in (m.note or "")               # what an error that nothing expected gives
        rar.lead(b"x" + bytes(data))
    assert time.perf_counter() - t < 30
