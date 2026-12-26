"""Tar archives as the usual programs read them (tar.py): GNU tar, bsdtar (which is also Windows' own tar) and 7-Zip
don't agree on what follows an odd entry, so an archive can hold files that only some of them show or unpack."""
import io
import random
import struct
import tarfile
import time
import zipfile
import zlib

import pytest

from zscan import analysis, npm, pytar, tar
from zscan.archives import Budget, Limits, iter_members
from zscan.names import split
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import CODE_RX, DATA_RW, EICAR, benign_pe, build_pe, build_rar5, make_tar, make_zip
from tar_samples import BLOCK, END, GNU, OLD, USTAR, entry, head, long, pad, pax, record, sparse
from tar_samples import tar as join

TEXT, X = b"a harmless text\r\n", b"echo hidden\r\n"
A, B, HIDDEN = entry("a.txt", TEXT), entry("b.txt", TEXT), entry("x.bat", X)
BOTH = [("a.txt", TEXT), ("b.txt", TEXT)]
ALL = [("a.txt", TEXT), ("x.bat", X), ("b.txt", TEXT)]
JUNK = b"J" * BLOCK

DIFFERS = "Tar archive in which programs find different files"
ODD = "Damaged or unusual tar structure"
DAMAGED = "Damaged archive members, read all the same"
TWO_KINDS = "File that is also a tar archive"
BEHIND = "Hidden after the end of a tar archive"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, data, name="a.tar"):
    p = tmp_path / name
    p.write_bytes(data)
    rep = scanner.scan_file(p)
    assert "unreadable tar" not in str(rep.unscanned)
    return rep


def found(rep) -> dict:
    """What was found: severity by title. On Windows a flagged file on disk also gets a note on its signature."""
    return {f.title: f.severity for f in rep.findings if f.source != "signature"}


def detail(rep, title: str) -> str:
    return next(f.detail for f in rep.findings if f.title == title)


def inside(rep) -> dict:
    return {c.path.split("!", 1)[1]: c for c in rep.children}


def members(data: bytes, **limits) -> list:
    out = list(iter_members(data, "tar", Budget(Limits(**limits))))
    assert not any("unreadable" in m.note for m in out if m.note)           # as an error of the reader is reported
    return out


def read(data: bytes, **limits) -> list:
    return [(m.name, m.data) for m in members(data, **limits) if m.name and m.data is not None]


def notes(data: bytes, **limits) -> list:
    return [f"{m.name}: {m.note}" if m.name else m.note for m in members(data, **limits) if m.note]


def says(data: bytes) -> dict:
    """The findings about the archive as such."""
    return {m.finding.title: m.finding.severity for m in members(data) if m.finding is not None}


def pairs(parts: list) -> bytes:
    """Where the parts of a file with holes belong, as GNU tar and star write it into the header."""
    return b"".join(b"%011o\0%011o\0" % part for part in parts)


# ---------------------------------------------------------------- ordinary archives

@pytest.mark.parametrize("form", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_ordinary_archives(form):
    deep = "/".join(["a folder with a long name"] * 6) + "/file.txt"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=form) as t:
        for name, kind, data, link in [
                ("top", tarfile.DIRTYPE, b"", ""), ("top/a.txt", tarfile.REGTYPE, TEXT, ""),
                ("top/empty", tarfile.REGTYPE, b"", ""), ("top/link", tarfile.SYMTYPE, b"", "a.txt"),
                ("top/hard", tarfile.LNKTYPE, b"", "top/a.txt"), (deep, tarfile.REGTYPE, bytes(3 * BLOCK), ""),
                ("top/pipe", tarfile.FIFOTYPE, b"", ""), ("top/tty", tarfile.CHRTYPE, b"", ""),
                ("r\u00e9sum\u00e9.txt", tarfile.REGTYPE, TEXT * 100, ""), ("top/z", tarfile.CONTTYPE, b"z" * 512, "")]:
            info = tarfile.TarInfo(name)
            info.type, info.size, info.linkname = kind, len(data), link
            t.addfile(info, io.BytesIO(data))
    data = buf.getvalue()
    assert analysis.detect_type(data) == "tar"
    assert read(data) == [("top/a.txt", TEXT), ("top/empty", b""), (deep, bytes(3 * BLOCK)),
                          ("r\u00e9sum\u00e9.txt", TEXT * 100), ("top/z", b"z" * 512)]
    assert notes(data) == [] and says(data) == {}


def test_nothing_else_is_said():
    """No empty notes, and each file once."""
    data = join(A, long("c.txt") + entry("c", TEXT, magic=GNU), pax({"path": "d.txt"}) + entry("d", TEXT))
    assert [(m.name, m.data, m.note, m.finding) for m in members(data)] == [(n + ".txt", TEXT, None, None) for n in "acd"]
    assert notes(data, max_members=3) == []


@pytest.mark.parametrize("magic", [USTAR, GNU, OLD, b"ustar\0XX"])
def test_every_format_is_recognised(scanner, tmp_path, magic):
    """The first archives, in the format of Unix V7, have no mark: only the checksum of a header tells them."""
    data = join(entry("a.txt", TEXT, magic=magic), entry("x.com", EICAR, magic=magic))
    rep = scan(scanner, tmp_path, data)
    assert rep.file_type == "tar" and rep.verdict == "malicious" and set(inside(rep)) == {"a.txt", "x.com"}
    assert ODD not in found(rep)


def test_empty_archives(scanner, tmp_path):
    for data in (END, bytes(20 * BLOCK), join(entry("d/", kind="5"))):
        assert read(data) == [] and notes(data) == [] and says(data) == {}
    assert analysis.detect_type(bytes(20 * BLOCK)) == "data"


def test_an_archive_that_starts_without_a_name(scanner, tmp_path):
    """tarlz gives its pax headers none."""
    data = join(entry("", record("path", "x.com"), "x"), entry("", EICAR), B)
    assert analysis.detect_type(data) == "tar"
    assert read(data) == [("x.com", EICAR), BOTH[1]] and says(data) == {}
    assert scan(scanner, tmp_path, data, "a").verdict == "malicious"
    assert read(join(entry("", X), B)) == [("(no name)", X), BOTH[1]]


def test_archives_without_an_end():
    assert read(A + HIDDEN + B) == ALL and notes(A + HIDDEN + B) == [] and says(A + HIDDEN + B) == {}


# ---------------------------------------------------------------- entries that Python's tarfile passes over

@pytest.mark.parametrize("kind", ["\0", "7", "Z", "M", "N", "A", "8", "~", "\x01"])
def test_files_of_other_kinds(kind):
    """GNU tar unpacks an unknown kind as a file, and bsdtar and 7-Zip do so as well."""
    data = join(A, entry("x.bat", X, kind), B)
    assert read(data) == ALL + ([(X.decode(), TEXT)] if kind == "N" else []) and notes(data) == []     # a name for npm
    assert says(data) == ({} if kind in "\x007MA" else {ODD: 1})


def test_a_program_of_an_unknown_kind(scanner, tmp_path):
    rep = scan(scanner, tmp_path, join(A, entry("x.com", EICAR, "Z"), B))
    assert rep.verdict == "malicious" and inside(rep)["x.com"].verdict == "malicious"
    assert "'Z'" in detail(rep, ODD)
    for magic in USTAR, OLD:                                    # bsdtar doesn't take these for tar archives
        rep = scan(scanner, tmp_path, join(entry("x.com", EICAR, "!", magic=magic)))
        assert rep.file_type == "tar" and rep.verdict == "malicious"
        assert detail(rep, ODD) == "it has a file of the unknown kind '!'; read all the same"


@pytest.mark.parametrize("bad", [
    JUNK, JUNK * 3, entry("x.bat", X, check=b"000001\0 "), entry("x.bat", X, check=b"hello  \0"),
    entry("x.bat", X, put={124: b"\xff" * 12})], ids=["block", "blocks", "sum", "text", "size"])
def test_going_on_behind_a_damaged_header(bad):
    """GNU tar and bsdtar go on with the next right header, 7-Zip stops."""
    data = join(A, bad, B)
    assert read(data) == BOTH and says(data) == {ODD: 1}


def test_a_damaged_first_header(scanner, tmp_path):
    """Only GNU tar reads on."""
    rep = scan(scanner, tmp_path, join(entry("x.bat", X, check=b"000001\0 "), A, B))
    assert rep.file_type == "tar" and set(inside(rep)) == {"a.txt", "b.txt"} and found(rep)[ODD] == 1


@pytest.mark.parametrize("kind", "12346V")
def test_contents_of_what_should_have_none(kind):
    """7-Zip unpacks the contents of pipes, devices and links, and bsdtar those of some hard links."""
    data = join(A, entry("x.bat", X, kind, link="a.txt"), B)
    assert read(data) == ALL and says(data) == {ODD: 1}
    data = join(A, entry("l", bytes(BLOCK), kind), B)
    assert read(data) == BOTH and says(data) == {}


@pytest.mark.parametrize("front, name, kind", [
    *((b"", "x.hta", kind) for kind in "346V"), *((JUNK, "x.hta/", kind) for kind in "AZ")])
def test_contents_that_look_like_more_entries(front, name, kind):
    """They can be a script all the same, whose first line is a header. 7-Zip unpacks those of devices and pipes, and
    GNU tar those of unknown kinds under a name with a slash at the end. (Python stops at the junk in front.)"""
    script = entry("x.txt", X) + JUNK
    data = join(A, front, entry(name, script, kind), B)
    assert {("x.hta", script), ("x.txt", X), BOTH[1]} <= {*read(data)} and says(data)[DIFFERS] == 4


@pytest.mark.parametrize("front, more", [
    (pax({"mtime": 1}), {}), (b"", {"magic": b"ustar\0XX"}), (b"", {"magic": b"ustarXXX"}),
    *((b"", {"put": {at: b"x"}}) for at in (100, 108, 116, 136, 329, 337))])
def test_contents_of_a_hard_link(front, more):
    """libarchive takes them for that in a pax archive, and also if the version of the format or one of the numbers is
    odd. As the link and its target are one file then, the target gets these contents, too."""
    script = entry("x.txt", X) + JUNK
    data = join(entry("a.js", TEXT), front, entry("x.txt", script, "1", link="a.js", **more), B)
    assert {("a.js", script), ("x.txt", script), ("x.txt", X), BOTH[1]} <= {*read(data)} and says(data)[DIFFERS] == 4
    data = join(entry("a.js", TEXT), front, entry("y.txt", X, "1", link="a.js", **more), B)
    assert {("a.js", X), ("y.txt", X)} <= {*read(data)} and DIFFERS not in says(data)


@pytest.mark.parametrize("carrier", [
    lambda data: pax({"size": len(data)}) + entry("x.hta", data, "2", size=0),
    lambda data: pax({"path": "x.hta\0.txt"}) + entry("d/", data, link="a"),        # (npm refuses this one)
    lambda data: pax({"size": -1}) + pax({"size": len(data)}) + pax({"mtime": 1}) + entry("x.hta/", data)],
    ids=["a link without a target", "a folder for some", "a folder with an odd size"])
def test_contents_that_only_some_programs_unpack(carrier):
    """bsdtar 3.7.2 makes a file of a link that has a size and no target, and of a folder if one of several headers in
    front of it is odd. And a name with a zero in it is none for 7-Zip, so it sees a folder there, and the others see a
    file."""
    script = entry("x.txt", X) + JUNK
    data = join(A, carrier(script), B)
    assert {("x.hta", script), ("x.txt", X), BOTH[1]} <= {*read(data)} and says(data) == {DIFFERS: 4}


def test_a_link_that_7_zip_takes_for_a_file():
    """It is one if the size is too large for the name of the target."""
    for size in 4095, 4096:
        script = (entry("x.txt", X) + JUNK * 9)[:size]
        assert (("x.hta", script) in read(join(A, entry("x.hta", script, "2", link="a.txt"), B))) == (size == 4096)
    cut = join(A, entry("x.hta", script[:4095], "2", link="a.txt"))[:len(A) + BLOCK + 4000]
    assert ("x.hta", script[:4000]) in read(cut)                                # and also if it isn't all there


@pytest.mark.parametrize("more", [{}, {"magic": GNU}, {"magic": GNU, "put": {108: b"x"}}, {"magic": OLD, "put": {108: b"x"}},
                                  {"put": {108: b" " * 8, 116: b"\0x", 100: b"\x80" * 8, 329: b"1 \0\0\0\0\0\0"}}])
def test_more_entries_behind_a_link(more):
    """No program makes a file of them. Old programs wrote the size of its target into a hard link."""
    for kind in "125":
        data = join(A, head("l", BLOCK * 5, kind, link="a.txt", **more), HIDDEN, B)
        assert {name for name, _ in read(data)} == {"a.txt", "x.bat", "b.txt"}
        assert kind == "2" or DIFFERS not in says(data)


def test_a_folder_with_the_size_of_its_files():
    """That's no harm, unless it is a file for some programs."""
    assert DIFFERS not in says(join(A, head("d/", 3 * BLOCK), HIDDEN, B))
    assert DIFFERS in says(join(A, pax({"path": "f\0"}) + head("d/", 3 * BLOCK, link="a"), HIDDEN, B))


def test_a_folder_that_has_data():
    """Everything reads on behind its header, or behind its data."""
    for name in "d", "d/":
        assert read(join(A, entry(name, X, "5"), B)) == BOTH
    data = join(A, entry("d", b"Yx.bat\0\0", "D", magic=GNU), B)                      # GNU tar's list of files in it, which
    assert read(data) == [BOTH[0], ("d", b"Yx.bat\0\0"), BOTH[1]] and says(data) == {}        # is a file for Python
    data = join(A, pax({"size": 2 * BLOCK}) + entry("d", JUNK * 2, "5", size=0), B)     # most go by this size
    assert read(data) == BOTH and says(data) == {}


@pytest.mark.parametrize("sizes", [("x", 1536), (1536, 0), (512, 1536)])
def test_a_folder_with_a_list_and_two_sizes(sizes):
    """Some programs pass over such a list by one size, and others by the other one."""
    data = join(A, pax({"size": sizes[0]}) + entry("d", JUNK + HIDDEN, "D", size=sizes[1]), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


def test_a_label_that_has_data():
    """Most programs pass over them, and 7-Zip unpacks them."""
    data = join(A, entry("l", JUNK, "V"), B)
    assert read(data) == [BOTH[0], ("l", JUNK), BOTH[1]]
    assert [m.finding.detail for m in members(data) if m.finding] == [
        "it has contents where there should be none; read all the same"]


# For the other programs the archive ends at the block of zeros in the first of these. The two others have an odd map of
# holes, which not all versions of 7-Zip refuse.
ODD_STARTS = [pax({"mtime": 1}) + bytes(BLOCK), sparse("a.txt", [(BLOCK, BLOCK), (0, BLOCK)], 2 * BLOCK, JUNK * 2),
              sparse("a.txt", [(0, BLOCK)], BLOCK, JUNK * 2), sparse("a.txt", [(BLOCK, BLOCK)], BLOCK, JUNK),
              *(entry("a.txt", pad(pairs([(BLOCK, BLOCK)])) + JUNK * 2, "S", 2 * BLOCK, magic=GNU,
                      put={386: pairs(parts), 482: b"\1", 483: b"%011o\0" % (2 * BLOCK)}) for parts in ([(0, BLOCK)], []))]


@pytest.mark.parametrize("first", ODD_STARTS + [
    entry("a.txt", TEXT, put={100: b"x"}), entry("a.txt", TEXT, put={136: b"x"}), entry("a.txt", TEXT, put={329: b" " * 8}),
    entry("a.txt", TEXT, put={337: b"-1"}), entry("a.txt", TEXT, put={124: b"\t%09o \0" % len(TEXT)}),
    entry("a.txt", TEXT, check=b"\0%06o\0" % sum(head("a.txt", len(TEXT), check=b" " * 8))),
    pax({"mtime": 1}) + entry("a.txt", TEXT, put={100: b"x"}),
    long("n") + entry("a.txt", TEXT, put={100: b"x"}), pax({"mtime": 1}, "g") + JUNK,
    entry("a.txt", TEXT, put={136: b"\xff" * 4 + b"J" * 8}), entry("a.txt", TEXT, put={136: b"\x80\0\0\0\x80" + bytes(7)}),
    entry("a.txt", TEXT, put={136: b"\0" + b"0" * 11}),
    head("a.txt", 4 * BLOCK, "S", magic=GNU, put={386: b"".join(b"%011o\0%011o\0" % (n * BLOCK, BLOCK) for n in range(4)),
                                                  482: b"\2", 483: b"%011o\0" % (4 * BLOCK)}) + bytes(BLOCK) + JUNK * 4,
    sparse("a.txt", [(0, len(TEXT))], len(TEXT), TEXT)])                    # (only by some versions)
def test_an_archive_whose_start_7_zip_refuses(first):
    """It looks for the next header with a mark then, which can be at any byte."""
    data = join(first, b"J" * 100 + HIDDEN + bytes(412), B)
    assert {("x.bat", X), BOTH[1]} <= set(read(data)) and says(data)[DIFFERS] == 4
    assert BOTH[1] in read(join(first, B)) and (DIFFERS in says(join(first, B))) == (first in ODD_STARTS)
    # What stands behind the end is taken as a whole, also if there is an archive in it.
    other = make_zip({"in.tar": b"J" * 37 + join(HIDDEN)}, zipfile.ZIP_STORED)
    assert [m.data for m in members(join(first, B) + other) if "after-end" in m.name] == [other]


@pytest.mark.parametrize("put", [
    {}, {100: bytes(8)}, {100: b" " * 8}, {108: b"x" * 16}, {124: b"\x80" + (2148).to_bytes(11, "big")}, {136: b" " * 12},
    {136: bytes(12)}, {136: b"\xff" * 12}, {136: b"\xff" * 4 + b"\x80" + bytes(7)}, {136: b"\x80" + bytes(3) + b"\1" * 8},
    {136: b"%-12o" % 5}, {329: bytes(16)},
    {329: b"0000001 0000001 "}, {329: b"\0J"}, {257: OLD}])
def test_an_archive_in_another_one(put):
    """7-Zip only looks for it if it can't read the outer one, and it can read each of these."""
    inner = entry("f", b"J" * 100 + join(HIDDEN), put=put)
    for data in join(inner, B), join(A, inner, B), join(pax({"mtime": 1}), inner, B):
        assert ("x.bat", X) not in read(data) and BOTH[1] in read(data) and says(data) == {}
    whole = (b"J" * 100 + join(HIDDEN)).ljust(5 * BLOCK, b"J")
    parts = [(n * BLOCK, BLOCK) for n in range(5)]
    for inner in sparse("f", [(0, len(whole))], len(whole), whole), sparse("f", parts[:4], len(whole), whole, [parts[4:]]):
        assert read(join(inner, B)) == [("f", whole), ("f", whole), BOTH[1]] and says(join(inner, B)) == {}


def test_files_with_a_slash_at_the_end():
    """In the oldest archives these are folders. Most programs still take them for some."""
    assert read(join(A, entry("d/", kind="\0", magic=OLD), entry("e/"), B)) == BOTH
    assert read(join(A, entry("x.bat/", X), B)) == ALL                                  # Python unpacks it


# ---------------------------------------------------------------- archives that hide files

@pytest.mark.parametrize("carrier", [
    entry("l", HIDDEN, "2", link="a.txt"), entry("l", HIDDEN, "3"), entry("l", HIDDEN, "4"), entry("l", HIDDEN, "6"),
    entry("l", HIDDEN + entry("n", kind="2", link="/etc"), "3"), entry("l/", HIDDEN), entry("l", HIDDEN, "V", magic=GNU),
    pax({"size": 2 * BLOCK}) + entry("l", HIDDEN, "5", size=0),
    pax({"size": 2 * BLOCK}) + entry("l", HIDDEN, "2", size=0, link="a"),
    pax({"size": 2 * BLOCK}) + entry("l", HIDDEN, "1", size=0, link="a"),
    pax({"mtime": "1.5"}) + entry("l", HIDDEN, "1", link="a.txt"), entry("l", HIDDEN + END, "6")],
    ids=["link", "character device", "block device", "pipe", "two", "slash", "volume", "pax folder", "pax link",
         "pax hard link", "hard link", "end"])
def test_files_in_the_data_of_what_has_none(scanner, tmp_path, carrier):
    """GNU tar up to version 1.35 passed over such data when it listed an archive, but took them for more entries
    when it unpacked one (CVE-2026-5704). 7-Zip takes them for contents."""
    data = join(A, carrier, B)
    files = read(data)
    assert [f for f in files if not f[1].startswith(HIDDEN)] == ALL and says(data) == {DIFFERS: 4} == says(join(A, carrier))
    rep = scan(scanner, tmp_path, data)
    assert rep.verdict == "suspicious" and "x.bat" in detail(rep, DIFFERS)


@pytest.mark.parametrize("kind, data", [("2", b""), ("1", b""), ("5", b""), ("6", b""), ("0", b""), ("0", TEXT)])
def test_what_is_worth_hiding(kind, data):
    """A link can lead out of the folder. A folder, a pipe or an empty file does no harm."""
    data = join(A, entry("l", entry("n", data, kind, link="/etc"), "3"), B)
    assert says(data) == ({DIFFERS: 4} if kind in "12" or TEXT in data[len(A):-len(B) - len(END)] else {})
    assert says(join(A, entry("l", entry("n/", TEXT), "3"), B)) == {ODD: 1}


def test_an_entry_hidden_in_a_file():
    """The other way round: tar reads on behind the link and finds a file. 7-Zip passes over the start of that file
    as the contents of the link, and finds one in what is left of it."""
    data = join(A, entry("l", kind="2", link="a.txt", size=2 * BLOCK), entry("f", JUNK + HIDDEN), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


def test_an_entry_hidden_in_a_header_that_gnu_tar_does_not_take(scanner, tmp_path):
    """bsdtar takes what comes before the first wrong digit for the size, and passes over the contents."""
    for kind in "xgLD0":
        data = join(A, entry("p", HIDDEN, kind, magic=GNU, put={124: b"%011oJ" % len(HIDDEN)}), B)
        assert set(ALL) <= set(read(data)) and says(data) == {DIFFERS: 4}
        assert detail(scan(scanner, tmp_path, data), DIFFERS) == \
            '"x.bat" stands in what some programs take for the contents of "p"'


def test_two_sizes(scanner, tmp_path):
    """TARmageddon (CVE-2025-62518): a pax header gives the right size of an archive in the archive, and the header
    itself says 0. Faulty programs go by that and take the files of the inner archive for some of the outer one."""
    inner = join(entry("x.bat", X), entry("x.com", EICAR))
    data = join(A, pax({"size": len(inner)}) + entry("inner.tar", inner, size=0), B)
    assert says(data) == {DIFFERS: 4} and set(read(data)) == {*BOTH, ("x.bat", X), ("x.com", EICAR), ("inner.tar", inner)}
    rep = scan(scanner, tmp_path, data)
    assert rep.verdict == "malicious" and "x.bat" in detail(rep, DIFFERS)
    # The same archive with one size
    data = join(A, pax({"size": len(inner)}) + entry("inner.tar", inner), B)
    assert says(data) == {} and read(data) == [BOTH[0], ("inner.tar", inner), BOTH[1]]
    # A harmless wrong size in front of it changes nothing.
    data = join(A, entry("l", kind="2", link="a.txt", size=5000), pax({"size": 2 * BLOCK}) + entry("f", HIDDEN, size=0), B)
    assert says(data) == {DIFFERS: 4}


def test_the_size_that_counts():
    """The one in the pax header, if there is one."""
    assert read(join(A, pax({"size": len(X)}) + entry("x.bat", X, size=0), B)) == ALL
    data = join(A, pax({"size": 0}) + entry("x", HIDDEN), B)
    assert read(data) == [BOTH[0], ("x", HIDDEN), ALL[1], BOTH[1]] and says(data) == {DIFFERS: 4}
    # libarchive reads one that starts with a blank or has something behind the digits, and takes 0 for any other text.
    for size, end in ((" 512", 512), ("512x", 512), ("x", 0)):
        data = join(A, pax({"size": size}) + entry("x", pad(X) + HIDDEN if end else HIDDEN), B)
        assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    # GNU tar also goes by one for all entries that follow.
    data = join(pax({"size": len(X)}, "g") + entry("x.bat", X, size=0))
    assert read(data) == [ALL[1]]


@pytest.mark.parametrize("more", [
    {}, {"GNU.sparse.numblocks": 0}, {"GNU.sparse.numblocks": 1}, {"GNU.sparse.numblocks": 1, "GNU.sparse.map": "0"},
    {"GNU.sparse.numblocks": 1, "GNU.sparse.offset": 0}])
def test_the_whole_size_of_a_file_without_a_map(more):
    """This is meant for files with holes. If there is no map of these, GNU tar takes it for what is stored."""
    for key in "GNU.sparse.size", "GNU.sparse.realsize":
        data = join(A, pax({**more, key: BLOCK}) + entry("f", JUNK + HIDDEN), B)
        assert read(data) == [BOTH[0], ("f", JUNK + HIDDEN), ("f", JUNK), ALL[1], BOTH[1]] and says(data) == {DIFFERS: 4}
        data = join(A, pax({**more, key: 2 * BLOCK}) + entry("f", TEXT), entry("g", HIDDEN), B)
        assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


def test_the_whole_size_for_all_files():
    data = join(A, pax({"GNU.sparse.size": BLOCK}, "g") + pax({"size": 3 * BLOCK}) + entry("f", JUNK + HIDDEN), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    # The last of these headers counts, and in it the first of two such lines.
    data = join(A, pax(record("path", "x.bat") + record("path", "y"), "g") + entry("z", X), B)
    assert ("x.bat", X) in read(data)
    data = join(A, pax({"path": "x.bat"}, "g"), pax({"mtime": 1}, "g") + entry("z", X), B)
    assert ("z", X) in read(data) and ("x.bat", X) in read(data) and says(data) == {}               # they add up for Python


@pytest.mark.parametrize("magic", [GNU, OLD])
def test_a_map_for_a_header_of_another_kind(magic):
    """GNU tar doesn't look at a map in a pax header if the header behind it isn't one of the pax format."""
    more = {"GNU.sparse.numblocks": 1, "GNU.sparse.map": f"0,{3 * BLOCK}"}
    data = join(A, pax({**more, "GNU.sparse.size": BLOCK}) + entry("f", JUNK + HIDDEN, magic=magic), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


def test_what_a_sparse_file_swallows():
    """The parts of the file add up to more than it has. GNU tar goes by that sum when it unpacks the file and takes
    the next header for contents, but not when it lists the archive."""
    more = {"GNU.sparse.size": 4096, "GNU.sparse.numblocks": 2, "GNU.sparse.map": "0,512,2048,512"}
    data = join(A, pax(more) + entry("cache", bytes(BLOCK)), entry("f", HIDDEN), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    assert says(join(A, pax(more) + entry("cache", bytes(2 * BLOCK)), entry("f", HIDDEN), B)) == {}


def test_an_entry_behind_junk_in_another_file():
    """GNU tar and bsdtar pass over a block that is no header. So one in front of the hidden entry changes nothing."""
    data = join(A, pax({"size": 3 * BLOCK}) + entry("f", JUNK + HIDDEN, size=0), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    # The place where the other programs go on needn't be a right header either.
    data = join(A, pax({"size": 3 * BLOCK}) + entry("f", HIDDEN + JUNK, size=0), JUNK, B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4
    # Without anything hidden: a wrong size, as damage can cause it
    data = join(A, pax({"size": 3 * BLOCK}) + entry("f", TEXT * 70, size=0), B)
    assert DIFFERS not in says(data)


@pytest.mark.parametrize("data", [
    join(A, entry("l", kind="1", link="a.txt", size=5000), HIDDEN, B),
    join(A, entry("l", kind="1", link="a.txt", size=5000, magic=GNU), HIDDEN, B),
    join(A, entry("d/", kind="5", size=len(X)), HIDDEN, B), join(A, entry("d/", kind="5", size=2 * BLOCK), HIDDEN, B),
    join(A, entry("d", kind="5", size=10 ** 9), HIDDEN, B), join(A, entry("l", kind="2", link="a.txt", size=5), HIDDEN, B),
    join(A, entry("l", kind="2", link="a.txt", size=5), entry("m", kind="2", link="b.txt", size=5), HIDDEN, B),
    join(A, entry("l", kind="2", link="a.txt", size=2000), entry("m", kind="2", link="b", size=2 * BLOCK), HIDDEN, B),
    join(A, pax({"mtime": 1}) + entry("d", kind="5", size=2 * BLOCK), HIDDEN, B)],
    ids=["hard link", "GNU hard link", "folder", "folder that fits", "large folder", "link", "links", "sizes of the targets",
         "pax folder"])
def test_sizes_of_what_has_no_data(data):
    """Old programs wrote the size of the file into a hard link, that of the files in it into a folder, and the
    length of its target or the size of that into a link. One that fits by chance can't be told from an attack,
    but where others don't fit, the program was just careless."""
    assert read(data) == ALL and says(data) == {} and notes(data) == []


def test_the_size_of_a_links_target():
    """Here there is a right header in both places, as behind an empty file."""
    links = [entry(name, kind="2", link="a.txt", size=size) for name, size in (("l", 5), ("m", 5), ("n", 6))]
    assert says(join(A, *links[:2], entry("empty"), B)) == {} and read(join(A, *links[:2], B)) == BOTH
    assert says(join(A, links[2], links[0], entry("empty"), B)) == {DIFFERS: 4}
    device = entry("d", kind="3", link="a.txt", size=5)                         # (no program writes one with a target)
    assert says(join(A, device, links[0], B)) == {DIFFERS: 4}


def test_the_size_of_a_hard_link():
    """bsdtar minds it if the rest of the header is unusual, and doesn't see this header for all that follows."""
    data = join(A, entry("l", head("rest", 4 * BLOCK), "1", link="a.txt", magic=b"ustar\0XX"), HIDDEN, B)
    assert {("rest", HIDDEN + B), ("x.bat", X), ("l", head("rest", 4 * BLOCK))} <= set(read(data))
    assert says(data) == {DIFFERS: 4}
    # In the pax format it can have contents.
    data = join(A, pax({"mtime": "1.5"}) + entry("l", JUNK + HIDDEN, "1", link="a.txt"), B)
    assert set(read(data)) == {*ALL, *((name, JUNK + HIDDEN) for name in ("l", "a.txt"))}
    assert says(data) == {ODD: 1, DIFFERS: 4}


@pytest.mark.parametrize("kind", "12346")
def test_an_entry_behind_junk_in_what_has_no_contents(kind):
    """One block of junk in front of a hidden entry doesn't keep GNU tar from it."""
    data = join(A, pax({"mtime": 1}), entry("l", JUNK + HIDDEN, kind, link="a.txt"), B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4
    data = join(A, pax({"mtime": 1}), entry("l", JUNK * 3, kind, link="a.txt"), B)
    assert DIFFERS not in says(data)


@pytest.mark.parametrize("kind", ["D", "5", "6", "L", "x", "0"])
def test_sizes_that_gnu_tar_refuses(kind):
    """It goes on with the next block then. The others take the rest of the archive for contents."""
    data = join(A, head("d", kind=kind, magic=GNU, put={124: b"\x81" + bytes(8) + b"\x10\0\0"}), HIDDEN, B)
    assert set(read(data)) >= set(ALL)


def test_files_behind_the_end():
    """What cat makes of two archives. Only GNU tar reads the second, and only if it is told to (-i)."""
    for gap in (END, bytes(18 * BLOCK)):
        for data in join(A, HIDDEN, gap, B), b"J" * 100 + join(A, HIDDEN, gap, B):
            assert read(data) == ALL and says(data) == {ODD: 1} and notes(data) == []
    data = join(entry("d/", kind="5")) + join(B)
    assert read(data) == [BOTH[1]] and says(data) == {ODD: 1}


# ---------------------------------------------------------------- names

def test_names():
    long_name = "folder/" + "n" * 200 + ".txt"
    for data in (long(long_name) + entry(long_name[:100], TEXT, magic=GNU), pax({"path": long_name}) + entry("x", TEXT),
                 pax({"path": "first.txt"}) + pax({"path": long_name}) + entry("x", TEXT),
                 long("first.txt") + long(long_name) + entry("x", TEXT), pax({"path": long_name}, "X") + entry("x", TEXT),
                 pax(record("path", "first") + record("path", long_name)) + entry("x", TEXT)):
        assert read(join(data)) == [(long_name, TEXT)]
    assert read(join(entry("a.txt", TEXT, prefix="folder"))) == [("folder/a.txt", TEXT)]
    assert read(join(entry("a.txt", TEXT, prefix="n" * 155, put={500: b"J" * 12}))) == [("n" * 155 + "/a.txt", TEXT)]
    assert read(join(entry("n" * 100, TEXT))) == [("n" * 100, TEXT)]
    assert read(join(entry("L", b"n" * BLOCK, "L") + entry("a.txt", TEXT))) == [("n" * BLOCK, TEXT)]
    assert read(join(entry(b"r\xc3\xa9sum\xe9", TEXT))) == [("r\u00e9sum\ufffd", TEXT)]
    assert read(join(long("x\0.txt") + entry("y", TEXT))) == [("x", TEXT)]
    assert read(join(pax({"comment": "", "path": "x"}) + entry("y", TEXT))) == [("x", TEXT)]
    # The long target of a link changes nothing.
    assert read(join(pax({"path": "x"}) + long("path=z", "K") + entry("y", TEXT))) == [("x", TEXT)]


@pytest.mark.parametrize("data", [
    long("x.bat") + pax({"path": "x.txt"}) + entry("y.txt", X),                 # bsdtar goes by the first of the two
    pax({"path": "x.bat\0.txt"}) + entry("x.txt", X),                           # 7-Zip doesn't take a name with a zero
    pax({"path": "x.txt\0.bat"}) + entry("x.bat", X),
    pax(record("path", "x.bat") + b"junk\n") + entry("x.txt", X),               # only GNU tar takes what is in front
    pax(record("path", "x.txt") + b"junk\n") + entry("x.bat", X),               # of a line that makes no sense
    pax(record("path", "x.txt") + b"\0") + entry("x.bat", X),                   # which a zero is for bsdtar only
    pax({"path": "x.txt"}) + long("x.bat") + entry("y.txt", X),                 # its new versions take the last of the two
    long("x.txt") + pax({"path": "x.bat"}) + entry("y.txt", X),
    pax({"path": "x.bat"}, "g") + entry("x.txt", X),                            # only GNU tar takes a name for all
    pax({"path": "x.txt"}, "g") + entry("x.bat", X),
    pax({"path": "x.txt", "GNU.sparse.name": "x.bat"}) + entry("y.txt", X),     # 7-Zip doesn't know this one
    pax({"path": "x.bat", "GNU.sparse.name": "x.txt"}) + entry("y.txt", X),
    long("n" * 16380 + ".txt") + entry("x.bat", X)])                            # 7-Zip doesn't take such a long name
def test_a_file_with_two_names(data):
    """It is scanned under both if they have different endings."""
    assert {("x.bat", X), ("a.txt", TEXT)} <= set(read(join(A, data, B)))


@pytest.mark.parametrize("kind", ["V", "A"])
def test_a_name_that_goes_to_the_second_next_entry(kind):
    """bsdtar gives no file for a volume's label and Solaris' access lists. So it gives the name to the next one."""
    data = join(A, long("x.bat"), entry("label", kind=kind), entry("y.txt", X), B)
    assert ("x.bat", X) in read(data) and ("y.txt", X) in read(data)


def test_a_label_with_a_wrong_size():
    """bsdtar up to version 3.7 doesn't look at it, and the others end or go on with the next header."""
    data = join(A, long("x.bat"), entry("label", kind="V", put={124: b"\xff" * 12}), entry("y.txt", X), B)
    assert set(read(data)) == {*ALL, ("y.txt", X)} and says(data) == {ODD: 1}


def test_a_long_name_that_is_longer_than_its_size():
    """GNU tar reads it up to the end of the block."""
    data = join(A, JUNK, entry("L", b"x.txt.bat", "L", size=5) + entry("f", X), B)         # Python stops at the junk
    assert read(data) == [BOTH[0], ("x.txt.bat", X), ("x.txt", X), BOTH[1]] and says(data) == {ODD: 1}


def test_names_in_a_pax_header_with_a_bad_line():
    """GNU tar takes what is in front of it, 7-Zip nothing, or all if it is a zero, and libarchive never takes a name.
    npm takes all other lines. For Python the last name of both kinds counts."""
    lines = record("GNU.sparse.name", "x.txt") + record("path", "x.bat")
    for rest in b"junk", b"\0", b"junk\n" + record("path", "x.js"):
        names = ["x.txt", "y.txt", *(["x.js"] if b"js" in rest else []), "x.bat"]
        assert [m.name for m in members(join(pax(lines + rest) + entry("y.txt", X))) if m.name] == names


def test_folders_in_a_header():
    """GNU tar and libarchive don't take one together with GNU tar's mark, as times can stand there. 7-Zip does, which
    only matters if it leads somewhere else."""
    def names(folder, magic):
        return [m.name for m in members(join(entry("a.txt", TEXT, prefix=folder, magic=magic)))]
    assert names("14000000000", GNU) == names("folder", GNU) == names("/", OLD) == names("d", OLD) == ["a.txt"]
    for folder in "/etc", "C:/d", "../..":
        assert names(folder, GNU) == ["a.txt", f"{folder}/a.txt"] and names(folder, USTAR) == [f"{folder}/a.txt"]
    assert names("folder", b"ustarXXX") == ["folder/a.txt"]


def test_a_folder_with_contents_and_a_slash():
    assert ("x.bat", X) in read(join(A, entry("x.bat/", X, "3"), B))


def test_all_names_are_checked(scanner, tmp_path):
    """Only 7-Zip puts this file into the folder that an old GNU header gives."""
    rep = scan(scanner, tmp_path, join(A, entry("b.txt", TEXT, prefix="../../..", magic=GNU)))
    assert found(rep)["Member name climbs out of the folder it unpacks to"] == 4
    assert list(inside(rep)) == ["a.txt", "b.txt"]


def test_headers_that_say_more_about_nothing():
    for data in (join(A, long("x.bat"), end=b""), join(A, long("x.bat")), join(A, pax({"path": "x.bat"}))):
        assert read(data) == [BOTH[0]] and says(data) == {ODD: 1}
    # A name goes to the next entry, and only for npm to one behind a damaged header.
    assert read(join(A, long("x.bat"), JUNK, B)) == [*BOTH, ("x.bat", TEXT)]


@pytest.mark.parametrize("kind", "LKxXg")
def test_a_header_that_7_zip_takes_for_a_file(kind):
    """It does so if the end of its last block is missing."""
    data = A + head("x.bat", len(X), kind, magic=GNU) + X
    assert read(data) == [BOTH[0], ("x.bat", X)]
    assert read(data + bytes(BLOCK - len(X))) == [BOTH[0]]


# ---------------------------------------------------------------- numbers

@pytest.mark.parametrize("size", [
    b"%011o\0", b"%011o ", b"%12o", b"%10o \0", b"%012o", b"       %o\0", b"%o", b"\0%010o\0", b"%06o9999 ", b"%06o\0junk",
    b"\t%09o \0"])
def test_sizes(size):
    size = (size % len(X)).ljust(12, b"\0")
    assert set(read(join(A, entry("x.bat", X, put={124: size}), B))) >= set(ALL)


def test_sizes_in_other_forms():
    for size in (b"\x80" + len(X).to_bytes(11, "big"), b"+AAAAAAAAAN\0"):
        assert set(read(join(A, entry("x.bat", X, put={124: size}), B))) >= set(ALL)
    long_text = b"x" * (5 * 64 + 7)
    assert ("x.bat", long_text) in read(join(A, entry("x.bat", long_text, put={124: b"+AAAAAAAAFH\0"}), B))
    inner = join(HIDDEN)                                        # all programs read this one alike
    data = join(A, entry("f", inner, put={124: b"\x80" + len(inner).to_bytes(11, "big")}), B)
    assert read(data) == [BOTH[0], ("f", inner), BOTH[1]] and says(data) == {}


@pytest.mark.parametrize("size", [b"\x80\0\0\0\x80" + bytes(7), b"\xc0" + bytes(11), b"-1".ljust(12, b"\0"),
                                  b"\x81" + bytes(11), b"\x80\1" + bytes(9) + b"\x0d", b"%011oJ" % 1024])
def test_sizes_that_gnu_tar_does_not_take(size):
    """It goes on with the next block then."""
    data = join(A, head("f", put={124: size}), HIDDEN, B)
    assert set(ALL) <= set(read(data))


def test_a_header_that_gnu_tar_does_not_take():
    """The name in front of it doesn't count for the next file then, and neither does what it says itself."""
    data = join(A, long("c.txt") + head("p", kind="x", put={124: b" " * 12}) + entry("x.bat", X), B)
    assert ("x.bat", X) in read(data)
    size = record("size", len(X))
    data = join(A, entry("p", size, "x", put={124: b"%010oJ\0" % len(size)}) + entry("x.bat", X, put={124: b"\xff" * 12}), B)
    assert read(data) == ALL
    data = join(A, pax({"size": 13}) + head("p", kind="x", put={124: b"\xff" * 12}), HIDDEN, B)
    assert read(data) == [*ALL, ("b.txt", TEXT[:13])]           # the old versions of npm give the size to the last file
    other = make_zip({"b.txt": TEXT})
    data = A + pax({"size": 13}) + head("p", kind="x", put={124: b"\xff" * 12}) + other
    assert members(data)[-1].data == other
    # It is a damaged header, too, if one that says more was in front of it that not all programs mind.
    data = join(A, pax({"size": 0}) + entry("label", kind="V"), head("x.bat", put={124: b"\xff" * 12}), B)
    assert says(data) == {ODD: 1}


@pytest.mark.parametrize("wrong", ["9999999999999999999", "9223372036854775808", "-1", "", "1 "])
def test_the_last_right_size_counts(wrong):
    lines = record("size", 2 * BLOCK) + record("size", wrong)
    assert {("f", HIDDEN), ("x.bat", X), BOTH[1]} <= set(read(join(A, pax(lines) + entry("f", HIDDEN, size=0), B)))


def test_a_size_in_a_line_that_is_cut_off():
    """libarchive since version 3.8 takes it."""
    data = join(A, pax(b"13 size=1024J") + entry("f", HIDDEN, size=0), B)
    assert {("f", HIDDEN), ("x.bat", X), BOTH[1]} <= set(read(data)) and says(data) == {DIFFERS: 4}
    assert says(join(A, pax(b"13 mime=1024J") + entry("f", HIDDEN, size=0), B)) == {}
    # A name in it only counts for older versions of Python.
    assert read(join(A, pax(b"14 path=x.batJ") + entry("y.txt", X))) == [BOTH[0], ("y.txt", X), ("x.bat", X)]


def test_numbers_with_many_zeros_in_front():
    data = join(A, pax({"size": b"%040d" % (2 * BLOCK)}) + entry("f", HIDDEN, size=0), B)
    assert {("f", HIDDEN), ("x.bat", X), BOTH[1]} <= set(read(data)) and says(data) == {DIFFERS: 4}
    data = join(A, pax(b"0" * 30 + b"44 path=x.bat\n") + entry("f", X), B)
    assert read(data) == [*ALL, ("f", X)] and says(data) == {}                          # npm doesn't take such a line
    for text in b"9" * 6000, b"0" * 6000 + b"9" * 6000, b"0" * 6000:
        assert set(read(join(A, pax({"size": text}) + entry("x.bat", X), B))) >= {BOTH[0], ("x.bat", X)}
    assert read(join(A, pax(b"9" * 19 + b" path=y.txt\n") + entry("x.bat", X), B)) == ALL


@pytest.mark.parametrize("check", [b"%06o\0 ", b"%6o  ", b"%08o", b"%7o\0", b"%06o\0J", b"\0%06o\0", b"%05o  \0", b"%o"])
def test_checksums(check):
    total = sum(HIDDEN[:148]) + 256 + sum(HIDDEN[156:BLOCK])
    data = join(A, entry("x.bat", X, check=(check % total).ljust(8, b" ")), B)
    assert read(data) == ALL and says(data) == {}
    assert read(join(A, entry("x.bat", X, put={136: b"%012o" % 0o14000000000}), B)) == ALL         # a digit in front of it


@pytest.mark.parametrize("size", [b"\xff" * 12, b"-0000000005\0", b"\x81" + bytes(11)])
def test_a_size_that_only_the_pax_header_has(size):
    """libarchive since version 3.8 and npm don't look at the other one then. No other program goes on behind that
    header."""
    data = join(A, pax({"size": len(X)}) + entry("x.bat", X, put={124: size}), B)
    # npm's old versions refuse such a header, too, and give the size to b.txt.
    refused = size[:1] == b"\x81"
    assert set(read(data)) >= set(ALL) and says(data) == {ODD: 1, **({DIFFERS: 4} if refused else {})}
    data = join(A, pax({"path": "y"}) + entry("x.bat", X, put={124: size[:1] * 12}), B)
    assert read(data) == BOTH + ([("y", TEXT)] if refused else []) and says(data) == {ODD: 1}
    # A size for all files does for npm, too.
    assert read(join(A, pax({"size": len(X)}, "g") + entry("x.bat", X, put={124: size}))) == ALL[:2]


def test_checksums_of_signed_bytes():
    """The first programs added up the bytes of a header as numbers from -128 to 127."""
    h = head("\u00fcb.txt\x7f\u0400", len(TEXT))
    total = sum(b - 256 if b > 127 else b for b in h[:148] + h[156:]) + 256
    assert total != int(h[148:154], 8)
    data = join(entry("\u00fcb.txt\x7f\u0400", TEXT, check=b"%06o\0 " % total))
    assert analysis.detect_type(data) == "tar" and read(data) == [("\u00fcb.txt\x7f\u0400", TEXT)] and says(data) == {}


# ---------------------------------------------------------------- npm's own reader

SHORT = record("mtime", 1)


def checked(data: bytes, form: bytes) -> bytes:
    """With the checksum of the first header in another form."""
    return data[:148] + form % int(data[148:154], 8) + data[156:]


@pytest.mark.parametrize("carrier", [
    entry("f", JUNK + HIDDEN, link="x"), entry("d", JUNK + HIDDEN, "D", link="x"),      # only links have a target
    entry("", JUNK + HIDDEN),                                                           # and a file has a name
    checked(entry("f", JUNK + HIDDEN), b"%08o"),                                # eight digits run into the next field
    entry("f", JUNK + HIDDEN, put={108: b"\x81"}), entry("f", JUNK + HIDDEN, put={329: b"\x80" + b"\xff" * 7}),
    pax({"size": BLOCK}) + JUNK + entry("f", JUNK + HIDDEN),                    # what it knows counts behind damage, too
    pax(b"junk\n" + record("size", BLOCK)) + entry("f", JUNK + HIDDEN),         # a bad line doesn't end the header
    pax({"size": 0}) + entry("L", pad(b"n.txt") + entry("y") + HIDDEN, "L") + entry("f", TEXT),
    entry("f", JUNK + HIDDEN, put={116: b"\xff" + bytes(6) + b"\5"}),            # far below zero
    entry("f", JUNK + HIDDEN, put={476: b"\x81"}), entry("f", JUNK + HIDDEN, put={488: b"\x81"}),        # star's times
    pax({"path": ""}) + entry("f", JUNK + long("x.bat") + entry("g", X)),       # version 7 has no name for f then
    pax({"uid": 5}) + entry("f", JUNK + HIDDEN, put={108: b"\x81"}),            # but it doesn't mind this number then
    entry("p", pad(SHORT) + HIDDEN, "x", link="t") + entry("f", TEXT),          # only version 6 minds these
    entry("p", pad(SHORT) + HIDDEN, "g", link="t") + entry("f", TEXT),
], ids=["target", "folder", "name", "sum", "user", "device", "damage", "line", "zero", "group", "atime", "ctime", "path",
        "given", "x", "g"])
def test_files_that_only_npm_finds(carrier):
    """Its reader refuses headers that all others take, and then goes on right behind them. A size of 0 for the next
    file counts for a header in front of that, too."""
    data = join(A, carrier, B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4
    assert [m.finding.detail for m in members(data) if m.finding and m.finding.title == DIFFERS] == [
        'npm finds "x.bat" in it, and other programs don\'t']


@pytest.mark.parametrize("size, kind", [("x", "L"), ("x", "x"), ("0x", "L"), ("nan", "x")])
def test_a_senseless_size_in_front_of_another_header(size, kind):
    """Up to version 7.5.15, npm's reader goes on right behind the header then, and newer versions behind its data."""
    body = pad(b"n.txt" if kind == "L" else b"9 mtime=1\n") + entry("y") + HIDDEN
    data = join(A, pax({"size": size}) + entry("m", body, kind) + entry("f", TEXT), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


def test_a_size_that_counts_for_a_long_name():
    """CVE-2026-53655: up to version 7.5.15, npm's reader took the size in a pax header for that of the next header of any
    kind. This gives other contents to b.txt, which all programs find."""
    data = join(A, pax({"size": 2 * BLOCK}) + long("n.txt") + entry("f", JUNK * 2, size=0), entry("b.bat", X + X))
    assert read(data) == [BOTH[0], ("n.txt", JUNK * 2), ("b.bat", X + X), ("n.txt", pad(X + X) + bytes(BLOCK))]
    assert says(data) == {DIFFERS: 4}


@pytest.mark.parametrize("kind", "VZS")
def test_a_size_for_a_header_that_npm_passes_over(kind):
    """Since version 7.5.16 it only counts for files, links and folders."""
    data = join(A, pax({"size": 3 * BLOCK}) + entry("l", kind=kind) + JUNK + HIDDEN, B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4


def test_npms_numbers():
    """It takes the numbers that JavaScript does. Up to version 6, a size for all files counts more than that of one."""
    for size in "0x200", "51.2e1", "+512", " 512 ", "0b1000000000", "0o1000", "512.", "511.5":
        data = join(A, pax({"size": size}) + entry("f", JUNK + HIDDEN), B)
        assert ("f", JUNK[:int(float(size))] if size == "511.5" else JUNK) in read(data) and ("x.bat", X) in read(data)
        assert says(data)[DIFFERS] == 4
    for size in "", "x", "-5", "0x", "1_0", "infinity":                         # the oldest version finds x.bat with all but
        assert ("x.bat", X) in read(join(A, pax({"size": size}) + entry("f", JUNK + HIDDEN), B))    # the first of these
    for size in "Infinity", "1e999", "9" * 5000, "0x" + "f" * 5000:                         # one that takes all the rest
        data = join(A, pax({"size": size}) + entry("f", JUNK + HIDDEN), B)
        assert ("f", data[data.index(JUNK):]) in read(data)
    data = join(A, pax({"size": BLOCK}, "g") + pax({"size": 3 * BLOCK}) + entry("f", JUNK + HIDDEN), B)
    assert {("f", JUNK), ("x.bat", pad(X))} <= {*read(data)} and says(data) == {DIFFERS: 4}


def test_what_npm_takes_as_all_others_do():
    """Numbers below zero, a folder name so long that it stands where star has its times, times in GNU tar's own format,
    and a link's target that looks like a line of a pax header."""
    for front, more in [(b"", {"put": {108: b"\xff" * 8, 116: b"\x80" + b"\0" * 6 + b"\5"}}),
                        (b"", {"prefix": "d" * 131 + "\u00e9" * 8}), (b"", {"magic": GNU, "put": {476: b"\x81"}}),
                        (long("13 size=512\n", "K"), {})]:
        data = join(A, front + entry("f", JUNK + HIDDEN, **more), B)
        assert ("x.bat", X) not in read(data) and says(data) == {}


def test_npms_names():
    data = join(A, entry("n.txt", b"x.bat\0", "N") + entry("f", X), B)
    assert ("x.bat", X) in read(data) and says(data) == {ODD: 1}
    for more in pax({"path": "x.bat"}) + JUNK, pax(b"junk\n" + record("path", "x.bat")):
        assert ("x.bat", X) in read(join(A, more + entry("f", X), B))


def test_what_npm_finds_in_an_archive_that_is_cut_off():
    data = join(A, long("n.txt"), entry("x.bat", X * 200))
    for end in range(len(A) + 3 * BLOCK, len(data) - len(END), 100):
        assert DIFFERS not in says(data[:end]), end


def test_a_file_behind_one_block_of_zeros():
    """For npm the archive goes on there. All others end, as they do behind two of these."""
    data = join(A, bytes(BLOCK), HIDDEN)
    assert set(read(data)) == {BOTH[0], ("x.bat", X)} and says(data) == {DIFFERS: 4, ODD: 1}


def test_what_an_old_program_left_behind_the_end():
    """Some wrote one block of zeros, and then what their buffer still held from 20 blocks before. npm finds a few of
    the files twice then, the last one cut off. That's only worth a report if they aren't the same."""
    files = [(f"{i}.txt", b"text %d\r\n" % i * 100) for i in range(10)]
    archive = b"".join(entry(*f) for f in files)
    data = archive + bytes(BLOCK) + archive[11 * BLOCK:20 * BLOCK]
    assert len(data) == 40 * BLOCK and says(data) == {ODD: 1}
    for other in ("5.txt", b"echo 5\r\n" * 100), ("5.txt", files[5][1][:600]), ("5.bat", files[5][1]):
        left = b"".join(entry(*f) for f in [*files[:5], other, *files[6:]])
        assert says(archive + bytes(BLOCK) + left[11 * BLOCK:20 * BLOCK]) == {DIFFERS: 4, ODD: 1}


# ---------------------------------------------------------------- Python's own reader, which pip uses

MAP_IN_FRONT = {"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "f", "GNU.sparse.realsize": BLOCK}


def back(blocks: int) -> bytes:
    """An entry with a size less than zero, which leads back to an earlier place."""
    return entry("b", put={124: b"\xff" * 4 + (-blocks * BLOCK).to_bytes(8, "big", signed=True)})


def pythons(data: bytes, tmp_path) -> set:
    """What this version of Python unpacks: the endings of the names, and the contents."""
    out = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m, _ in zip(t, range(50)):                                      # older versions can go round in circles
                if (m.isreg() or m.type not in tarfile.SUPPORTED_TYPES) and m.size > 0:
                    t.makefile(m, tmp_path / "f")
                    out.add((split(m.name.rstrip("/")).ending, (tmp_path / "f").read_bytes().rstrip(b"\0")))
    except (tarfile.TarError, ValueError, OSError):
        pass
    return {(ending, body) for ending, body in out if body}


def also(data: bytes) -> set:
    return {(split(name).ending, body.rstrip(b"\0")) for name, body in read(data)}


@pytest.mark.parametrize("carrier", [
    pax({"size": BLOCK}) + pax({"size": 3 * BLOCK}) + entry("f", JUNK + HIDDEN),        # the first of two sizes counts
    entry("x", SHORT + record("size", BLOCK), "x", size=len(SHORT)) + entry("f", JUNK + HIDDEN),        # it reads on
    long("n.txt") + entry("d/", HIDDEN, "\0"), pax({"path": "n.txt"}) + entry("d/", HIDDEN, "\0"),
    checked(HIDDEN, b"0_%05o\0"),                                               # that's a number for Python
    entry("f", HIDDEN) + back(3), entry("f", HIDDEN) + entry("g", put={124: b"-00000003000"}),
    pax({**MAP_IN_FRONT, "size": 2 * BLOCK}) + entry("g", pad(b"1\n0\n512\n") + JUNK) + entry("h", HIDDEN),
    entry("x.bat", pad(X) + JUNK * 40, put={124: b"\xff" * 10 + (BLOCK - 0x4000).to_bytes(2, "big", signed=True)}),
], ids=["two", "behind", "folder", "path", "sum", "back", "minus", "map", "rest"])
def test_files_that_only_python_finds(tmp_path, carrier):
    """In front of a file it takes the first of several headers. It takes a file for a folder if its own header has a
    name with a slash at the end, whatever the long name is (CVE-2025-13462). Up to 2025, a size less than zero led it
    back to an earlier place (CVE-2025-8194), and it unpacked what is left of that size, divided by 16 KiB. And if a map
    of holes stands in front of the contents, and a pax header gives the size, it went on at a wrong place."""
    data = join(A, carrier, B)
    assert ("x.bat", X) in [(name, body.rstrip(b"\0")) for name, body in read(data)] and says(data)[DIFFERS] == 4
    assert [m.finding.detail for m in members(data) if m.finding and m.finding.title == DIFFERS] == [
        'Python finds "x.bat" in it, and other programs don\'t']
    assert pythons(data, tmp_path) <= also(data)


@pytest.mark.parametrize("name, more", [
    ("y.js", {}), ("y.js", {"kind": "\0"}), ("y.js", {"put": {136: b"\xff" * 11 + b"\1"}}),
    ("y.js", {"put": {124: b"\x80" + (len(X) + 41 * BLOCK).to_bytes(11, "big")}}), ("\u00fc.js", {"check": None})],
    ids=["usual", "old", "time", "size", "signed"])
def test_what_else_python_reads_there(tmp_path, name, more):
    """Entries that are nothing special stand in front of the hidden one, in what only Python takes for entries."""
    body = X + JUNK * 41
    if "check" in more:                                                         # the sum of its bytes from -128 to 127
        more = {"check": b"%06o\0 " % sum((b + 128) % 256 - 128 for b in head(name, len(body), check=b" " * 8))}
    data = join(A, long("n.txt") + entry("d/", entry(name, body, **more) + HIDDEN, "\0"), B)
    assert {(name, body), ("x.bat", X)} <= {*read(data)} and says(data) == {DIFFERS: 4}
    assert pythons(data, tmp_path) <= also(data)


@pytest.mark.parametrize("front", [
    pax({"size": BLOCK}) + pax({"path": "f"}),
    # Older versions of Python go on behind the size that counts in the end, and newer ones behind the one named "size".
    *(pax({"size": size, "GNU.sparse.realsize": real}) + pax({"size": 3 * BLOCK, "GNU.sparse.realsize": 3 * BLOCK})
      for size, real in ((2 * BLOCK, BLOCK), (3 * BLOCK, 2 * BLOCK)))], ids=["path", "real size", "size"])
def test_what_both_npm_and_python_find(tmp_path, front):
    """What several headers in front of a file say adds up for them."""
    data = join(A, front + entry("f", JUNK + HIDDEN), B)
    assert ("x.bat", X) in read(data) and pythons(data, tmp_path) <= also(data)
    assert [m.finding.detail for m in members(data) if m.finding] == [
        'npm and Python find "x.bat" in it, and other programs don\'t']


@pytest.mark.parametrize("more", [long("n.txt"), pax({"mtime": 1}), long("n", "K"), pax({"size": 3 * BLOCK})])
def test_a_size_and_another_header_in_front_of_a_file(tmp_path, more):
    """Where Python goes on behind these depends on its version."""
    data = join(A, pax({"size": 3 * BLOCK}) + more + entry("f", JUNK + HIDDEN), B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4} and pythons(data, tmp_path) <= also(data)


def test_a_second_round(tmp_path):
    """There, Python went by what it had read in the meantime."""
    data = join(A, pax({"mtime": 1}) + entry("f", JUNK + HIDDEN), pax({"size": BLOCK}, "g") + back(9), B)
    assert ("x.bat", pad(X)) in read(data) and says(data)[DIFFERS] == 4 and pythons(data, tmp_path) <= also(data)


def test_a_file_that_python_finds_twice():
    """If it is the same, that's no news. It isn't if one of them has holes."""
    holes = sparse("x.bat", [(BLOCK, BLOCK)], 2 * BLOCK, JUNK)
    for first, second in (HIDDEN, HIDDEN), (HIDDEN, holes), (holes, HIDDEN):
        data = join(A, first, long("n.txt") + entry("d/", second, "\0"), B)
        assert says(data) == ({} if first == second else {DIFFERS: 4})


def test_a_senseless_size_for_python(tmp_path):
    """It is 0, and the one behind it doesn't count."""
    for size in "x", "", "1.5", "9" * 5000:
        data = join(A, pax({"size": size}) + pax({"size": 2 * BLOCK}) + entry("f", HIDDEN), B)
        assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4} and pythons(data, tmp_path) <= also(data)


def test_a_file_with_a_slash_behind_its_name(tmp_path):
    """Python unpacks it all the same. The others take it for a folder, and most of them its contents for more files."""
    for file in entry("y.bat/", HIDDEN), long("y.bat/") + entry("f", HIDDEN), entry("", HIDDEN, "\0", prefix="y.bat"):
        data = join(A, file, B)
        assert {("y.bat", HIDDEN), ("x.bat", X)} <= {*read(data)} and says(data) == {DIFFERS: 4}
        assert pythons(data, tmp_path) <= also(data)


def test_what_ends_pythons_reading(tmp_path):
    """Lines and numbers that make no sense."""
    for front in (pax(b"0 path=y.txt\n"), pax({"GNU.sparse.realsize": "x"}), pax({"GNU.sparse.map": "0,x"}),
                  pax({"GNU.sparse.size": BLOCK, "GNU.sparse.map": f"-{BLOCK},{BLOCK}"}),
                  pax({"GNU.sparse.size": BLOCK, "GNU.sparse.offset": "x", "GNU.sparse.numbytes": "x"}),
                  pax({**MAP_IN_FRONT, "size": BLOCK}), entry("x", record("path", "n" * 500 + ".txt")[:BLOCK], "x")):
        data = join(A, front + entry("x.bat", X), B)
        assert {("x.bat", X), BOTH[1]} <= {*read(data)} and pythons(data, tmp_path) <= also(data)


def test_other_contents_for_python():
    data = join(A, pax({"size": BLOCK}) + pax({"size": 2 * BLOCK}) + entry("f", JUNK * 2), B)
    assert ("f", JUNK) in read(data) and ("f", JUNK * 2) in read(data) and says(data) == {DIFFERS: 4}
    data = join(A, entry("f", JUNK * 2, put={124: b"      1_000\0"}), B)
    assert ("f", JUNK) in read(data) and says(data)[DIFFERS] == 4


def test_pythons_names(tmp_path):
    for front in (pax({"path": "x.bat"}) + pax({"path": "x.txt"}), long("x.bat") + long("x.txt"),
                  entry("L", b"x.bat", "L", size=1), entry("x", SHORT + record("path", "x.bat"), "x", size=len(SHORT)),
                  pax(b"14 path=x.batJ")):
        data = join(A, front + entry("f", X), B)
        assert ("x.bat", X) in read(data) and says(data) == {} and pythons(data, tmp_path) <= also(data)


def test_a_map_that_only_python_reads(tmp_path):
    """It doesn't mind the mark in the header."""
    data = join(A, head("f", 2 * BLOCK, "S", put={386: pairs(SWAPPED), 483: b"%011o\0" % (2 * BLOCK)}) + ONE + TWO, B)
    assert ("f", TWO + ONE) in read(data) and says(data) == {DIFFERS: 4} and pythons(data, tmp_path) <= also(data)


@pytest.mark.parametrize("records, front", [
    ({"GNU.sparse.size": 2 * BLOCK, "GNU.sparse.map": "512,512,0,512"}, b""),
    (record("GNU.sparse.size", 2 * BLOCK) + b"".join(record("GNU.sparse." + key, n) for key, n in [
        ("offset", BLOCK), ("numbytes", BLOCK), ("offset", 0), ("numbytes", BLOCK)]), b""),
    ({**MAP_IN_FRONT, "GNU.sparse.realsize": 2 * BLOCK}, pad(b"202\n" + b"0\n0\n" * 200 + b"512\n512\n0\n512\n")),
], ids=["0.1", "0.0", "1.0"])
def test_a_map_in_the_first_of_two_pax_headers(tmp_path, records, front):
    """Python goes by all of them, and the other programs by the last one."""
    data = join(A, pax(records) + pax({"mtime": 1}) + entry("f", front + ONE + TWO), B)
    assert ("f", TWO + ONE) in read(data) and says(data) == {DIFFERS: 4} and pythons(data, tmp_path) <= also(data)


def test_a_map_in_more_blocks_that_only_python_reads(tmp_path):
    """In these blocks it passes over a part at the start of the file, and doesn't mind the mark in the header."""
    more = pairs([(0, BLOCK), (BLOCK, 0), (BLOCK, BLOCK)]).ljust(504, b"\0") + b"\1".ljust(8, b"\0")
    data = join(A, head("f", 3 * BLOCK, "S", put={386: pairs([(2 * BLOCK, BLOCK)] + [(0, 0)] * 3), 482: b"\1",
                                                  483: b"%011o\0" % (3 * BLOCK)}) + more
                + pad(pairs([(1, BLOCK - 1)])) + ONE + TWO + JUNK, B)
    assert ("f", b"\0" + JUNK[1:] + TWO + ONE) in read(data) and says(data)[DIFFERS] == 4
    assert pythons(data, tmp_path) <= also(data)


def test_what_python_finds_in_random_archives(tmp_path):
    """It goes on at places where no other program does, and this version of it finds nothing that isn't read."""
    pieces = [pax({"size": n}) for n in (0, BLOCK, 2 * BLOCK, 3 * BLOCK, 4 * BLOCK, "5_12", "x", "-512")]
    pieces += [pax({"size": 2 * BLOCK}, "g"), pax({"path": "p/"}), pax({"path": "p.js"}, "g"), long("l.txt"), long("l/")]
    pieces += [entry("f", JUNK + HIDDEN), entry("d/", HIDDEN, "\0"), entry("d/", HIDDEN), entry("l", HIDDEN, "2"),
               entry("z", HIDDEN, "Z"), entry("x", SHORT + record("size", BLOCK), "x", size=len(SHORT)), HIDDEN, B, JUNK,
               entry("m", JUNK, put={124: b"      1_000\0"}), sparse("s", [(BLOCK, BLOCK)], 2 * BLOCK, JUNK)]
    pieces += [pax({**MAP_IN_FRONT, **size}) + entry("g", pad(b"1\n0\n512\n") + JUNK) for size in ({}, {"size": 2 * BLOCK})]
    pieces += [entry("x.js/", HIDDEN), long("x.js/"), pax({"mtime": 1}), pax({"size": BLOCK}, "g"), *map(back, (3, 5, 9))]
    rng, count = random.Random(8), 0
    for _ in range(600):
        data = join(A, *rng.choices(pieces, k=rng.randrange(2, 7)))
        finds = pythons(data, tmp_path)
        assert finds <= also(data)
        count += len(finds)
    assert count > 900


# ---------------------------------------------------------------- damage

def test_cut_archives(scanner, tmp_path):
    data = join(A, entry("x.txt", X * 100))
    whole = len(A) + BLOCK
    x = members(data[:whole + 700])[-1]
    assert (x.name, x.data) == ("x.txt", (X * 100)[:700]) and x.damage == "only its first 700 bytes could be read"
    rep = scan(scanner, tmp_path, data[:whole + 700])
    assert found(rep) == {DAMAGED: 1} and rep.partly_scanned and rep.verdict == "clean"
    assert read(data[:whole]) == [BOTH[0], ("x.txt", b"")]
    for n in (1, 100, BLOCK - 1):                               # in the middle of a header
        assert read(data[:len(A) + n]) == [BOTH[0]] and notes(data[:len(A) + n]) == ["the end of the archive is missing"]
    data = long("x.bat") + pax({"path": "x.txt"}) + entry("y", X * 100)[:BLOCK + 700]
    assert [(m.name, m.damage) for m in members(data)] == [(name, x.damage) for name in ("x.txt", "x.bat")]
    # Programs that go by the other size find a damaged archive, but most don't.
    data = A + pax({"size": 1000}) + entry("x.txt", X * 70, size=0)[:BLOCK + 700]
    assert notes(data) == [] and read(data) == [BOTH[0], ("x.txt", (X * 70)[:700])] and says(data) == {}


def test_a_program_in_a_cut_archive(scanner, tmp_path):
    rep = scan(scanner, tmp_path, A + entry("x.com", EICAR + bytes(5000))[:BLOCK + 100])
    assert rep.verdict == "malicious" and inside(rep)["x.com"].verdict == "malicious"


def test_a_file_that_is_larger_than_the_archive():
    x = members(join(A, entry("x.bat", X, size=10 ** 9), B))[-1]
    assert x.name == "x.bat" and x.data.startswith(X) and x.damage.startswith("only its first")
    assert notes(join(A, entry("x.bat", X, size=10 ** 9), B)) == []


# ---------------------------------------------------------------- files with holes

ONE, TWO = b"1" * BLOCK, b"MZ".ljust(BLOCK, b"2")
SWAPPED = [(BLOCK, BLOCK), (0, BLOCK)]                  # the map of a file that is stored back to front


def pax_sparse(version: str, parts: list, real: int, data: bytes) -> bytes:
    places = [n for part in parts for n in part]
    if version == "0.0":
        lines = record("GNU.sparse.size", real) + record("GNU.sparse.numblocks", len(parts))
        lines += b"".join(record("GNU.sparse.offset", at) + record("GNU.sparse.numbytes", n) for at, n in parts)
        return pax(lines) + entry("x.bat", data)
    if version == "0.1":
        return pax({"GNU.sparse.name": "x.bat", "GNU.sparse.size": real, "GNU.sparse.numblocks": len(parts),
                    "GNU.sparse.map": ",".join(map(str, places))}) + entry("GNUSparseFile.0/x.bat", data)
    where = pad(b"".join(b"%d\n" % n for n in (len(parts), *places)))
    return pax({"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "x.bat",
                "GNU.sparse.realsize": real}) + entry("GNUSparseFile.0/x.bat", where + data)


@pytest.mark.parametrize("make", [
    lambda *how: sparse("x.bat", *how),
    *(lambda *how, version=version: pax_sparse(version, *how) for version in ("0.0", "0.1", "1.0"))],
    ids=["GNU", "pax 0.0", "pax 0.1", "pax 1.0"])
def test_files_with_holes(make):
    """Their holes aren't in the archive, only where they are. 7-Zip doesn't know all of these ways to say it, and
    unpacks what is there."""
    stored = b"1" * 512 + b"end"
    data = make([(512, 512), (2048, 3)], 3000, stored)
    whole = bytes(512) + b"1" * 512 + bytes(1024) + b"end" + bytes(3000 - 2051)
    first, one, two, last = read(join(A, data, B))
    assert [first, last] == BOTH and one == ("x.bat", whole) and two[1].endswith(stored)
    assert says(join(A, data, B)) == {} and notes(join(A, data, B)) == []
    data = make([(4096, 0)], 4096, b"")
    assert ("x.bat", bytes(4096)) in read(join(A, data, B)) and read(join(A, data, B))[-1] == BOTH[1]


def test_more_parts_than_a_header_has_room_for():
    """The rest of the map stands in blocks of its own behind the header."""
    parts = [(1024 * n, 512) for n in range(30)]
    stored = b"".join(bytes([65 + n]) * 512 for n in range(30))
    data = join(A, sparse("x.bat", parts[:4], 30 * 1024, stored, [parts[4:25], parts[25:]]), B)
    whole = b"".join(bytes([65 + n]) * 512 + bytes(512) for n in range(30))
    assert read(data) == [BOTH[0], ("x.bat", whole), ("x.bat", stored), BOTH[1]] and says(data) == {}


def test_a_map_that_ends_before_its_blocks():
    """A part with an empty length, or behind the end of the file: GNU tar stops there, and takes the block with more
    of the map for the start of the contents. libarchive passes over that block."""
    more = pad(pairs([(BLOCK, BLOCK)]))
    for first in [(0, BLOCK)], [(0, BLOCK), (5000, BLOCK)] * 2:
        put = {386: pairs(first), 482: b"\1", 483: b"%011o\0" % (2 * BLOCK)}
        data = join(A, entry("f", more + JUNK, "S", 2 * BLOCK, magic=GNU, put=put), HIDDEN, B)
        assert ("x.bat", X) in read(data)
        data = join(A, entry("f", more + JUNK, "S", BLOCK, magic=GNU, put=put), HIDDEN, B)
        assert ("x.bat", X) in read(data)


def test_more_of_a_map_that_starts_with_nothing():
    """libarchive takes what is there for the start of the contents. For GNU tar and 7-Zip there is a number."""
    more = pairs([(8 * BLOCK, BLOCK)]).ljust(BLOCK, b"\0")
    parts = b"\0" + b"0" * 11 + pairs([(0, BLOCK)])[12:] + pairs([(2 * n * BLOCK, BLOCK) for n in (1, 2, 3)])
    data = join(A, head("f", 5 * BLOCK, "S", magic=GNU, put={386: parts, 482: b"\1", 483: b"%011o\0" % (9 * BLOCK)}),
                more + ONE * 4 + TWO, B)
    assert {("f", more + ONE * 4), ("f", (ONE + bytes(BLOCK)) * 4 + TWO)} <= {*read(data)} and says(data) == {DIFFERS: 4}


def test_an_archive_in_the_first_file_of_an_archive():
    """This one has holes and more parts than there is room for in its header, which 7-Zip reads as well."""
    parts = [(2 * n * BLOCK, BLOCK) for n in range(5)]
    data = join(sparse("a.tar", parts[:4], 9 * BLOCK, HIDDEN + ONE * 3, [parts[4:]]), B)
    assert ("x.bat", X) not in read(data) and says(data) == {}


def test_a_map_that_starts_with_nothing():
    """libarchive then sees no map at all, and no blocks with more of it. GNU tar reads those, and stops at a part
    without a length."""
    data = join(A, head("x", BLOCK, "S", magic=GNU, put={482: b"\1", 483: b"%011o\0" % BLOCK}) + pad(pairs([(0, BLOCK)])),
                HIDDEN, B)
    assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    data = join(A, entry("x", ONE + TWO, "S", magic=GNU, put={386: b"%011o\0" % BLOCK, 483: b"%011o\0" % (2 * BLOCK)}), B)
    assert says(data) == {DIFFERS: 4}
    # Only GNU tar takes a number behind a zero.
    put = {386: b"\0%010o\0" % 0 + pairs([(0, 0)] * 3 + [(0, BLOCK)])[12:], 482: b"\1", 483: b"%011o\0" % (2 * BLOCK)}
    data = join(A, entry("x", pad(pairs([(BLOCK, BLOCK)])) + ONE, "S", magic=GNU, put=put), HIDDEN, B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4


def test_a_map_with_numbers_in_another_form():
    """Those that are too large for eight times ten digits."""
    put = {386: (b"\x80" + bytes(9) + b"\2\0") * 2, 483: b"\x80" + bytes(9) + b"\4\0"}
    data = join(A, entry("x.exe", TWO, "S", magic=GNU, put=put), B)
    assert ("x.exe", bytes(BLOCK) + TWO) in read(data) and says(data) == {}
    # libarchive ends one at the first wrong digit, and GNU tar the whole map.
    data = join(A, entry("x.exe", TWO, "S", magic=GNU, put={386: b"00000001000J" * 2, 483: b"%011o\0" % (2 * BLOCK)}), B)
    assert ("x.exe", bytes(BLOCK) + TWO) in read(data)
    for wrong in b"-0000000001\0" * 2, b"%011o\0" % 0 + b"-0000000001\0":
        data = join(A, entry("x", ONE, "S", magic=GNU, put={386: wrong, 483: b"%011o\0" % BLOCK}), HIDDEN, B)
        assert set(ALL) <= set(read(data))


def test_a_map_at_the_end_of_an_archive_that_is_cut_off():
    parts = [(0, 0)] * 125 + [(0, len(X))]
    data = join(A, pax_sparse("1.0", parts, len(X), X), end=b"")[:len(X) - BLOCK]
    assert ("x.bat", X) in read(data) and says(data) == {}


def test_a_map_that_leaves_something_out():
    """GNU tar makes a file of zeros from it, and 7-Zip unpacks the script."""
    for version in ("0.0", "0.1"):
        data = join(A, pax_sparse(version, [(4096, 0)], 4096, X), B)
        assert {X, bytes(4096)} <= {contents for name, contents in read(data) if name.endswith("x.bat")}


def test_parts_that_do_not_fill_their_blocks():
    """GNU tar starts each part of a file at a new block, and bsdtar right behind the last one."""
    data = join(A, pax_sparse("0.1", [(0, 3), (600, 5)], 605, pad(b"one") + b"after"), B)
    assert {b"one" + bytes(597) + b"after", b"one" + bytes(602)} <= {contents for _, contents in read(data)}


def test_parts_of_one_byte():
    """The Go language comes with test archives of this kind. GNU tar can't read them, as it expects each part in a block
    of its own. That is no reason to warn, but it is one if that makes a file disappear."""
    parts, stored = [(2 * n + 1, 1) for n in range(30)], b"Go" * 15
    whole = b"".join(b"\0%c" % c for c in stored)
    for carrier in (sparse("x.bat", parts[:4], 60, stored, [parts[4:25], parts[25:]]),
                    *(pax_sparse(version, parts, 60, stored) for version in ("0.0", "0.1", "1.0"))):
        data = join(A, carrier, B)
        assert says(data) == {} and {BOTH[0], ("x.bat", whole), BOTH[1]} <= set(read(data))
        data = join(A, carrier, entry("f", JUNK * 23), HIDDEN, entry("g", JUNK * 2), B)
        assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}


@pytest.mark.parametrize("part, gap, rest", [(BLOCK, 0, 0), (100, 0, 412), (1, 0, 511), (100, 100, 212)])
def test_parts_that_add_up_to_less_than_the_file(part, gap, rest):
    """bsdtar up to version 3.7 goes on right behind them and as many bytes as fill the last block of the file. That
    needn't be at the start of a block."""
    data = join(A, pax_sparse("0.1", [(0, part)], part, b"1" * part + bytes(gap) + HIDDEN + bytes(rest)), B)
    assert {("x.bat", X), BOTH[1]} <= set(read(data)) and says(data) == {DIFFERS: 4}


def test_leftovers_of_a_file_with_holes():
    """bsdtar 3.8 passes over what its map leaves out, and once more when it unpacks the archive. Its list shows
    the file f, but not x.bat."""
    data = join(A, pax_sparse("0.1", [(0, BLOCK)], BLOCK, b"1" * 3 * BLOCK), entry("f", JUNK + HIDDEN), B)
    assert {("x.bat", X), ("f", JUNK + HIDDEN)} <= set(read(data)) and says(data) == {DIFFERS: 4}
    assert not any(m.damage for m in members(data))


@pytest.mark.parametrize("kind", "07Z")
def test_a_map_in_the_header_of_an_ordinary_file(kind):
    """libarchive goes by it whatever the kind of the file is, if it has GNU tar's mark. The others don't."""
    whole = b"MZ" + b"1" * 510 + b"2" * 512
    put = {386: b"%011o\0%011o\0" % (512, 512) + b"%011o\0%011o\0" % (0, 512), 483: b"%011o\0" % 1024}
    data = join(A, entry("x.exe", whole[512:] + whole[:512], kind, magic=GNU, put=put), B)
    assert {("x.exe", whole), ("x.exe", whole[512:] + whole[:512])} <= set(read(data)) and says(data)[DIFFERS] == 4
    put = {386: pairs([(0, BLOCK), (2 * BLOCK, BLOCK)]), 483: b"%011o\0" % (3 * BLOCK)}        # nothing else is wrong here
    data = join(A, entry("x.exe", TWO + ONE, kind, magic=GNU, put=put), B)
    assert ("x.exe", TWO + bytes(BLOCK) + ONE) in read(data) and says(data)[DIFFERS] == 4
    # Another block with more of the map stands behind the header, for libarchive only.
    more = (b"%011o\0%011o\0" % (0, 512)).ljust(BLOCK, b"\0")
    put = {386: (b"%011o\0%011o\0" % (512, 512)).ljust(96, b"\0"), 482: b"\1", 483: b"%011o\0" % 1024}
    data = join(A, entry("x.exe", more + whole[512:], kind, magic=GNU, put=put), entry("f", HIDDEN), B)
    assert {("x.bat", X), ("f", HIDDEN)} <= set(read(data)) and says(data)[DIFFERS] == 4
    # Without that mark, the end of a long folder name stands there.
    data = join(A, entry("x.exe", whole, kind, prefix="n" * 41 + "0" * 60), B)
    assert [contents for name, contents in read(data) if name.endswith("x.exe")] == [whole]


@pytest.mark.parametrize("folder", ["n" * 41 + "2016/12/24-0123456789abcdef", "n" * 41 + "0123456789abcdef" * 4,
                                    "n" * 41 + "01234567", "n" * 60])
def test_a_folder_name_where_a_map_could_be(folder):
    """Programs written in Go wrote a long one there up to 2016, together with GNU tar's mark. libarchive then finds a map
    of holes that makes no sense, and mostly unpacks an empty file."""
    data = join(A, entry("c.txt", TEXT, magic=GNU, prefix=folder), B)
    assert says(data) == {} and [(name, contents) for name, contents in read(data) if contents == TEXT] == [
        BOTH[0], ("c.txt", TEXT), BOTH[1]]
    data = join(A, entry("c.txt", magic=GNU, prefix=folder), B)
    assert says(data) == {} and set(BOTH) <= set(read(data))


def test_a_third_size():
    """libarchive since version 3.8 goes by this one if the map stands in front of the contents."""
    lines = {"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "c", "GNU.sparse.realsize": BLOCK}
    whole = pad(b"1\n0\n%d\n" % BLOCK) + JUNK
    data = join(A, pax({**lines, "GNU.sparse.size": 3 * BLOCK}) + entry("GNUSparseFile.0/c", whole), entry("f", HIDDEN), B)
    assert ("x.bat", X) in read(data) and says(data)[DIFFERS] == 4


@pytest.mark.parametrize("more", [
    {"GNU.sparse.map": "512,512,0,512"}, {"GNU.sparse.numblocks": 2, "GNU.sparse.map": "512,512,0,512"}])
def test_a_map_without_the_size_of_the_file(more):
    assert ("x.exe", TWO + ONE) in read(join(A, pax(more) + entry("x.exe", ONE + TWO), B))
    data = join(A, pax({"GNU.sparse.major": 1}) + entry("x.exe", pad(b"2\n512\n512\n0\n512\n") + ONE + TWO), B)
    assert ("x.exe", TWO + ONE) in read(data)


@pytest.mark.parametrize("size", [0, 5, 13, BLOCK])
def test_a_map_that_is_larger_than_its_file(size):
    """The map in front of the contents counts as a part of them. GNU tar reads all of it even if the size is too small."""
    more = {"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "x.bat", "GNU.sparse.realsize": len(X)}
    data = join(A, pax(more) + entry("f", pad(b"1\n0\n%d\n" % len(X)) + X, size=size), B)
    assert {("x.bat", X), BOTH[1]} <= set(read(data)) and says(data)[DIFFERS] == 4


def test_a_map_with_something_else_in_its_lines():
    """For GNU tar a line ends at a zero. libarchive passes over notes, and takes an empty line for 0."""
    more = {"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "x.bat", "GNU.sparse.realsize": len(X)}
    for text in b"1\0J\n0\n%d\n", b"# a note\n1\n0\n%d\n", b"1\n\n%d\n", b"1\n0\n%d\0\n":
        data = join(A, pax(more) + entry("f", pad(text % len(X)) + X), B)
        assert ("x.bat", X) in read(data) and says(data) == {DIFFERS: 4}
    assert says(join(A, pax(more) + entry("f", b"no map"), B)) == {DIFFERS: 4}
    whole = pad(b"1\n" + b"0" * 120 + b"\n%d\n" % len(X)) + X                    # longer than any program reads but Python
    data = join(A, pax(more) + entry("f", whole), B)
    assert [m.data for m in members(data) if m.data is not None] == [TEXT, whole, TEXT, X] and says(data) == {DIFFERS: 4}
    cut = join(A, pax(more) + entry("f", pad(b"1\n0\n%d\n" % len(X)) + X))
    assert all(DIFFERS not in says(cut[:len(A) + 3 * BLOCK + n]) for n in (0, 1, 3, 500, BLOCK, BLOCK + 5))


def test_a_pax_map_for_a_header_in_stars_format():
    """GNU tar doesn't go by it then, and takes the size of the whole file for that of its contents."""
    more = {"GNU.sparse.size": 2 * BLOCK, "GNU.sparse.numblocks": 1, "GNU.sparse.map": f"{BLOCK},{BLOCK}"}
    data = join(A, pax(more) + entry("f", JUNK, put={476: b"14000000000 14000000000 "}), HIDDEN, B)
    assert {("f", JUNK + HIDDEN[:BLOCK]), ("f", bytes(BLOCK) + JUNK), ("x.bat", X)} <= set(read(data))
    assert says(data) == {DIFFERS: 4}


USUAL = {"GNU.sparse.name": "x", "GNU.sparse.size": 2 * BLOCK, "GNU.sparse.numblocks": 1, "GNU.sparse.map": f"0,{BLOCK}"}
FRONT = {"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "x", "GNU.sparse.realsize": 2 * BLOCK}
IN_FRONT = entry("f", pad(b"1\n0\n%d\n" % BLOCK) + JUNK)


@pytest.mark.parametrize("carrier", [
    pax({k: v for k, v in USUAL.items() if k != "GNU.sparse.numblocks"}) + entry("f", JUNK),
    pax({**USUAL, "GNU.sparse.numblocks": 2}) + entry("f", JUNK),
    pax({**USUAL, "GNU.sparse.map": f"0,{BLOCK},{BLOCK},0"}) + entry("f", JUNK),
    pax({**USUAL, "GNU.sparse.major": 1}) + entry("f", JUNK),
    pax({**USUAL, "GNU.sparse.other": 1}) + entry("f", JUNK),
    pax(b"".join(record(k, v) for k, v in reversed(USUAL.items()))) + entry("f", JUNK),
    pax(b"".join(record(k, v) for k, v in USUAL.items()) + b"99 a=b\n") + entry("f", JUNK),
    pax(b"".join(record(k, v) for k, v in USUAL.items()) + b"\0") + entry("f", JUNK),
    pax({"GNU.sparse.name": "x"}) + entry("f", JUNK), pax({"GNU.sparse.name": "x"}, "g") + entry("f", JUNK),
    pax({"GNU.sparse.realsize": BLOCK}) + entry("f", JUNK),
    *(pax(record("GNU.sparse.size", 2 * BLOCK) + record("GNU.sparse.numblocks", blocks) + record("GNU.sparse.offset", BLOCK)
          + record("GNU.sparse.numbytes", size)) + entry("f", JUNK) for blocks, size in (("x", BLOCK), (1, "x"))),
    pax(USUAL, "g") + entry("f", JUNK),
    pax(USUAL) + entry("f", JUNK, magic=GNU),
    pax(USUAL) + entry("f", JUNK, magic=OLD),
    pax(USUAL) + entry("f", JUNK, "Z"),
    pax(USUAL) + entry("f", kind="2", link="a.txt"),
    pax(USUAL) + sparse("f", [(0, BLOCK)], 2 * BLOCK, JUNK),
    pax({**FRONT, "GNU.sparse.major": 2}) + IN_FRONT,
    pax({**FRONT, "GNU.sparse.minor": 1}) + IN_FRONT,
    pax({**FRONT, "GNU.sparse.numblocks": 1}) + IN_FRONT,
    pax({k: v for k, v in FRONT.items() if k != "GNU.sparse.minor"}) + IN_FRONT])
def test_lines_about_holes_that_no_program_writes(carrier):
    """Programs read each of these in another way, or keep some of it for the next file. So there is no need to know
    all that they may do."""
    assert says(join(A, carrier, B))[DIFFERS] == 4 and set(BOTH) <= set(read(join(A, carrier, B)))
    assert says(join(A, carrier))[DIFFERS] == 4


def test_lines_about_holes_that_programs_write():
    for more in USUAL, {k: v for k, v in USUAL.items() if k != "GNU.sparse.name"}:
        assert says(join(A, pax({**more, "mtime": "1.5"}) + entry("f", JUNK), B)) == {}
    assert says(join(A, pax({"mtime": 1, **FRONT, "path": "f"}) + IN_FRONT, B)) == {}


def test_parts_in_the_wrong_order(scanner, tmp_path):
    """tar programs write them as they stand in the file. The only use of anything else is to hide something, as 7-Zip
    doesn't put such a file together."""
    program = pad(benign_pe())
    size = len(program)
    for parts, stored in (([(BLOCK, size - BLOCK), (0, BLOCK)], program[BLOCK:] + program[:BLOCK]),
                          ([(0, BLOCK), (0, size)], JUNK + program)):
        for carrier in sparse("x.exe", parts, size, stored), pax_sparse("0.1", parts, size, stored):
            rep = scan(scanner, tmp_path, join(A, carrier, B))
            assert rep.verdict == "suspicious" and "wrong order" in detail(rep, DIFFERS)
            assert "pe" in {c.file_type for c in rep.children}
    rep = scan(scanner, tmp_path, join(*(sparse(name, SWAPPED, 2 * BLOCK, ONE + TWO) for name in "fg")))
    assert detail(rep, DIFFERS) == 'the parts of "f" are stored in the wrong order'
    for parts in [(0, BLOCK), (BLOCK, BLOCK)], [(0, BLOCK), (BLOCK, BLOCK), (2 * BLOCK, 0)]:
        assert says(join(A, sparse("x.exe", parts, 2 * BLOCK, ONE + TWO), B)) == {}


def test_a_map_in_an_unusual_order():
    """For GNU tar a length ends the entry for a part, whose place is 0 if there was none. libarchive takes one of each."""
    place, length = (lambda n: record("GNU.sparse.offset", n)), record("GNU.sparse.numbytes", BLOCK)
    more = record("GNU.sparse.size", 2 * BLOCK) + record("GNU.sparse.numblocks", 2)
    for lines in (place(BLOCK) + length + length, length + place(BLOCK) + length + place(0)):
        assert ("x.exe", TWO + ONE) in read(join(A, pax(more + lines) + entry("x.exe", ONE + TWO), B))


def test_more_parts_than_a_pax_header_tells_of():
    """GNU tar takes as many as the first of these lines says, and libarchive takes all."""
    lines = [("size", 2 * BLOCK), ("numblocks", 1), *(line for place in (BLOCK, 0) for line in
                                                      (("offset", place), ("numbytes", BLOCK)))]
    data = join(A, pax(b"".join(record("GNU.sparse." + key, n) for key, n in lines)) + entry("x.exe", ONE + TWO), B)
    assert {("x.exe", bytes(BLOCK) + ONE), ("x.exe", TWO + ONE)} <= {*read(data)} and says(data) == {DIFFERS: 4}


def test_a_map_for_all_files():
    """GNU tar minds it if the file also has a header of its own, whatever that says. It takes the lines back to front."""
    more = pax({"GNU.sparse.size": 2 * BLOCK, "GNU.sparse.map": "512,512,0,512", "GNU.sparse.numblocks": 2}, "g")
    assert ("x.exe", TWO + ONE) in read(join(A, more + pax({"mtime": 1}) + entry("x.exe", ONE + TWO), B))


@pytest.mark.parametrize("magic", [USTAR, OLD])
def test_a_map_in_a_header_of_another_kind(magic):
    """Only 7-Zip reads it if the header doesn't have GNU tar's mark. The others take what is stored."""
    put = {386: pairs([(BLOCK, BLOCK), (2 * BLOCK, BLOCK)]), 483: b"%011o\0" % (3 * BLOCK)}
    data = join(A, entry("x.exe", TWO + ONE, "S", magic=magic, put=put), B)
    assert read(data) == [BOTH[0], ("x.exe", bytes(BLOCK) + TWO + ONE), ("x.exe", TWO + ONE), BOTH[1]]
    assert says(data) == {DIFFERS: 4}
    # More of the map stands behind the header.
    more = pad(pairs([(BLOCK, BLOCK)]))
    put = {386: pairs([(0, 0), (0, 0), (0, 0), (0, BLOCK)]), 482: b"\1", 483: b"%011o\0" % (2 * BLOCK)}
    data = join(A, entry("x.exe", more + TWO + ONE, "S", 2 * BLOCK, magic=magic, put=put), B)
    assert {("x.exe", more + TWO), ("x.exe", TWO + ONE), BOTH[1]} <= set(read(data))


def test_a_map_in_stars_format():
    """star, an old tar program, has it in another place of the header. GNU tar knows that."""
    put = {452: b"%011o\0" % (2 * BLOCK), 476: b"14000000000 14000000000 ", 508: b"tar\0"}
    data = join(A, entry("x.exe", ONE + TWO, "S", put={**put, 356: pairs(SWAPPED)}), B)
    assert {("x.exe", ONE + TWO), ("x.exe", TWO + ONE)} <= set(read(data)) and says(data) == {DIFFERS: 4}
    data = join(A, entry("x.exe", ONE + TWO + JUNK * 2, "S", put={**put, 452: b"%011o\0" % (4 * BLOCK), 356: pairs(
        [*SWAPPED, (2 * BLOCK, BLOCK), (3 * BLOCK, BLOCK)])}), B)
    assert ("x.exe", TWO + ONE + JUNK * 2) in read(data)
    # The whole map, or the rest of it, is in a block behind the header. Then what is here doesn't count.
    straight = pairs([(0, BLOCK), (BLOCK, BLOCK)])
    for more in {355: b"\1", 356: pairs([(0, 0)] * 4)}, {345: b"folder"}, {345: b"J", 356: straight}, {380: straight}:
        data = join(A, entry("x.exe", pad(pairs(SWAPPED)) + ONE + TWO, "S", put={**put, **more}), B)
        assert TWO + ONE in {contents for _, contents in read(data)} and read(data)[-1] == BOTH[1]
    # It isn't this format without the usual mark.
    for magic in OLD, b"ustarXXX":
        data = join(A, entry("x.exe", ONE + TWO, "S", magic=magic, put={**put, 356: pairs(SWAPPED)}), B)
        assert read(data) == [BOTH[0], ("x.exe", ONE + TWO), BOTH[1]] and says(data) == {}


def test_a_file_with_holes_and_a_slash():
    data = join(A, pax({"GNU.sparse.name": "x.bat/", "GNU.sparse.size": 512 + len(X), "GNU.sparse.numblocks": 1,
                        "GNU.sparse.map": f"512,{len(X)}"}) + entry("GNUSparseFile.0/x.bat", X), B)
    assert ("x.bat", bytes(512) + X) in read(data) and read(data)[-1] == BOTH[1]


def test_a_map_that_does_not_fit_the_file():
    """Some programs don't see the file behind it then."""
    for parts in [(0, 100)], [(0, 2 * BLOCK)], [(0, BLOCK), (4096, 1)]:
        for carrier in sparse("f", parts, 8192, JUNK), pax_sparse("1.0", parts, 8192, JUNK):
            assert says(join(A, carrier, B)) == {DIFFERS: 4} and set(read(join(A, carrier, B))) >= set(BOTH)
            assert says(join(A, carrier)) == {DIFFERS: 4}


def test_holes_that_are_too_large():
    data = join(A, sparse("x.bat", [(1 << 30, len(X))], (1 << 30) + len(X), X), B)
    assert read(data) == ALL and notes(data) == []


def test_a_map_in_stars_format_is_nothing_unusual():
    put = {355: b"\0", 356: pairs([(BLOCK, BLOCK)]), 452: b"%011o\0" % (2 * BLOCK), 476: b"14000000000 " * 2, 508: b"tar\0"}
    data = join(A, entry("x.bat", TWO, "S", put=put), B)
    assert ("x.bat", bytes(BLOCK) + TWO) in read(data) and says(data) == {}


def test_maps_that_make_no_sense():
    for parts, real in (([(5000, len(X))], 100), ([(0, 5), (2, 8)], 10), ([(1 << 40, len(X))], len(X))):
        assert set(read(join(A, sparse("x.bat", parts, real, X), B))) >= set(ALL)
    for text in ("x", "1", "0,5,", "-1,5", "5,-1", "9" * 5000, "1,2," * 20000 + "1,2"):
        more = pax({"GNU.sparse.size": 10, "GNU.sparse.numblocks": 1, "GNU.sparse.map": text})
        assert read(join(A, more + entry("x.bat", X), B))[0] == BOTH[0]
    for where in (b"", b"x\n", b"5\n1\n2\n", b"1\n0\n", b"99999999999\n", b"1" * 600):
        more = pax({"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.realsize": 10})
        assert read(join(A, more + entry("x.bat", pad(where) + X), B))[-1] == BOTH[1]
    assert read(join(A, more + entry("x.bat", b"1" * 600), B)) == [BOTH[0], ("x.bat", b"1" * 600), BOTH[1]]
    # The archive ends where more of the map should be.
    for more in b"", bytes(100), bytes(BLOCK):
        members(A + sparse("x.bat", [(0, 5)], 5, b"", [[(0, 5)]])[:BLOCK] + more)


# ---------------------------------------------------------------- telling a tar archive

@pytest.mark.parametrize("name", ["070707 pictures/a.txt", "070701/a.txt", "MZ2000/a.txt"])
def test_names_that_look_like_another_format(scanner, tmp_path, name):
    rep = scan(scanner, tmp_path, join(entry(name, TEXT), entry("x.com", EICAR)))
    assert rep.file_type == "tar" and set(inside(rep)) == {name, "x.com"} and rep.verdict == "malicious"
    assert TWO_KINDS not in found(rep)


@pytest.mark.parametrize("name, kind", [(b"%PDF-1.4\n%", "pdf"), (b"#!/bin/sh\nexit\n", "script"), (b"{\\rtf1 }", "rtf"),
                                        (b"\x1f\x8b\x08\0\0\0\0\0\0\3", "gzip"), (b"Rar!\x1a\x07\x01", "rar"),
                                        (b"PK\3\4", "zip"), (b"\x7fELF", "elf")])
def test_files_that_are_also_tar_archives(scanner, tmp_path, name, kind):
    """A tar archive starts with the name of its first file, and that can look like any other format."""
    rep = scan(scanner, tmp_path, join(entry(name, TEXT), entry("x.com", EICAR)))
    assert rep.file_type == kind and inside(rep)["x.com"].verdict == "malicious"
    assert found(rep)[TWO_KINDS] == 3


def test_a_script_with_the_mark_of_a_tar_archive(scanner, tmp_path):
    """The mark alone, in the right place, doesn't make a tar archive of a text."""
    script = b"@echo off\r\nvssadmin delete shadows /all\r\n"
    data = script.ljust(257, b" ") + b"ustar" + b" " * 300
    rep = scan(scanner, tmp_path, data, "a.bat")
    assert rep.file_type == "text" and found(rep)["Shadow copy deletion (ransomware trait)"] == 4
    assert TWO_KINDS not in found(rep)


@pytest.mark.parametrize("magic, count", [(b"ustar 00", 3), (b" " * 8, 1)])
def test_a_script_that_is_a_tar_archive(scanner, tmp_path, magic, count):
    """Every field of a header can hold text. Without the mark, the right checksum could be chance."""
    fields = {0: b"vssadmin delete shadows /all\r\n:: ".ljust(100, b"."), 100: b"0000644 ", 108: b"0001750 ",
              116: b"0001750 ", 124: b"%011o " % 8192, 136: b"14000000000 ", 157: b" " * 100, 257: magic + b" " * 247}
    total = int(head("", put=fields)[148:154], 8)
    data = join(head("", put=fields, check=b"%06o  " % total) + b"rem ".ljust(8192, b"."), entry("x.com", EICAR))
    assert b"\0" not in data[:BLOCK]
    rep = scan(scanner, tmp_path, data, "a.txt")
    assert rep.file_type == "text" and found(rep)["Shadow copy deletion (ransomware trait)"] == 4
    assert found(rep)[TWO_KINDS] == count and inside(rep)["x.com"].verdict == "malicious"
    assert len(rep.children) == 2


@pytest.mark.parametrize("name", ["a.bat", "a.CMD", "a.hta"])
def test_an_archive_with_the_name_of_a_script(scanner, tmp_path, name):
    """cmd.exe goes on behind a line that makes no sense, and mshta shows any file as a page."""
    data = join(entry("vssadmin delete shadows /all & exit /b ", TEXT))
    rep = scan(scanner, tmp_path, data, name)
    assert rep.file_type == "tar" and rep.verdict == "suspicious"
    assert found(rep)["Shadow copy deletion (ransomware trait)"] == 4
    assert "Shadow copy deletion (ransomware trait)" not in found(scan(scanner, tmp_path, data, "a.tar"))


@pytest.mark.parametrize("front", [JUNK, b"J" * 100, b"J" * 70000, bytes(BLOCK), TEXT * 300, JUNK + bytes(5000)],
                         ids=["block", "part of a block", "much", "zeros", "text", "junk and zeros"])
def test_an_archive_behind_other_data(scanner, tmp_path, front):
    """7-Zip opens it, whatever the name says, and GNU tar if a whole number of blocks is in front."""
    rep = scan(scanner, tmp_path, front + join(A, entry("x.com", EICAR)), "a.zip")
    assert rep.verdict == "malicious" and {"a.txt", "x.com"} <= set(inside(rep))
    assert "in front" in detail(rep, ODD)


@pytest.mark.parametrize("front", [join(A), join(A, end=b""), join(A) + bytes(700), join(A) + JUNK, join(A, JUNK),
                                   join(A) + b"a line of text\n"], ids=["end", "no end", "zeros", "junk", "damage", "text"])
def test_another_archive_behind_a_tar_archive(scanner, tmp_path, front):
    """tar shows the files in the first one, and Windows Explorer those in the other if it is named a.zip."""
    rep = scan(scanner, tmp_path, front + make_zip({"x.com": EICAR}), "a.zip")
    assert rep.file_type == "tar" and rep.verdict == "malicious" and found(rep)[BEHIND] == 3
    assert list(inside(rep)) == ["a.txt", "after-end-of-archive.zip"]


RAR = build_rar5({"x.com": EICAR})
PICTURE = b"\x89PNG\r\n\x1a\n" + b"".join(
    len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big") for kind, data in (
        (b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)), (b"IDAT", zlib.compress(b"\0\0")), (b"IEND", b"")))


def test_other_data_behind_a_tar_archive(scanner, tmp_path):
    for more, name in ((benign_pe(), "after-end-of-archive.exe"), (b"Rar!\x1a\7\0" + bytes(50), "after-end-of-archive.rar")):
        rep = scan(scanner, tmp_path, join(A) + more)
        assert list(inside(rep)) == ["a.txt", name] and found(rep)[BEHIND] == 3
    rep = scan(scanner, tmp_path, join(A) + b"<html><script>new ActiveXObject('WScript.Shell').Run('calc')</script></html>")
    assert list(inside(rep)) == ["a.txt", "after-end-of-archive.txt"] and BEHIND not in found(rep)
    # Samsung's firmware files (.tar.md5) end with their checksum.
    rep = scan(scanner, tmp_path, join(A) + b"0123456789abcdef0123456789abcdef  a.tar\n")
    assert rep.verdict == "clean" and not found(rep)
    # Nothing that a program would open
    rep = scan(scanner, tmp_path, join(A) + random.Random(3).randbytes(20000))
    assert list(inside(rep)) == ["a.txt"] and rep.verdict == "clean" and not found(rep)
    # What is there can also be too large to read.
    other = make_zip({"x.com": bytes(200)})
    limits = {"max_total_bytes": len(TEXT) + len(other) - 1}
    assert notes(join(A) + other, **limits) == ["after-end-of-archive.zip: archive size budget used up, skipped"]
    assert [m.finding.detail for m in members(join(A) + other) if m.finding] == [f"zip, {len(other)} bytes"]
    # A picture is no archive, but one can stand behind it.
    rep = scan(scanner, tmp_path, join(A) + PICTURE)
    assert list(inside(rep)) == ["a.txt"] and not found(rep)
    rep = scan(scanner, tmp_path, join(A) + PICTURE + other)
    assert list(inside(rep)) == ["a.txt", "after-end-of-archive.zip"] and found(rep)[BEHIND] == 3
    # The whole archive is read, and no other archive that is in it.
    for more in (make_zip({"x.bin": random.Random(5).randbytes(3000)}), make_zip({"x.rar": RAR}, zipfile.ZIP_STORED)):
        for front in b"", PICTURE:
            assert [m.data for m in members(join(A) + front + more) if m.data is not None] == [TEXT, more]


def test_an_archive_in_a_program_behind_a_tar_archive():
    """7-Zip doesn't take the first header here because of its mode, and finds the one in the program. The others don't,
    and the program is still read as a whole."""
    program = pad(benign_pe()) + b"J" * 100 + HIDDEN + b"the rest" * 100
    data = join(entry("a.txt", TEXT, put={100: b"x"})) + program
    assert read(data) == [BOTH[0], ("x.bat", X), ("after-end-of-archive.exe", program)]
    assert says(data) == {DIFFERS: 4, BEHIND: 3}


def test_archives_in_a_disk_image(scanner, tmp_path):
    """Such a file can hold many, with anything between them."""
    front = random.Random(4).randbytes(3 * BLOCK)
    rep = scan(scanner, tmp_path, front + join(A) + pad(benign_pe()) + bytes(3 * BLOCK) + join(B))
    assert set(inside(rep)) == {"a.txt", "b.txt", "after-end-of-archive.exe"} and found(rep)[BEHIND] == 1
    assert rep.verdict == "clean"


@pytest.mark.parametrize("data", [
    join(A, entry("x.com", EICAR)) + make_zip({"b.txt": TEXT}), RAR + make_zip({"b.txt": TEXT}), join(A, B) + RAR],
    ids=["tar and zip", "rar and zip", "tar and rar"])
def test_two_archives_behind_other_data(scanner, tmp_path, data):
    """One program finds the first of them, and another one the last."""
    def files(rep):
        return [name for c in rep.children for name in (c.path, *files(c))]
    rep = scan(scanner, tmp_path, JUNK + data, "a.zip")
    assert rep.verdict == "malicious" and {"x.com", "b.txt"} <= {name.split("!")[-1] for name in files(rep)}


def test_how_far_an_archive_is_looked_for():
    front = b"J" * (8 << 20)
    assert tar.lead(front + join(A)) == 8 << 20 and tar.lead(front + b"J" + join(A)) == 0 and tar.lead(b"J" + join(A)) == 1
    assert tar.lead(b"J" * 257 + b"ustar" * 900 + join(A)) == 257 + 4500


def test_an_archive_as_the_last_file(scanner, tmp_path):
    rep = scan(scanner, tmp_path, join(A, entry("b.zip", make_zip({"b.txt": TEXT}))))
    assert list(inside(rep)) == ["a.txt", "b.zip"] and rep.verdict == "clean" and not found(rep)
    other = make_zip({"b.txt": TEXT})                           # one that is there with two sizes, and no end behind it
    rep = scan(scanner, tmp_path, A + pax({"size": len(other)}) + entry("b.zip", other, size=0))
    assert list(inside(rep)) == ["a.txt", "b.zip"] and rep.verdict == "clean" and not found(rep)


def test_other_files_are_no_tar_archives():
    rng = random.Random(1)
    for data in (b"", b"a", END, TEXT * 100, rng.randbytes(5000), b"0" * 5000, b"000400" * 1000, benign_pe(), A[:250],
                 b"\0" * 148 + b"0000401\0" + bytes(5000), make_zip({"a.tar": join(A)})):
        assert not tar.starts(data) and analysis.detect_type(data) != "tar"
    assert not tar.starts(A[:400]) and not tar.starts(entry("a", TEXT, put={124: b"\xff" * 12}))


# ---------------------------------------------------------------- links

LINK = entry("x", kind="2", link="one")


def links(data: bytes, **limits) -> set:
    """The links that programs make: their names and targets, and "hard" for those that are another name of a file."""
    return {(m.link.name, m.link.target, *["hard"] * m.link.hard) for m in members(data, **limits) if m.link}


@pytest.mark.parametrize("form", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_links(form):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=form) as t:
        for name, kind, target in [("d", tarfile.DIRTYPE, ""), ("d/a", tarfile.SYMTYPE, "../b"), ("p", tarfile.FIFOTYPE, ""),
                                   ("d/b", tarfile.LNKTYPE, "d/c"), ("e", tarfile.SYMTYPE, "/etc/\u00fc")]:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            t.addfile(info)
    assert links(buf.getvalue()) == {("d/a", "../b"), ("d/b", "d/c", "hard"), ("e", "/etc/\u00fc")}
    assert all(m.link and m.name == m.link.name and m.data is m.note is None for m in members(buf.getvalue()))


@pytest.mark.parametrize("data, targets", [
    (LINK, "one"), (long("two", "K") + LINK, "two"), (long("two", "K") + long("three", "K") + LINK, "two three"),
    (entry("K", b"two-and-more", "K", size=3, magic=GNU) + LINK, "two two-and-more"), (long("", "K") + LINK, "one"),
    (pax({"linkpath": "two"}) + LINK, "two"), (pax({"linkpath": "two"}) + pax({"linkpath": "three"}) + LINK, "two three"),
    (pax(record("linkpath", "two") + record("linkpath", "three")) + LINK, "three"),
    (pax(record("linkpath", "two") + b"99 nonsense") + LINK, "one two"), (pax({"linkpath": b"two\0more"}) + LINK, "one two"),
    (pax(record("linkpath", "two") + b"\0") + LINK, "one two"),
    (long("t" * 16383, "K") + LINK, "t" * 16383), (long("t" * 16384, "K") + LINK, "one " + "t" * 16384),
    (pax({"linkpath": "two"}, "g") + LINK, "one two"),
    (pax({"linkpath": "two"}, "g") + pax({"path": "x"}) + LINK, "one two"),
    (pax({"linkpath": "two"}, "g") + pax({"linkpath": "three"}) + LINK, "two three"),
    (long("two", "K") + pax({"linkpath": "three"}) + LINK, "two three"),
    (pax({"linkpath": "three"}) + long("two", "K") + LINK, "two three"),
    (long("two", "K") + entry("x", kind="2"), "two"), (entry("x", kind="2"), "")],
    ids=["header", "K", "two K", "size", "empty", "pax", "two pax", "twice", "damaged", "zero", "zero behind it",
         "long", "too long for 7-Zip", "all", "all and path",
         "all and one", "K and pax", "pax and K", "K alone", "none"])
def test_the_target_of_a_link(data, targets):
    """GNU tar and Python read a long one up to the end of its block. Of several, Python takes the first one, and others the
    last one. npm takes that for all files even if there is one for the link. 7-Zip and libarchive go by the link's own
    header if there is something odd about the other one, or if that is for all files."""
    assert links(join(A, data, B)) == {("x", target) for target in targets.split()}
    data = data.replace(entry("x", kind="2"), entry("x", kind="1")).replace(LINK, entry("x", kind="1", link="one"))
    assert links(join(A, data, B)) == {("x", target, "hard") for target in targets.split()}


def test_the_names_of_a_link():
    assert links(join(long("long") + LINK, pax({"path": "p"}) + LINK, entry("x", kind="2", link="one", prefix="d"))) == {
        ("long", "one"), ("p", "one"), ("d/x", "one")}
    assert links(join(long("long") + pax({"path": "p"}) + long("two", "K") + entry("x", kind="2"))) == {
        ("long", "two"), ("p", "two")}


def test_the_contents_of_a_link():
    """7-Zip takes them for the target if they are less than 4,096 bytes, and the next header if there are none."""
    for body, more in (b"two", {"two"}), (b"two\0x", {"two"}), (b"t" * 4095, {"t" * 4095}), (b"t" * 4096, set()):
        assert links(join(A, entry("x", body, "2", link="one"), B)) == {("x", target) for target in {"one", *more}}
        assert links(join(A, entry("x", body, "1", link="one"), B)) == {("x", "one", "hard")}
    assert links(join(A, head("x", 3, "2", link="one"), B)) == {("x", "one"), ("x", "b.t")}


@pytest.mark.parametrize("kind", "056Z")
def test_the_target_of_what_is_no_link(kind):
    """For libarchive (bsdtar, and Windows' own tar) this is a hard link then, and it writes the contents into its target."""
    for front in long("run.bat", "K"), pax({"linkpath": "run.bat"}):
        data = join(A, front + entry("x", TEXT + X if kind in "0Z" else b"", kind), B)
        assert links(data) == {("x", "run.bat", "hard")}
        assert not kind in "0Z" or {("x", TEXT + X), ("run.bat", TEXT + X)} <= {*read(data)}
    assert links(join(A, entry("x", TEXT, kind, link="run.bat"), B)) == set()                   # but not with these
    assert links(join(A, pax({"linkpath": "run.bat"}, "g") + entry("x", TEXT, kind), B)) == set()


def test_links_that_only_npm_or_python_find():
    """As with files that only these find."""
    for target in "/etc", "t" * 100:                                    # as long as it can be in a header
        link = entry("x", kind="2", link=target)
        for front in entry("f", JUNK + link, link="t"), long("n.txt") + entry("d/", link, "\0"):
            assert ("x", target) in links(join(A, front, B))
    for more, target in (long("two", "K"), "two"), (pax({"linkpath": "two"}), "two"), (pax({"linkpath": "two"}, "g"), "two"):
        for front in entry("f", JUNK + more + link, link="t"), long("n.txt") + entry("d/", more + link, "\0"):
            assert ("x", target) in links(join(A, front, B))


# ---------------------------------------------------------------- limits

def test_limits():
    data = join(*(entry(f"{n}.txt", TEXT) for n in range(5)))
    assert len(read(data, max_members=3)) == 3 and notes(data, max_members=3) == ["only the first 3 of 5 members scanned"]
    data = join(entry("large", bytes(5000)), B)
    assert read(data, max_member_bytes=4000) == [BOTH[1]] and "larger than" in notes(data, max_member_bytes=4000)[0]
    assert read(data, max_total_bytes=5010) == [("large", bytes(5000))]
    assert notes(data, max_total_bytes=5010) == ["b.txt: archive size budget used up, skipped"]
    data = join(long("y.bat") + pax({"path": "y.txt"}) + entry("y", bytes(5000)), B)        # what isn't read costs nothing
    assert read(data, max_member_bytes=4000, max_total_bytes=4500) == [BOTH[1]]
    data = join(*(entry(f"{n}", kind="2", link="a") for n in range(5)))
    assert links(data, max_members=3) == {(n, "a") for n in "012"} and notes(data, max_members=5) == []
    assert notes(data, max_members=3) == ["only the first 3 of 5 links followed"]


def test_what_counts_against_the_limits():
    """All that is given out: a file with holes twice, one with two names twice, and what stands behind the end."""
    data = join(A, sparse("x.bat", [(BLOCK, 5)], 1000, b"12345"), long("y.bat") + pax({"path": "y.txt"}) + entry("y", X)) + \
        make_zip({"x.com": EICAR})
    budget = Budget(Limits())
    sizes = [len(m.data) for m in iter_members(data, "tar", budget) if m.data is not None]
    assert len(sizes) == 6 and budget.used == sum(sizes)
    assert [len(d) for _, d in read(data, max_total_bytes=sum(sizes))] == sizes
    assert [len(d) for _, d in read(data, max_member_bytes=max(sizes))] == sizes


def test_a_very_long_pax_header():
    """libarchive and npm don't take one of more than 1 MiB, and the others read all of it."""
    comment = record("comment", "c" * ((1 << 20) - 500))
    for more, name in ((b"", "f"), (record("path", "x.bat"), "x.bat")):
        data = join(A, pax(more + comment) + entry("f", X), B)
        assert read(data)[1] == (name, X) and notes(data) == []
        data = join(A, pax(more + comment + comment) + entry("f", X), B)
        assert read(data)[1] == (name, X) and notes(data) == ["a pax header of more than 1 MiB: the rest of it is not read"]


def test_too_many_headers(monkeypatch):
    monkeypatch.setattr(tar, "WORK", 5000)
    data = join(*(entry(f"{n}.txt", TEXT) for n in range(9)))
    assert notes(data) == ["too many headers: the rest is not read"] and 0 < len(read(data)) < 9


@pytest.mark.parametrize("key, reader, longest", [
    ("linkpath", npm, 100_000), ("linkpath", pytar, pytar.MAX_NAME), ("path", pytar, pytar.MAX_NAME)])
def test_the_work_for_long_names_of_links(key, reader, longest):
    """What is said once for all files counts for each of them."""
    data = pax({key: "n" * 100_000}, "g") + entry("a", kind="2", link="b") * 10
    spent = []
    found = reader.files(data, lambda n: spent.append(n) or True)[1]
    assert len(found) == 10 and max(map(len, found[0][:2])) == longest and sum(spent) > 16 * 100_000 + 4 * 10 * longest
    spent.clear()
    assert len(reader.files(data, lambda n: spent.append(n) or sum(spent) < 3_000_000)[1]) < 10


def timed(data: bytes, seconds: float = 6.0) -> list:
    start = time.perf_counter()
    out = members(data)
    assert time.perf_counter() - start < seconds
    return out


def test_hostile_archives_take_no_longer():
    """Each at a sixteenth of the largest size that is read, 4 MiB."""
    size = 4 << 20
    blocks = size // BLOCK
    small = head("d", kind="5")
    fork = head("p", 2 * BLOCK, "6")
    for unit in (small, fork, head("l", size, "2"), head("d", size, "5"), JUNK,
                 long("x"), pax({"path": "x"}), pax({"size": 5}),
                 head("p", BLOCK, "6") + head("n", size, "L"), head("p", BLOCK, "6") + head("n", size, "x"),
                 head("p", BLOCK, "6") + bytes(BLOCK), head("x", size, "S", magic=GNU, put={482: b"\1"}),
                 head("p", BLOCK, "6") + head("x", size, "S", magic=GNU, put={482: b"\1"}),
                 pax({"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.realsize": 1 << 25}) + head("x", size),
                 head("p", BLOCK, "6") + head("x", size), head("x", 1, put={124: b"\0000001  1234"})):
        timed((unit * (size // len(unit) + 1))[:blocks * BLOCK], 4.0)
    timed(fork * (blocks // 2) + bytes(size // 2), 4.0)                     # many ways into one long row of zeros
    lines = record("path", "x" * 50) * (size // 60)
    timed(pax(lines) + B, 4.0)
    timed(pax(b"1" * size) + pax(b"9" * 19 + b" " * size) + pax(b"30 a" * (size // 4)) + B, 4.0)
    timed(pax(b"4 a\n" * (size // 4) + b"5 a=\n") + pax(b"5 abc" * (size // 5) + b"=") + B, 4.0)
    timed(pax({"mtime": 1}) + entry("f", X) + pax({"size": 1}, "g") + pax({"size": 2}, "g") + back(9), 4.0)     # in circles
    zeros = pax({"mtime": 1}) + entry("f", bytes(size // 8))
    timed(zeros * 2 + pax({"path": "a"}, "g") + pax({"path": "b"}, "g") + back(2 * len(zeros) // BLOCK + 5), 4.0)
    for text in "9" * 60000 + "x", "0x" + "f" * 60000, "1" * 60000 + "e" + "1" * 60000, " " * 60000 + "x":    # npm's numbers
        timed(pax({"size": text}) + B, 4.0)
    # What is said once for all files counts for each of them.
    files = (pax({"mtime": 1}) + entry("a", b"x")) * 1500
    for more in ({"path": "n" * (200 << 10)}, {"size": "1" * 1000000}, {"GNU.sparse.map": "x" + ",1" * (500 << 10)},
                 {"GNU.sparse.map": ",".join("1" * 20000)}, {"path": "/" * 1000000}):
        assert sum(len(m.name) for m in timed(pax(more, "g") + files, 4.0)) < 40 << 20
    for more in {"linkpath": "n" * (200 << 10)}, {"path": "n" * (200 << 10)}, {"linkpath": "../" * (60 << 10)}:
        out = timed(pax(more, "g") + entry("a", kind="2", link="b") * 3000, 4.0)
        assert sum(len(m.link.name + m.link.target) for m in out if m.link) < 80 << 20


def test_random_damage_never_fails():
    rng = random.Random(5)
    whole = join(A, long("x.bat"), HIDDEN, pax({"path": "long.txt", "size": len(TEXT)}), B, entry("l", HIDDEN, "3"),
                 sparse("s", [(512, 5)], 600, b"12345"), pax_sparse("1.0", [(3, 5)], 8, b"12345"), entry("d/", kind="5"))
    for _ in range(1500):
        data = bytearray(whole)
        for _ in range(rng.choice((1, 1, 2, 5, 40))):
            data[rng.randrange(len(data))] = rng.choice((0, 0x30, 0x37, 0x80, 0xFF, rng.randrange(256)))
        if rng.random() < 0.3:
            del data[rng.randrange(len(data)):]
        for m in members(bytes(data)):
            assert m.data is None or isinstance(m.data, bytes)


def test_what_a_whole_scan_says(scanner, tmp_path):
    program = build_pe([(b".text", bytes(BLOCK), CODE_RX), (b".data", bytes(BLOCK), DATA_RW)])
    rep = scan(scanner, tmp_path, make_tar({"doc/readme.txt": TEXT, "bin/tool.exe": program}))
    assert rep.verdict == "clean" and set(inside(rep)) == {"doc/readme.txt", "bin/tool.exe"} and not rep.partly_scanned
