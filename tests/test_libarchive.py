"""What ZScan makes of the answers of libarchive (libarchive.py), with a stand-in for that library that gives any answer."""
import ctypes

import pytest

from zscan import libarchive
from zscan.archives import Budget, Limits, iter_members
from zscan.libarchive import MAX_IDLE, ArchiveError, Reader

EOF, OK, RETRY, WARN, FAILED = 1, 0, -10, -20, -25
FILE, LINK, FOLDER, DEVICE, PIPE = 0o100644, 0o120777, 0o040755, 0o020644, 0o010644


class Library:
    """Its entries are given as what is known of them, and their contents as blocks: (answer, bytes, place in the file)."""

    def __init__(self, *entries: dict):
        self.entries, self.open = entries, 0
        for what in "pathname", "hardlink", "symlink":
            setattr(self, f"archive_entry_{what}_w", lambda entry, what=what: self.now.get(what))
            setattr(self, f"archive_entry_{what}", lambda entry, what=what: self.now.get(what + " in bytes"))

    def archive_read_new(self) -> int:
        self.open += 1
        return 1

    def archive_read_free(self, archive) -> None:
        self.open -= 1

    def archive_read_support_format_cab(self, archive) -> int:
        return OK

    def archive_read_open_memory(self, archive, data, size) -> int:
        self.left = iter(self.entries)
        return OK

    def archive_error_string(self, archive) -> bytes:
        return b"something is wrong"

    def archive_read_next_header(self, archive, entry) -> int:
        self.now = next(self.left, None)
        if self.now is None:
            return EOF
        self.blocks = iter(self.now.get("blocks", ()))
        return self.now.get("answer", OK)

    def archive_entry_filetype(self, entry) -> int:
        return self.now.get("kind", FILE)

    def archive_entry_size(self, entry) -> int:
        return self.now.get("size", 0)

    def archive_entry_size_is_set(self, entry) -> int:
        return "size" in self.now

    def archive_entry_is_encrypted(self, entry) -> int:
        return self.now.get("locked", 0)

    def archive_read_data_block(self, archive, block, size, offset) -> int:
        answer, data, place = next(self.blocks, (EOF, b"", 0))
        self.data = ctypes.create_string_buffer(data, len(data) or 1)
        block._obj.value, size._obj.value, offset._obj.value = ctypes.addressof(self.data), len(data), place
        return answer


@pytest.fixture
def library(monkeypatch):
    def use(*entries: dict) -> Library:
        lib = Library(*entries)
        monkeypatch.setattr(libarchive, "_load", lambda: lib)
        return lib
    yield use


@pytest.fixture
def read(library):
    """What is read of a file that comes in these blocks: its bytes, or else what is wrong and the bytes until then."""
    def read(limit: int, *blocks: tuple):
        library({"pathname": "a", "blocks": blocks})
        with Reader(b"", "cab") as reader:
            try:
                return next(reader.entries()).read(limit)
            except ArchiveError as e:
                return str(e), e.data
    return read


def test_a_file_with_holes(read):
    """What isn't stored is zeros."""
    blocks = (OK, b"ab", 0), (OK, b"cd", 10), (OK, b"", 12)
    whole = b"ab" + bytes(8) + b"cd"
    for limit in range(20):
        assert read(limit, *blocks) == whole[:limit + 1]                # one more shows that it is longer
    assert read(9, (OK, b"abc", 0), (OK, b"de", 1)) == b"abcde"         # a place that it has passed already


def test_what_is_wrong(read):
    for blocks in ((WARN, b"ab", 0), (OK, b"cd", 2)), ((OK, b"ab", 0), (WARN, b"cd", 2)):
        assert read(9, *blocks) == ("something is wrong", b"abcd")      # such as a wrong checksum
    assert read(9, (OK, b"ab", 0), (FAILED, b"cd", 2), (OK, b"ef", 4)) == ("something is wrong", b"ab")
    assert read(1, (OK, b"ab", 0), (FAILED, b"cd", 2)) == b"ab"         # nobody asks for more


def test_a_library_that_gives_no_more_data(read):
    """It isn't asked for ever."""
    nothing = (OK, b"", 0)
    assert read(9, (OK, b"ab", 0), *[nothing] * (MAX_IDLE + 1)) == ("no more data comes", b"ab")
    assert read(9, *[nothing] * MAX_IDLE, (OK, b"ab", 0), *[nothing] * MAX_IDLE, (OK, b"cd", 2)) == b"abcd"


def test_the_pieces_of_a_file(library):
    library({"pathname": "a", "blocks": [(OK, b"ab", 0), (OK, b"", 2), (OK, b"cd", 2)]})
    with Reader(b"", "cab") as reader:
        assert list(next(reader.entries()).pieces()) == [b"ab", b"cd"]


def test_what_is_a_file(library):
    """What has contents is one, even if it is marked as a device. Folders on disks have a size, too."""
    entries = [{"pathname": name, "kind": kind, **more} for name, kind, more in (
        ("a", FILE, {"size": 5}), ("b", FILE, {}), ("c", FILE, {"size": 0, "locked": 1}), ("d", FOLDER, {"size": 4096}),
        ("e", DEVICE, {"size": 5}), ("f", DEVICE, {"size": 0}), ("g", PIPE, {}), ("h", LINK, {"symlink": "a", "size": 3}),
        ("i", FILE, {"hardlink": "a", "size": 5}), ("j", 0, {"hardlink": "b"}), ("k", LINK, {}),
        ("l", 0, {"answer": RETRY}), ("m", FILE, {"answer": WARN}))]
    files = [("a", 5, False, None, False), ("b", None, False, None, False), ("c", 0, True, None, False),
             ("e", 5, False, None, False), ("m", None, False, None, False)]
    links = [("h", 0, False, "a", False), ("i", 0, False, "a", True), ("j", 0, False, "b", True), ("k", 0, False, "", False)]
    for more in False, True:
        lib = library(*entries)
        with Reader(b"", "cab") as reader:
            assert [(e.name, e.size, e.encrypted, e.target, e.hard) for e in reader.entries(links=more)] == sorted(
                files + links * more)
        assert not lib.open


def test_an_old_library(library):
    """Some versions don't tell whether a file is locked."""
    library({"pathname": "a", "locked": 1}).archive_entry_is_encrypted = None
    with Reader(b"", "cab") as reader:
        assert [(e.name, e.encrypted) for e in reader.entries()] == [("a", False)]


def test_names_that_make_no_sense(library):
    """It gives no text for these, only the bytes."""
    library({"pathname in bytes": b"\xff.txt"}, {"pathname": "b", "symlink in bytes": b"\xfe", "kind": LINK}, {})
    with Reader(b"", "cab") as reader:
        found = [(e.name, e.target) for e in reader.entries(links=True)]
        assert found == [("\ufffd.txt", None), ("b", "\ufffd"), ("", None)]


def test_an_archive_that_breaks_off(library):
    library({"pathname": "a"}, {"answer": FAILED})
    with Reader(b"", "cab") as reader, pytest.raises(ArchiveError, match="something is wrong"):
        list(reader.entries())


# ---------------------------------------------------------------- the members of a cabinet or disk image

def members(library, *entries: dict, **limits) -> list:
    library(*entries)
    return [(m.name, m.data if m.data is not None else (m.link.target, m.link.hard, m.note) if m.link else m.note, m.damage)
            for m in iter_members(b"", "cab", Budget(Limits(**limits)))]


def file(name: str, data: bytes, answer: int = OK, **more) -> dict:
    return {"pathname": name, "size": len(data), "blocks": [(answer, data, 0)], **more}


A, B, C = file("a", b"aa"), file("b", b"bbb"), file("c", b"cccc")
STOPPED = "Windows cabinet unpacking stopped: "


def test_members(library):
    link, other = {"pathname": "l", "kind": LINK, "symlink": "a"}, {"pathname": "h", "hardlink": "b"}
    assert members(library, A, link, B, other, {"pathname": "n", "kind": LINK}) == [
        ("a", b"aa", ""), ("l", ("a", False, None), ""), ("b", b"bbb", ""), ("h", ("b", True, None), ""),
        ("n", "marked as a link, its contents are not read", "")]


def test_only_so_many_members(library):
    assert members(library, A, B, C, max_members=3) == [("a", b"aa", ""), ("b", b"bbb", ""), ("c", b"cccc", "")]
    assert members(library, A, B, C, max_members=2) == [
        ("a", b"aa", ""), ("b", b"bbb", ""), ("", "only the first 2 members scanned", "")]


def test_only_so_much_work(library):
    """The names of the others are still given."""
    unknown = {"pathname": "u", "blocks": [(OK, b"u", 0)]}
    assert members(library, A, unknown, B, C, max_work_bytes=9)[-1] == ("c", b"cccc", "")
    link = {"pathname": "l", "kind": LINK, "symlink": "a"}
    assert members(library, A, unknown, B, C, link, max_work_bytes=8) == [
        ("a", b"aa", ""), ("u", b"u", ""), ("b", b"bbb", ""),
        ("", STOPPED + "reading on would mean unpacking more than 0 MiB (2 more member(s) not read)", ""),
        ("c", None, ""), ("l", ("a", False, None), "")]


def test_where_it_stops(library):
    broken = {"answer": FAILED}
    assert members(library, A, B, broken, C) == [
        ("a", b"aa", ""), ("b", b"bbb", ""), ("", STOPPED + "something is wrong", "")]
    assert members(library, broken) == [("", STOPPED + "something is wrong", "")]


def test_damaged_members(library):
    files = A, file("b", b"bbb", WARN), file("c", b"cccc", FAILED), file("d", b"d", size=2, answer=WARN)
    assert members(library, *files) == [
        ("a", b"aa", ""), ("b", b"bbb", "a size or checksum about it is wrong"), ("c", "unreadable: something is wrong", ""),
        ("d", b"d", "only its first 1 bytes could be read")]
