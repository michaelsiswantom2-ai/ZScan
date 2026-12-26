"""Reading OLE compound files (.doc, .xls, .msg, .msi): what is in them, and files that are damaged or made to be misread
or to take long."""
import array
import random
import struct
import time

import pytest

from zscan import cfb, documents, excel, fields, mail, msi, officecrypt, oleobjects
from zscan.archives import Budget, Limits
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

import object_samples
from samples import (Storage, build_cfb, build_doc_with_macros, build_msg, build_msi_tables, build_word97, build_xls, ole10_native,
                     vba_source)

END, FREE, NONE = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF
TREE = {"WordDocument": bytes(range(256)) * 20, "1Table": b"t" * 300, "Empty": b"",
        "Macros": Storage({"VBA": {"dir": b"d" * 64, "ThisDocument": b"m" * 4096}, "PROJECT": b"p" * 65}, clsid=bytes(range(16)))}
PATHS = [["1Table"], ["Empty"], ["WordDocument"], ["Macros", "PROJECT"], ["Macros", "VBA", "ThisDocument"], ["Macros", "VBA", "dir"]]
SHOWN = ["/".join(p) for p in PATHS]
DROPPER = 'Sub AutoOpen()\r\nCreateObject("WScript.Shell").Run "powershell -enc AAAA"\r\nEnd Sub\r\n'


def at(tree, path):
    for name in path:
        tree = tree[name]
    return tree


def paths(ole: cfb.CompoundFile) -> list[str]:
    """Every stream, as it is shown."""
    return [e.path for storage in ole.root.walk() for e in storage.streams]


def entry(ole: cfb.CompoundFile, path) -> cfb.Entry | None:
    """What is found by names, from the top on."""
    *storages, name = [path] if isinstance(path, str) else path
    found = ole.root
    for n in storages:
        found = found and found.storage(n)
    return found and (found.stream(name) or found.storage(name))


def read(ole: cfb.CompoundFile, path) -> bytes:
    return entry(ole, path).read()


def number(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def put(data: bytes, values: dict) -> bytes:
    out = bytearray(data)
    for offset, value in values.items():
        struct.pack_into("<I", out, offset, value)
    return bytes(out)


def entry_at(data: bytes, n: int) -> int:
    """Where the n-th entry of the directory is. (build_cfb writes the directory in one piece.)"""
    return (number(data, 48) + 1) * 512 + n * 128


def entries(data: bytes) -> dict[str, int]:
    """Where each entry of the directory is, by name."""
    found = {}
    for pos in range(entry_at(data, 0), len(data), 128):
        if not (size := struct.unpack_from("<H", data, pos + 64)[0]) or data[pos + 66] not in (1, 2, 5):
            break
        found[data[pos:pos + size - 2].decode("utf-16-le")] = pos
    return found


def next_at(data: bytes, sector: int) -> int:
    """Where the table of sectors says what follows a sector. (build_cfb writes the table in one piece.)"""
    return (number(data, 76) + 1) * 512 + sector * 4


def moved(data: bytes, order: list[int]) -> bytes:
    """The same file with its sectors in another order."""
    place = {n: i for i, n in enumerate(order)}
    sectors = [bytearray(data[pos:pos + 512]) for pos in range(512, len(data), 512)]
    tables = [number(data, 76 + 4 * i) for i in range(number(data, 44))]
    follow = [n for t in tables for n in struct.unpack("<128I", sectors[t])]
    new = [FREE] * len(follow)
    for n, after in enumerate(follow[:len(sectors)]):
        new[place[n]] = place.get(after, after)
    for i, t in enumerate(tables):
        sectors[t][:] = struct.pack("<128I", *new[i * 128:i * 128 + 128])
    n = folder = number(data, 48)
    while n != END:
        for pos in range(0, 512, 128):
            if number(sectors[n], pos + 120) >= 4096 or (n, pos) == (folder, 0):
                struct.pack_into("<I", sectors[n], pos + 116, place.get(number(sectors[n], pos + 116), END))
        n = follow[n]
    header = put(data[:512], {at: place[number(data, at)] for at in (48, 60, *range(76, 76 + 4 * len(tables), 4))})
    return header + b"".join(sectors[n] for n in order)


# ---------------------------------------------------------------- what is in a file

@pytest.mark.parametrize("sector", [512, 4096])
def test_what_is_in_a_file(sector):
    ole = cfb.CompoundFile(build_cfb(TREE, root_clsid=bytes(range(16, 32)), sector=sector))
    assert paths(ole) == SHOWN and not ole.damaged
    assert [e.path for e in ole.root.walk()] == ["", "Macros", "Macros/VBA"]
    for path in PATHS:
        found, content = entry(ole, path), at(TREE, path)
        assert found.name == path[-1] and found.read() == content and found.size == len(content), path
        assert found.read(10) == content[:10] and found.read(5000) == content[:5000] and found.read(0) == b""
    assert ole.root.clsid == "13121110-1514-1716-1819-1A1B1C1D1E1F"
    assert ole.root.storage("Macros").clsid == "03020100-0504-0706-0809-0A0B0C0D0E0F" and entry(ole, ["Macros", "VBA"]).clsid == ""


def test_finding_entries():
    root = cfb.CompoundFile(build_cfb(TREE)).root
    assert root.stream("worddocument") is root.stream("WordDocument") and root.stream("WORDDOCUMENT").name == "WordDocument"
    assert root.storage("MACROS").storage("vba").stream("DIR").read() == b"d" * 64
    for name in ("Word", "Macros/VBA", "", "WordDocument ", "Root Entry", "VBA", "dir"):
        assert root.stream(name) is None and root.storage(name) is None
    assert root.stream("Macros") is None and root.storage("WordDocument") is None and root.stream("1Table").streams == []


def test_a_big_file():
    """The table of sectors of a file over 7 MB doesn't fit in the header's list any more."""
    big = array.array("I", range(4_200_000)).tobytes()
    data = build_cfb({"Big": big, "Small": b"x" * 100, "Second": big[-5000:]})
    ole = cfb.CompoundFile(data)
    assert number(data, 72) == 2 and read(ole, "Big") == big and read(ole, "Small") == b"x" * 100 and read(ole, "Second") == big[-5000:]


def test_small_files():
    assert paths(cfb.CompoundFile(build_cfb({}))) == []
    assert read(cfb.CompoundFile(build_cfb({"a": b""})), "a") == b""
    ole = cfb.CompoundFile(build_cfb({"a": b"x"}))
    assert paths(ole) == ["a"] and read(ole, "a") == b"x"


def test_names():
    names = ["\u00e9t\u00e9", "\u0e44\u0e1f\u0e25\u0e4c", "\x01Ole10Native", "a/b", "\U0001f600", "stra\u00dfe", "STRASSE", "x" * 31]
    ole = cfb.CompoundFile(build_cfb({n: n.encode() for n in names}))
    assert sorted(paths(ole)) == sorted(names)
    assert all(read(ole, [n]) == n.encode() for n in names) and read(ole, "\u00c9T\u00c9") == names[0].encode()


def test_a_file_in_pieces():
    """Files are written and changed bit by bit, so that nothing in them is in one piece."""
    data, rng = build_cfb({**TREE, "Big": random.Random(1).randbytes(150_000)}), random.Random(2)
    whole = cfb.CompoundFile(data)
    for _ in range(20):
        ole = cfb.CompoundFile(moved(data, rng.sample(range(len(data) // 512 - 1), len(data) // 512 - 1)))
        assert paths(ole) == paths(whole) and not ole.damaged
        assert all(a.read() == b.read() for x, y in zip(ole.root.walk(), whole.root.walk()) for a, b in zip(x.streams, y.streams))


def test_the_same_as_another_reader():
    """olefile, a widely used library, finds the same in files from LibreOffice and in those of the other tests."""
    olefile = pytest.importorskip("olefile")
    files = [data for name, data in object_samples.FILES.items() if data[:8] == cfb.MAGIC] + list(DOCUMENTS.values())
    assert len(files) > 9
    for data in files + [moved(build_cfb(TREE), random.Random(4).sample(range(len(build_cfb(TREE)) // 512 - 1), len(build_cfb(TREE)) // 512 - 1))]:
        other, ole = olefile.OleFileIO(data), cfb.CompoundFile(data)
        assert sorted(paths(ole)) == sorted("/".join(p) for p in other.listdir())
        for storage in ole.root.walk():
            assert storage.clsid == (other.getclsid(storage.path.split("/")) if storage.path else other.root.clsid)
            for stream in storage.streams:
                path = stream.path.split("/")
                assert stream.read() == other.openstream(path).read() and stream.size == other.get_size(path)


# ---------------------------------------------------------------- damaged files

def test_what_is_no_compound_file():
    data = build_cfb(TREE)
    for wrong in (b"", b"PK\x03\x04" + data[4:], data[:8], data[:511], data[:512], put(data, {48: END}), put(data, {48: 5000})):
        with pytest.raises(cfb.CfbError):
            cfb.CompoundFile(wrong)


@pytest.mark.parametrize("shift", [0, 1, 6, 7, 10, 16, 31, 63, 65535])
def test_odd_sizes_of_sectors(shift):
    """Only 512 and 4,096 bytes are allowed, and 64 for small streams."""
    data = build_cfb(TREE)
    for changed in (data[:30] + struct.pack("<H", shift) + data[32:], data[:32] + struct.pack("<H", shift) + data[34:]):
        start = time.perf_counter()
        try:
            ole = cfb.CompoundFile(changed)
        except cfb.CfbError:
            continue
        for storage in ole.root.walk():
            assert all(len(e.read()) <= len(data) for e in storage.streams)
        assert time.perf_counter() - start < 1


@pytest.mark.parametrize("claimed", [0, 100, 0x7FFFFFFF, 0xFFFFFFFF])
def test_wrong_counts_in_the_header(claimed):
    """The chains themselves say how long the tables are."""
    data = build_cfb(TREE)
    for offset in (40, 44, 64, 72):
        ole = cfb.CompoundFile(put(data, {offset: claimed}))
        assert paths(ole) == SHOWN and all(read(ole, p) == at(TREE, p) for p in PATHS)


def test_a_file_that_is_cut_off():
    """What is left of it is read."""
    big = random.Random(3).randbytes(100_000)
    data = build_cfb({"A": b"small", "Big": big, "C": b"small too"})
    count, first = len(data) // 512 - 1, number(data, entries(data)["Big"] + 116)
    order = [n for n in reversed(range(count)) if not first <= n < first + 196] + list(range(first, first + 196))
    data = moved(data, order)                               # what says where things are comes first
    front = 512 * (count - 196 + 1)
    ole = cfb.CompoundFile(data)
    assert (read(ole, "Big"), read(ole, "A"), read(ole, "C"), ole.damaged) == (big, b"small", b"small too", False)
    for left in (99_999, 60_000, 513, 512, 1):
        ole = cfb.CompoundFile(data[:front + left])
        assert paths(ole) == ["A", "Big", "C"] and read(ole, "A") == b"small" and read(ole, "Big") == big[:left]
        assert ole.damaged == (left <= 99_999 - 512)
    for left in range(513, front, 37):
        try:
            ole = cfb.CompoundFile(data[:left])
        except cfb.CfbError:
            continue
        assert all(e.read() in (b"", b"small", b"small too") for e in ole.root.streams)


def test_a_table_of_sectors_that_lies_outside_the_file():
    data = build_cfb({"Big": bytes(range(256)) * 400, "Other": b"o" * 5000})
    lost = cfb.CompoundFile(put(data, {80: 60_000}))        # a file with two such sectors: the second is lost
    whole = cfb.CompoundFile(data)
    assert lost.damaged and not whole.damaged and number(data, 44) == 2
    assert read(whole, "Big").startswith(read(lost, "Big")) and read(lost, "Big") != b""


def test_streams_that_claim_too_much():
    """A stream has no more than its chain of sectors holds."""
    data = build_cfb({"Big": b"b" * 5000, "Small": b"s" * 100})
    for claimed in (6000, 1 << 20, 0xFFFFFFFF):
        ole = cfb.CompoundFile(put(data, {entries(data)["Big"] + 120: claimed}))
        assert read(ole, "Big") == b"b" * 5000 + b"\0" * 120
        assert entry(ole, "Big").size <= len(data)
    ole = cfb.CompoundFile(put(data, {entries(data)["Small"] + 120: 4095}))
    assert read(ole, "Small") == b"s" * 100 + b"\0" * 28


def test_a_small_stream_counts_past_the_end_of_the_mini_stream():
    """The size of the stream that holds the small ones is not needed to read them."""
    data = build_cfb({"Small": b"s" * 100, "Other": b"o" * 200})
    ole = cfb.CompoundFile(put(data, {entry_at(data, 0) + 120: 0}))
    assert read(ole, "Small") == b"s" * 100 and read(ole, "Other") == b"o" * 200


# ---------------------------------------------------------------- files that go in a circle, or share what they hold

def test_chains_that_go_in_a_circle():
    """No more is read than the file has."""
    data = build_cfb({"Big": b"b" * 5000, "Small": b"s" * 100})
    big, small = entries(data)["Big"], entries(data)["Small"]
    first = number(data, big + 116)
    for claimed in (1 << 20, 0x7FFFFFFF, 0xFFFFFFFF):
        start = time.perf_counter()
        ole = cfb.CompoundFile(put(data, {next_at(data, first + 9): first, big + 120: claimed}))
        got = read(ole, "Big")
        assert got[:5000] == b"b" * 5000 and got[5120:6000] == b"b" * 880 and len(got) <= len(data)
        assert time.perf_counter() - start < 1
    assert read(cfb.CompoundFile(put(data, {next_at(data, first + 9): first})), "Big") == b"b" * 5000
    table = (number(data, 60) + 1) * 512                    # of the small sectors
    circle = {table + 4 * number(data, small + 116) + 4: number(data, small + 116), small + 120: 4095}
    got = read(cfb.CompoundFile(put(data, circle)), "Small")
    assert got[:100] == b"s" * 100 and got[128:228] == b"s" * 100 and len(got) <= 4095


def test_tables_that_go_in_a_circle():
    data = build_cfb(TREE)
    folder, small = number(data, 48), number(data, 60)
    last = folder
    while number(data, next_at(data, last)) != END:
        last = number(data, next_at(data, last))
    start = time.perf_counter()
    for changed in (put(data, {next_at(data, last): folder}), put(data, {next_at(data, small): small, 64: 0xFFFFFFFF})):
        ole = cfb.CompoundFile(changed)
        assert paths(ole) == SHOWN and all(read(ole, p) == at(TREE, p) for p in PATHS)
    big = build_cfb({"Big": bytes(16_000_000)})             # the list of the sectors of the table of sectors
    circle = (number(big, 68) + 1) * 512 + 508
    ole = cfb.CompoundFile(put(big, {circle: number(big, 68), 44: 0xFFFFFFFF, 72: 0xFFFFFFFF}))
    assert len(read(ole, "Big")) <= len(big)
    assert time.perf_counter() - start < 2


def test_streams_that_share_their_sectors():
    """A thousand streams with the same megabyte: no more than some times the file is read."""
    names = [f"s{i}" for i in range(1000)]
    data = build_cfb({"Big": b"b" * 1_000_000, **dict.fromkeys(names, b"")})
    where = entries(data)
    changes = {}
    for name in names:
        changes |= {where[name] + 116: number(data, where["Big"] + 116), where[name] + 120: 1_000_000}
    ole = cfb.CompoundFile(put(data, changes))
    start, total = time.perf_counter(), 0
    with pytest.raises(cfb.CfbError, match="share"):
        for name in names:
            total += len(read(ole, name))
    assert 4 * len(data) < total < 40 * len(data)
    assert time.perf_counter() - start < 2


def test_reading_every_stream_several_times():
    ole = cfb.CompoundFile(build_cfb({"a": b"a" * 100_000, "b": b"b" * 200}))
    for _ in range(4):
        assert len(read(ole, "a")) == 100_000 and len(read(ole, "b")) == 200


# ---------------------------------------------------------------- the directory

def with_links(data: bytes, links: dict[str, tuple], top: str) -> bytes:
    """The same entries with another tree: for each name what is on its left and right. All of them are streams at the top."""
    where = entries(data)
    ids = {None: NONE, **{name: n for n, name in enumerate(where)}}
    changes = {where["Root Entry"] + 76: ids[top]}
    for name, (left, right) in links.items():
        changes |= {where[name] + 68: ids[left], where[name] + 72: ids[right]}
    return put(data, changes)


@pytest.mark.parametrize("side", ["left", "right", "middle"])
def test_a_directory_that_is_a_list(side):
    """The entries of a storage form a tree. Windows reads it also where it is a long list."""
    names = [f"s{i:05}" for i in range(5000)]
    data = build_cfb({n: n.encode() for n in names})
    if side == "left":
        data = with_links(data, dict(zip(names, zip([None] + names, [None] * 5000))), names[-1])
    if side == "middle":                                    # down to the left and up again to the right, and so on
        order = [names[i // 2] if i % 2 else names[-1 - i // 2] for i in range(5000)]
        data = with_links(data, {n: (m, None) if i % 2 == 0 else (None, m) for i, (n, m) in enumerate(zip(order, order[1:] + [None]))}, order[0])
    start = time.perf_counter()
    ole = cfb.CompoundFile(data)
    assert paths(ole) == names and all(read(ole, n) == n.encode() for n in names)
    assert time.perf_counter() - start < 2


def test_storages_in_storages():
    tree = inner = {}
    for i in range(300):
        inner["x"], inner["in"] = str(i).encode(), {}
        inner = inner["in"]
    data = build_cfb(tree)
    ole = cfb.CompoundFile(data)
    assert read(ole, ["in"] * 20 + ["x"]) == b"20" and ole.damaged
    assert len(paths(ole)) == cfb.MAX_DEPTH and not cfb.CompoundFile(build_cfb({"in": {"in": {"x": b""}}})).damaged


def test_very_many_entries():
    data = build_cfb({"a": {"b": {"c": {f"{i:06}": b"" for i in range(100_000)}}}})
    start = time.perf_counter()
    ole = cfb.CompoundFile(data)
    assert len(paths(ole)) == 100_000 and entry(ole, ["a", "b", "c", "099999"]).path == "a/b/c/099999"
    assert time.perf_counter() - start < 5


def test_links_that_go_in_a_circle_or_out_of_the_directory():
    data = build_cfb({"a": b"1", "b": b"2", "c": b"3"})
    for links in ({"a": ("c", "b"), "b": ("a", "c"), "c": ("b", "a")}, {"a": ("Root Entry", "b"), "b": (None, "c"), "c": (None, "Root Entry")}):
        ole = cfb.CompoundFile(with_links(data, links, "a"))
        assert paths(ole) == ["a", "b", "c"] and [read(ole, n) for n in "abc"] == [b"1", b"2", b"3"]
    far = put(data, {entries(data)["c"] + 72: 5000, entries(data)["a"] + 68: 4})
    assert paths(cfb.CompoundFile(far)) == ["a", "b", "c"]


def test_the_root_as_the_top_of_its_own_tree():
    """What is on its left and right is found, as that of any other entry."""
    data = build_cfb({"a": b"1", "Longer than Root Entry": b"2"})
    root, ids = entry_at(data, 0), {name: n for n, name in enumerate(entries(data))}
    changes = {root + 68: ids["a"], root + 72: ids["Longer than Root Entry"], root + 76: 0, entries(data)["a"] + 72: NONE}
    assert paths(cfb.CompoundFile(put(data, changes))) == ["Longer than Root Entry", "a"]


def renamed(data: bytes, names: dict[str, str]) -> bytes:
    out = bytearray(data)
    where = entries(data)
    for old, new in names.items():
        out[where[old]:where[old] + 2 * len(new)] = new.encode("utf-16-le")
    return bytes(out)


@pytest.mark.parametrize("links, top, found", [
    ({"Book1": (None, "Book2"), "Book2": (None, None)}, "Book1", b"1"),                       # the one nearer to the top
    ({"Book1": (None, None), "Book2": ("Book1", None)}, "Book2", b"2"),
    ({"M": ("Book1", "Book2"), "Book1": (None, None), "Book2": (None, None)}, "M", b"2"),     # longer than "M": on its right
    ({"M": ("Book2", "Book1"), "Book1": (None, None), "Book2": (None, None)}, "M", b"1"),
    ({"M": ("Book2", None), "Book2": (None, "Book1"), "Book1": (None, None)}, "M", b"2"),     # neither: the first
    ({"M": (None, "ZZZZZZ"), "ZZZZZZ": ("Book2", "Book1"), "Book1": (None, None), "Book2": (None, None)}, "M", b"2"),
    ({"M": (None, "ZZZZZZ"), "ZZZZZZ": ("Book1", "Book2"), "Book1": (None, None), "Book2": (None, None)}, "M", b"1"),
])
def test_names_that_occur_twice(links, top, found):
    """Windows looks for a name by going down the tree (MS-CFB 2.6.4), and finds the first on that way."""
    data = build_cfb({"M": b"m", "Book1": b"1", "Book2": b"2", "ZZZZZZ": b"z"})
    data = renamed(with_links(data, links, top), {"Book1": "BOOKS", "Book2": "Books"})
    ole = cfb.CompoundFile(data)
    assert read(ole, "books") == found
    assert sorted(e.read() for e in ole.root.streams) == sorted({"Book1": b"1", "Book2": b"2", "M": b"m", "ZZZZZZ": b"z"}[n] for n in links)


def test_a_stream_and_a_storage_with_the_same_name():
    ole = cfb.CompoundFile(build_cfb({"Book": {"a": b"1"}, "BOOK": b"2"}))
    assert ole.root.stream("book").read() == b"2" and ole.root.storage("book").stream("a").read() == b"1"


def test_an_entry_in_two_storages():
    """It counts for the one nearer to the top, whichever comes first."""
    data = build_cfb({"A": {"x": b"1"}, "WordDocument": b"w" * 5000, "Z": {"y": b"2"}})
    where = entries(data)
    ids = {name: n for n, name in enumerate(where)}
    for storage in "AZ":
        ole = cfb.CompoundFile(put(data, {where[storage] + 76: ids["A"]}))
        assert read(ole, "WordDocument") == b"w" * 5000 and "WordDocument" in paths(ole)


# ---------------------------------------------------------------- random damage

def test_random_damage():
    rng = random.Random(11)
    seeds = [build_cfb(TREE), build_cfb(TREE, sector=4096), build_cfb({f"s{i}": b"x" * i * 40 for i in range(150)})]
    start = time.perf_counter()
    for _ in range(1500):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            place = rng.choice((rng.randrange(8, 80), rng.randrange(8, len(data) - 4), entry_at(bytes(data), rng.randrange(8)) % (len(data) - 128) + rng.randrange(128)))
            struct.pack_into("<I", data, min(place, len(data) - 4), rng.choice((0, 1, 2, 5, END, FREE, rng.randrange(1 << 32))))
        if rng.random() < .2:
            del data[rng.randrange(8, len(data)):]
        try:
            ole = cfb.CompoundFile(bytes(data))
            for storage in ole.root.walk():
                assert storage.clsid is not None and all(len(e.read()) <= len(data) for e in storage.streams)
        except cfb.CfbError:
            pass
    assert time.perf_counter() - start < 30


# ---------------------------------------------------------------- what the checks see

def tree_of(data: bytes) -> dict:
    """The contents of a file, as build_cfb takes them."""
    def content(storage):
        return Storage({**{e.name: e.read() for e in storage.streams}, **{e.name: content(e) for e in storage.storages}},
                       clsid=class_bytes(storage.clsid))
    return content(cfb.CompoundFile(data).root)


def class_bytes(clsid: str) -> bytes:
    import uuid
    return uuid.UUID(clsid).bytes_le if clsid else bytes(16)


def rebuilt(data: bytes, junk: int = 0, **kw) -> bytes:
    """The same file written anew, with so many more storages at the top."""
    tree = tree_of(data)
    return build_cfb({**tree, **{f"_{i:05}": {} for i in range(junk)}}, root_clsid=tree.clsid, **kw)


DOCUMENTS = {
    "macros.doc": build_doc_with_macros({"ThisDocument": vba_source(DROPPER)}),
    "macro sheet.xls": build_xls([("Macro1", 2, 1)], auto_open=True),
    "locked.xls": build_xls([("Macro1", 2, 1)], auto_open=True, password="VelvetSweatshop"),
    "field.doc": build_word97('\x13DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k calc.exe"\x15'),
    "object.doc": build_cfb({"WordDocument": b"\xec\xa5" + bytes(510), "ObjectPool": {"_1572084892": Storage(
        {"\x01Ole10Native": ole10_native("invoice.js", b"new ActiveXObject('WScript.Shell').Run('calc.exe')")},
        clsid=bytes.fromhex("0c00030000000000c000000000000046"))}}),
    "mail.msg": build_msg(attachments=[("invoice.js", b"new ActiveXObject('WScript.Shell').Run('calc.exe')")]),
    "installer.msi": build_msi_tables([("Run", 38, None, 'CreateObject("WScript.Shell").Run "cmd /c calc.exe"')]),
}


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


@pytest.mark.parametrize("name", DOCUMENTS)
def test_nothing_is_missed_in_a_file_with_very_many_entries(scanner, tmp_path, name):
    def shown(data):
        path = tmp_path / name
        path.write_bytes(data)
        rep = scanner.scan_file(path)
        return rep.verdict, sorted((n.path, f.title, f.severity, f.detail) for n in rep.iter_tree() for f in n.findings), rep.unscanned
    plain = shown(rebuilt(DOCUMENTS[name]))
    assert plain[1] and shown(DOCUMENTS[name])[1] == plain[1]
    assert shown(rebuilt(DOCUMENTS[name], junk=3000)) == plain
    assert shown(rebuilt(DOCUMENTS[name], sector=4096)) == plain


def test_a_damaged_file_is_noted():
    data = build_cfb({**tree_of(DOCUMENTS["macros.doc"]), "Data": bytes(200_000)})
    whole, lost = documents.extract_vba(data), documents.extract_vba(put(data, {84: 60_000}))
    assert whole.modules and not whole.notes and any("damaged" in n for n in lost.notes)


def test_workbooks_that_share_their_sectors():
    """What was read until it was too much still counts, and the file is reported."""
    book = read(cfb.CompoundFile(DOCUMENTS["macro sheet.xls"]), "Workbook").ljust(1 << 20, b"\0")
    data = build_cfb({"Workbook": book, **{f"_{i:05}": {"Workbook": b""} for i in range(100)}})
    places = [pos for pos in range(entry_at(data, 0), entry_at(data, 202), 128) if data[pos:pos + 16] == "Workbook".encode("utf-16-le")]
    first = next(number(data, pos + 116) for pos in places if number(data, pos + 120))
    found = {f.title for f in excel.xls_findings(put(data, {pos + i: v for pos in places for i, v in ((116, first), (120, 1 << 20))}))}
    assert {"Workbook contains Excel 4.0 (XLM) macro sheets", excel.PADDED} <= found


def test_small_files_that_claim_much_are_quick():
    """All checks of a file whose streams go in a circle and claim four gigabytes."""
    for name, data in DOCUMENTS.items():
        data = rebuilt(data)
        changes = {}
        for entry, pos in entries(data).items():
            first = number(data, pos + 116)
            if number(data, pos + 120) >= 4096 and first < 1 << 20:
                changes |= {next_at(data, first): first, pos + 120: 0xFFFFFFF0}
        data = put(data, changes)
        start = time.perf_counter()
        documents.extract_vba(data)
        excel.xls_findings(data)
        fields.doc_findings(data)
        officecrypt.Encrypted(data)
        list(oleobjects.Objects(data, "ole").members(Budget(Limits())))
        if msi.is_msi(data):
            list(msi.members(data, Budget(Limits())))
        if mail.is_msg(data):
            list(mail.Mail(data, "msg").members(Budget(Limits())))
        assert time.perf_counter() - start < 2, name
