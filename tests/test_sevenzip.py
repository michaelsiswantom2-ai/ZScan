"""7-Zip files as 7-Zip reads them. Most of these are built by hand, see sevenzip_samples.py. test_rar_7z_zstd.py has
more, which py7zr makes."""
import bz2
import contextlib
import io
import lzma
import random
import struct
import time
import zlib

import pytest

from zscan import libarchive, sevenzip
from zscan.archives import Budget, Limits, Work, iter_members
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine
from zscan.zips import WRONG

from samples import EICAR, zstd_frame
from sevenzip_samples import (AES, ARM64_CODE, BCJ2, BZIP2, COPY, DEFLATE, FOLDER, JUMPS, LZMA, LZMA2, PPMD, UNIX,
                              WITH_ARM64_CODE, WITH_JUMPS, WITH_JUMPS_APART, WITH_WORDS, WORDS, WORDS_ALONE, Packed,
                              bits, coder, container, jumps_apart, names16, number, pack, packed_header, part, seven,
                              streams)

needs_libarchive = pytest.mark.skipif(not libarchive.available("7z"), reason="libarchive not found")
WAYS = {"copy": COPY, "lzma": LZMA, "lzma2": LZMA2, "bzip2": BZIP2, "deflate": DEFLATE, "bcj2": BCJ2}
SQUEEZED = {name: way for name, way in WAYS.items() if way != COPY}
FILES = [("a.txt", b"text"), ("d", None, FOLDER), ("d/b.txt", b"in d"), ("empty", b""), ("c.txt", b"x" * 300)]
KEPT = [(name, data) for name, data, *_ in FILES if data is not None]
TEXT, MORE = b"some text " * 30, b"more of it " * 30


def program(n, seed=1):
    """So many bytes with a lot of calls and jumps, some of them without a target. Some targets end with 0F, and then a
    jump may follow that isn't one without it."""
    words = [b"\xe8", b"\xe9", b"\x0f\x85", b"\x0f", b"\x8a", b"\x55\x8b\xec", b"\0\0", b"\x10\0", b"abc", b"\xff\xff"]
    return b"".join(random.Random(seed).choices(words, k=n))[:n]


@pytest.fixture(scope="module")
def engine():
    return YaraEngine(community=False)


def members(data, **limits):
    return list(iter_members(data, "7z", Budget(Limits(**limits))))


def read(data, **limits):
    """Names and contents, if there is nothing else to say about them."""
    found = members(data, **limits)
    assert [m for m in found if m.note or m.damage or m.bomb or m.encrypted or m.data is None] == []
    return [(m.name, m.data) for m in found]


def said(data, **limits):
    return [(m.name, m.data, m.note or m.damage) for m in members(data, **limits)]


def only(n):
    return f"only its first {n:,} bytes could be read"


def unreadable(why):
    return [("", None, f"7-Zip archive: its header can't be read: {why}")]


# ------------------------------------------------------------------ ways to pack

@pytest.mark.parametrize("way", WAYS)
def test_ways_to_pack(way):
    way = WAYS[way]
    assert read(seven(FILES, [(way, 3)])) == KEPT
    assert read(seven(FILES, [(way, 1), (COPY, 1), (way, 1)])) == read(seven(FILES, [(COPY, 1), (way, 1), (way, 1)])) == KEPT
    assert read(seven(FILES, [(COPY, 1), (way, 2)], header_in=way)) == KEPT
    many = [(f"{i}.bin", (b"%d " % i + program(100, i)) * 50) for i in range(30)]
    assert read(seven(many, [(way, 30)])) == many


def test_what_7_zip_has_packed():
    assert read(WITH_JUMPS) == read(WITH_JUMPS_APART) == [("code.bin", JUMPS)]
    assert read(WITH_ARM64_CODE) == [("arm64.bin", ARM64_CODE)]


@needs_libarchive
def test_what_only_libarchive_can_unpack():
    """It undoes one step, and not those before and after it."""
    assert read(WITH_WORDS) == [("note.txt", WORDS)]
    ppmd, x86 = WORDS_ALONE.about[1:], coder(bytes.fromhex("03030103"))
    about, out = b"\2" + ppmd + x86 + b"\1\0", (len(WORDS),) * 2
    assert read(seven([("a", WORDS)], [WORDS_ALONE._replace(about=about, sizes=out)])) == [("a", WORDS)]
    packed, = WORDS_ALONE.streams
    twice = Packed((WORDS,), (bz2.compress(packed),), b"\2" + OF + ppmd + b"\1\0", (len(packed), len(WORDS)))
    assert read(seven([("a", WORDS)], [twice])) == [("a", WORDS)]


@pytest.mark.skipif(not libarchive.available("zstd"), reason="libarchive without Zstandard")
def test_zstandard():
    """7-Zip's offshoots NanaZip and 7-Zip ZS pack with it. libarchive reads it, and so Windows 11 does."""
    zstd, x86 = coder(b"\4\xf7\x11\x01", b"\1\5\3\0\0"), coder(bytes.fromhex("03030103"))
    alone = Packed((TEXT,), (zstd_frame(TEXT[:50]) + zstd_frame(TEXT[50:]),), b"\1" + zstd, (len(TEXT),))
    assert read(seven([("a", TEXT), ("b", MORE)], [alone, (COPY, 1)])) == [("a", TEXT), ("b", MORE)]
    plain = lzma.decompress(lzma.compress(JUMPS, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_X86}, *PLAIN]),
                            lzma.FORMAT_RAW, filters=PLAIN)
    assert plain != JUMPS
    packed = Packed((JUMPS,), (zstd_frame(plain),), b"\2" + zstd + x86 + b"\1\0", (len(JUMPS),) * 2)
    assert read(seven([("a", JUMPS)], [packed])) == [("a", JUMPS)]
    cut = alone._replace(streams=(zstd_frame(bytes(500_000))[:-9],), sizes=(500_000,), files=(bytes(500_000),))
    (_, data, note), other = said(seven([("a", bytes(500_000)), ("b", MORE)], [cut, (COPY, 1)]))
    assert len(data) > 300_000 and note == only(len(data)) and other == ("b", MORE, "")


PLAIN = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
INNER = lzma.compress(TEXT, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
SQUARE, OF = coder(LZMA2, b"\x08"), coder(BZIP2)
@pytest.mark.parametrize("lc, lp, pb", [(0, 0, 0), (0, 0, 1), (4, 0, 2), (0, 4, 4), (1, 3, 3), (3, 1, 4)])
def test_settings_of_lzma(lc, lp, pb):
    data, how = program(9_000), {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": lc, "lp": lp, "pb": pb}
    about = b"\1" + coder(LZMA, struct.pack("<BI", (pb * 5 + lp) * 9 + lc, 1 << 16))
    block = Packed((data,), (lzma.compress(data, lzma.FORMAT_RAW, filters=[how]),), about, (len(data),))
    assert read(seven([("a", data)], [block])) == [("a", data)]


@pytest.mark.parametrize("bits, size", [(8, 1 << 16), (9, 3 << 15), (10, 1 << 17), (11, 3 << 16)])
def test_what_comes_again_at_the_other_end_of_the_window(bits, size):
    first = random.Random(1).randbytes(size)
    packed = lzma.compress(first * 2, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": size}])
    assert len(packed) < size + 1000
    block = Packed((first * 2,), (packed,), b"\1" + coder(LZMA2, bytes((bits,))), (2 * size,))
    assert read(seven([("a", first * 2)], [block])) == [("a", first * 2)]


SIXTY_FOUR = b"\x40" + coder(COPY) * 64 + bytes(i + at for i in range(63) for at in (1, 0))
STEPS = {           # the packed data, what the header says about them, and the sizes of what comes out of each step
    "LZMA2 in bzip2": (bz2.compress(INNER), b"\2" + OF + SQUARE + b"\1\0", (len(INNER), len(TEXT))),
    "the other way round in the header": (bz2.compress(INNER), b"\2" + SQUARE + OF + b"\0\1", (len(TEXT), len(INNER))),
    "LZMA2 in a copy": (INNER + b"rest", b"\2" + coder(COPY) + SQUARE + b"\1\0", (len(INNER), len(TEXT))),
    "copied twice": (TEXT, b"\2" + coder(COPY) * 2 + b"\1\0", (len(TEXT),) * 2),
    "copied 64 times": (TEXT, SIXTY_FOUR, (len(TEXT),) * 64),
    "a copy without a name": (TEXT, b"\1\0", (len(TEXT),)),
    "a copy with a long name": (TEXT, b"\1" + coder(bytes(4)), (len(TEXT),)),
    "a copy with settings": (TEXT, b"\1" + coder(COPY, b"abc"), (len(TEXT),)),
    "a copy with its numbers of streams": (TEXT, b"\1\x11\0\1\1", (len(TEXT),)),
}


@pytest.mark.parametrize("steps", STEPS)
def test_steps_to_pack(steps):
    stream, about, sizes = STEPS[steps]
    assert read(seven([("a", TEXT)], [Packed((TEXT,), (stream,), about, sizes)])) == [("a", TEXT)]


CODE = program(40_000)
APART, FOUR = jumps_apart(CODE), b"\x14" + BCJ2 + b"\4\1"
SOLID = lzma.compress(CODE, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
TREES = {           # the same for a program whose jumps are kept apart: one step takes four streams
    "nothing else": (APART, b"\1" + FOUR + b"\0\1\2\3", ()),
    "the streams in another order": (APART[::-1], b"\1" + FOUR + b"\3\2\1\0", ()),
    "each copied": (APART, b"\5" + coder(COPY) * 4 + FOUR + b"\4\0\5\1\6\2\7\3" + b"\0\1\2\3", (*map(len, APART),)),
    "each packed": (tuple(map(bz2.compress, APART[::-1])), b"\5" + OF * 4 + FOUR + b"\4\3\5\2\6\1\7\0" + b"\0\1\2\3",
                    (*map(len, APART[::-1]),)),
    "jumps in packed data": (jumps_apart(SOLID), b"\2" + FOUR + SQUARE + b"\4\0" + b"\0\1\2\3", (len(SOLID),)),
    "twice": ((*jumps_apart(APART[0]), *APART[1:]), b"\2" + FOUR * 2 + b"\4\0" + b"\0\1\2\3\5\6\7", (len(APART[0]),)),
}


@pytest.mark.parametrize("tree", TREES)
def test_programs_whose_jumps_are_kept_apart(tree):
    packed, about, sizes = TREES[tree]
    assert read(seven([("a", CODE)], [Packed((CODE,), packed, about, (*sizes, len(CODE)))])) == [("a", CODE)]


def test_a_program_that_comes_in_small_pieces():
    for code in program(3000), b"\xe8\1\0\0\0" + b"\0\xe8\1\0\0\0" * 99, b"\x55\xe8\1\0\0\x0f\x84\2\0\0\x0f\x0f\x8a\3" * 99:
        rest, *others = jumps_apart(code)
        for size in 1, 2, 3, 7:
            pieces = (rest[at:at + size] for at in range(0, len(rest), size))
            assert b"".join(sevenzip._with_jumps(pieces, *(iter([data]) for data in others), Work(1 << 30))) == code


FILTERS = {"x86": (lzma.FILTER_X86, "03030103"), "PowerPC": (lzma.FILTER_POWERPC, "03030205"),
           "Itanium": (lzma.FILTER_IA64, "03030401"), "ARM": (lzma.FILTER_ARM, "03030501"),
           "ARM Thumb": (lzma.FILTER_ARMTHUMB, "03030701"), "SPARC": (lzma.FILTER_SPARC, "03030805")}


@pytest.mark.parametrize("name", FILTERS)
def test_filters_for_programs(name):
    kind, way = FILTERS[name]
    data = random.Random(1).randbytes(99_997)
    inner = [{"id": kind}, {"id": lzma.FILTER_DELTA, "dist": 4}, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
    three = b"\3" + SQUARE + coder(b"\3", b"\3") + coder(bytes.fromhex(way)) + b"\1\0\2\1"
    block = Packed((data,), (lzma.compress(data, lzma.FORMAT_RAW, filters=inner),), three, (len(data),) * 3)
    assert read(seven([("a", data)], [block])) == [("a", data)]


def words_swapped(data, unit):
    whole = len(data) - len(data) % unit                # what is left at the end stays as it is
    return b"".join(data[at:at + unit][::-1] for at in range(0, whole, unit)) + data[whole:]


def arm64_filtered(data, start):
    """Calls, and the pages of memory that the program looks up, as places in it."""
    out = b""
    for at in range(0, len(data) & ~3, 4):
        word, = struct.unpack_from("<I", data, at)
        page = word >> 3 & 0x1FFFFC | word >> 29 & 3
        if word >> 26 == 0x25:
            word = 0x25 << 26 | word + (start + at >> 2) & 0x3FFFFFF
        elif word & 0x9F000000 == 0x90000000 and not 0x20000 <= page < 0x1E0000:        # not too far away
            page = page + (start + at >> 12) & 0x3FFFF
            word = word & 0x9000001F | (page & 3) << 29 | (page & 0x3FFFC) << 3 | (page >> 17) * 0xE00000
        out += struct.pack("<I", word)
    return out + data[len(out):]


@pytest.mark.parametrize("way, how", [
    (b"\2\3\2", lambda data: words_swapped(data, 2)), (b"\2\3\4", lambda data: words_swapped(data, 4)),
    (b"\x0a", lambda data: arm64_filtered(data, 0)), (b"\x0a\0\xf0\xff\xff", lambda data: arm64_filtered(data, 0xFFFFF000))])
def test_filters_that_python_does_not_have(way, how):
    """The first step gives pieces that don't end between two words."""
    rng = random.Random(1)

    def word():
        page = rng.choice((rng.randrange(-9, 9), -0x20000, -0x20001, 0x1FFFF, 0x20000)) % 2 ** 21       # close by, or not
        near = 0x90000000 | (page & 3) << 29 | page >> 2 << 5 | rng.getrandbits(5)
        return rng.choice((near, rng.choice(b"\x94\x97\x14\x90\xd0\x91") << 24 | rng.getrandbits(24)))
    data = b"".join(struct.pack("<I", word()) for _ in range(25_000)) + b"end"
    step = coder(way[:1], way[1:]) if way[0] == 0x0A else coder(way)
    block = Packed((data,), (lzma.compress(how(data), lzma.FORMAT_RAW, filters=PLAIN),), b"\2" + SQUARE + step + b"\1\0",
                   (len(data),) * 2)
    assert how(data) != data and read(seven([("a", data)], [block])) == [("a", data)]


def test_a_filter_goes_no_further_than_the_file():
    # The jump in the last four bytes is no whole one. So they stay as they are, whatever comes behind them.
    data = program(40_000) + b"\xe8\1\2\3"
    steps = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
    stream = lzma.compress(data, lzma.FORMAT_RAW, filters=steps)
    plain = lzma.decompress(stream, lzma.FORMAT_RAW, filters=steps[1:])
    longer = lzma.compress(plain + bytes(40_000), lzma.FORMAT_RAW, filters=steps[1:])
    about = b"\2" + SQUARE + coder(bytes.fromhex("03030103")) + b"\1\0"
    assert read(seven([("a", data)], [Packed((data,), (longer,), about, (len(data),) * 2)])) == [("a", data)]


@pytest.mark.parametrize("steps, packed", [
    (b"\1" + coder(b"\x04\x01\x7f"), 1),                                  # one that nobody knows
    (b"\1" + coder(PPMD, b"\0"), 1), (b"\1" + coder(PPMD, bytes(5)), 1),   # libarchive can't undo it either
    (b"\1" + coder(LZMA2), 1),                                            # without its settings
    (b"\1" + coder(LZMA, b"\xff\0\0\1\0"), 1),                          # or with some that can't be
    (b"\2" + SQUARE + OF + b"\0\0", 1),                                  # steps that lead nowhere
    (b"\2" + SQUARE + OF + b"\7\7", 1),
    (b"\2" + SQUARE + OF + b"\0\2", 1),
    (b"\2" + SQUARE + OF + b"\1\1", 1),
    (b"\3" + SQUARE + OF * 2 + b"\1\0\2\2", 1),
    (b"\3" + SQUARE + OF * 2 + b"\0\1\1\1", 1),                        # or in a circle
    (b"\3" + FOUR + SQUARE + OF + b"\4\2\5\1" + b"\0\1\2\3", 4),
    (b"\1" + FOUR + b"\0\0\0\0", 4),
    (b"\1" + FOUR + b"\0\1\2\7", 4),
    (b"\1" + coder(BCJ2), 1),                                             # with another number of streams than it needs
    (b"\1\x11\0\0\1", 0),
    (b"\1\x14" + BCJ2 + b"\2\1" + b"\0\1", 2),
    (b"\1\x14" + BCJ2 + b"\3\1" + b"\0\1\2", 3),
    (b"\1\x14" + BCJ2 + b"\5\1" + b"\0\1\2\3\4", 5),
])
def test_steps_that_nobody_can_undo(steps, packed):
    block = Packed((TEXT,), (INNER,) * packed, steps, (len(TEXT),) * steps[0])
    first, second = said(seven([("a", TEXT), ("b", MORE)], [block, (COPY, 1)]))
    assert first[:2] == ("a", None) and first[2].startswith("unreadable: ") and second == ("b", MORE, "")


# ------------------------------------------------------------------ damage

@pytest.mark.parametrize("way", WAYS)
def test_a_wrong_size(way):
    block = pack(WAYS[way], TEXT)
    others = block.sizes[:-1]
    assert said(seven([("a", TEXT)], [block._replace(sizes=(*others, 350))])) == [("a", TEXT, only(300))]
    assert said(seven([("a", TEXT)], [block._replace(sizes=(*others, 250))])) == [("a", TEXT[:250], WRONG)]
    # Even if it seems to be a huge file, or a bomb.
    for power in 20, 27, 34, 41, 48, 55, 62:
        data = seven([("a", TEXT)], [block._replace(sizes=(*others, 1 << power))])
        assert said(data) == [("a", TEXT, only(300))] and not any(m.bomb for m in members(data))


@pytest.mark.parametrize("way", WAYS)
def test_a_block_with_something_behind_its_data(way):
    block = pack(WAYS[way], TEXT, MORE)
    data = seven([("a", TEXT), ("b", MORE)], [block._replace(streams=tuple(stream + b"rest" for stream in block.streams))])
    assert read(data) == [("a", TEXT), ("b", MORE)]


@pytest.mark.parametrize("way", WAYS)
def test_a_block_that_breaks_off(way):
    """What 7-Zip has unpacked until then stays on the disk."""
    block, files = pack(WAYS[way], TEXT, MORE), [("a", TEXT), ("b", MORE), ("c", TEXT)]
    for cut in range(len(block.streams[0])):
        data = seven(files, [block._replace(streams=(block.streams[0][:cut], *block.streams[1:])), (COPY, 1)])
        a, b, c = said(data)
        out = (a[1] or b"") + (b[1] or b"")
        assert (TEXT + MORE).startswith(out) and c == ("c", TEXT, "")
        assert a == ("a", TEXT, "") or a[1:] == (out, only(len(out))) or not out and a[2].startswith("unreadable: ")
        assert b == ("b", MORE, "") or not b[1] and b[2].startswith("unreadable: ") or b[2] == only(len(b[1]))
    assert out == TEXT + MORE or way in ("copy", "deflate")


@pytest.mark.parametrize("way", SQUEEZED)
def test_what_comes_in_front_of_the_damage_is_read(way):
    rng = random.Random(way)
    kind = lzma.FILTER_LZMA2 if way == "lzma2" else lzma.FILTER_LZMA1
    for n, most in (20_000, 0), (900, 3000):            # a byte can stand for many, and the damage may be at the next bit
        text = b"".join(b"%d " % rng.randrange(1 << 20) + b"=" * rng.randint(0, most) for _ in range(n))
        block = pack(WAYS[way], text)
        stream = bytearray(block.streams[0])
        for at in range(len(stream) // 2, len(stream) // 2 + 100):
            stream[at] ^= 0xFF
        unpack = {"bzip2": bz2.BZ2Decompressor, "deflate": sevenzip._Inflate}.get(
            way, lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": kind, "dict_size": 1 << 16}]))()
        least = []
        with contextlib.suppress(lzma.LZMAError, OSError, zlib.error, EOFError):
            for byte in stream:
                least.append(unpack.decompress(bytes([byte]), 1))
                while not unpack.needs_input:
                    least.append(unpack.decompress(b"", 1))
        least = b"".join(least)
        assert len(text) // 3 < len(least) and least[:len(text)] != text
        (name, data, note), = said(seven([("a", text)], [block._replace(streams=(bytes(stream), *block.streams[1:]))]))
        assert data.startswith(least[:len(text)]) and note == (only(len(data)) if len(data) < len(text) else WRONG)


def damaged_at(size, data):
    """In LZMA2: so much of it, which isn't compressed, and then a mark that there isn't."""
    return b"\1" + struct.pack(">H", size - 1) + data[:size] + b"\x7f"


def test_damage_in_the_last_bytes_of_a_piece():
    text = random.Random(1).randbytes(sevenzip.PIECE * 3)
    for size in range(sevenzip.PIECE * 2 - 20, sevenzip.PIECE * 2 + 3):
        block = Packed((text,), (damaged_at(size, text),), b"\1" + SQUARE, (len(text),))
        assert said(seven([("a", text)], [block])) == [("a", text[:size], only(size))]


def test_damage_in_several_streams_of_a_program():
    """Each of them is read up to the damage."""
    lengths, about = (*map(len, APART[:2]), len(CODE)), b"\3" + SQUARE * 2 + FOUR + b"\2\0\3\1" + b"\0\1\4\5"
    for most in (30_000, 300), (17_000, 500), (30_000, 2_000), (17_000, 1_000):
        cut = tuple(data[:size] for data, size in zip(APART, most)) + APART[2:]
        packed = tuple(map(damaged_at, most, APART)) + APART[2:]
        (_, data, note), = said(seven([("a", CODE)], [Packed((CODE,), cut, b"\1" + FOUR + b"\0\1\2\3", (len(CODE),))]))
        assert 1000 < len(data) < len(CODE) and note == only(len(data))
        assert said(seven([("a", CODE)], [Packed((CODE,), packed, about, lengths)])) == [("a", data, note)]


def test_damage_in_what_is_packed_twice():
    rng, filters = random.Random(1), [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
    text = b"".join(b"%d " % rng.randrange(1 << 20) for _ in range(20_000))
    inner, deflate = lzma.compress(text, lzma.FORMAT_RAW, filters=filters), zlib.compressobj(wbits=-15)
    stream = deflate.compress(inner[:45_000]) + deflate.flush(zlib.Z_SYNC_FLUSH) + b"\xff" * 9
    least = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters).decompress(inner[:45_000 - 1])
    about = b"\2" + coder(DEFLATE) + SQUARE + b"\1\0"
    (_, data, note), = said(seven([("a", text)], [Packed((text,), (stream,), about, (len(inner), len(text)))]))
    assert len(least) > 90_000 and data.startswith(least) and note == only(len(data))


@pytest.mark.parametrize("stream", ["calls", "jumps", "marks"])
def test_jumps_that_are_kept_apart_and_break_off(stream):
    """7-Zip stops behind the first one whose target is missing."""
    code, i = program(900), ["program", "calls", "jumps", "marks"].index(stream)
    block, before, ends = pack(BCJ2, code), -1, {"calls": b"\xe8", "jumps": b"\xe9\x85\x8a"}.get(stream)
    for cut in range(5 if stream == "marks" else 0, len(block.streams[i]), 1 if stream == "marks" else 4):
        packed = tuple(data[:cut] if j == i else data for j, data in enumerate(block.streams))
        (_, data, note), (_, other, _) = said(seven([("a", code), ("b", TEXT)], [block._replace(streams=packed), (COPY, 1)]))
        assert code.startswith(data) and before < (before := len(data)) < 900 and other == TEXT
        assert note == only(len(data)) and (not ends or data[-1] in ends)
    assert before > 700


@needs_libarchive
def test_damage_in_what_libarchive_unpacks():
    """It gives nothing of the last 64 KiB before the damage, but if it is asked for less it says nothing about any. Newer
    versions go on behind the end of the packed data. So some garbage can follow."""
    (packed,), files = WORDS_ALONE.streams, [("a", WORDS), ("b", TEXT)]

    def unpacked(**changes):
        (_, data, note), other = said(seven(files, [WORDS_ALONE._replace(**changes), (COPY, 1)]))
        assert other == ("b", TEXT, "")
        assert note in ("", WRONG, only(len(data))) if data else note.startswith("unreadable: ")
        return data or b""
    for more in 1, 200, 1 << 40:
        data = unpacked(sizes=(len(WORDS) + more,))
        assert data.startswith(WORDS) and len(data) < 2000
    left = [0] * 6 + [1, 2, *range(4, 16), 17, 19, 29, 38, 53, 77, 108]     # by 7-Zip, if so much is there
    for cut, length in enumerate(left):
        data = unpacked(streams=(packed[:cut],))
        assert data.startswith(WORDS[:max(length - 1, 0)]) and len(data) <= len(WORDS)
    for at in range(8, 26):
        assert unpacked(streams=(packed[:at] + bytes([packed[at] ^ 0xFF]) + packed[at + 1:],)).startswith(WORDS[:left[at]])


@needs_libarchive
def test_damage_in_a_lot_of_words():
    py7zr, rng = pytest.importorskip("py7zr"), random.Random(1)
    text = b"".join(b"%d " % rng.randrange(1 << 20) for _ in range(60_000))

    def ppmd(text):
        out = io.BytesIO()
        with py7zr.SevenZipFile(out, "w", filters=[{"id": py7zr.FILTER_PPMD, "order": 6, "mem": 24}]) as z:
            z.writestr(text, "a")
        return out.getvalue(), 32 + int.from_bytes(out.getvalue()[12:20], "little")
    packed, _ = ppmd(text)
    assert read(packed) == [("a", text)]
    for size in 20_000, 120_000, 250_000:               # it comes in pieces of 64 KiB, and none of these ends there
        _, end = ppmd(text[:size])                      # so much of the packed data holds that much text
        (_, data, note), = said(packed[:end - 9] + b"\xff" * 50 + packed[end + 41:])
        assert data[:size - 50] == text[:size - 50] and note == (only(len(data)) if len(data) < len(text) else WRONG)
    # At one place in eight, libarchive gives nothing if the packed data ends there.
    text = b"".join(bytes([rng.randrange(256)]) * rng.randint(1, 5) for _ in range(3000))
    packed, _ = ppmd(text)
    for size in range(1000, 8000, 250):
        _, end = ppmd(text[:size])
        (_, data, _), = said(packed[:end - 9] + b"\xff" * 50 + packed[end + 41:])
        assert data[:size - 50] == text[:size - 50], size


def test_why_nothing_can_be_read():
    for stream, why in (b"", "the end of its data is missing"), (b"\7" * 60, "Corrupt input data"):
        data = seven([("a", TEXT)], [pack(LZMA2, TEXT)._replace(streams=(stream,))])
        assert said(data) == [("a", None, f"unreadable: {why}")]


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("left", [b"", b"\7" * 60])
def test_a_damaged_block_does_not_hide_the_next_one(way, left, engine, tmp_path):
    block = pack(WAYS[way], TEXT, MORE)
    block = block._replace(streams=(left, *block.streams[1:]))
    (tmp_path / "a.7z").write_bytes(seven([("a", TEXT), ("b", MORE), ("eicar.com", EICAR)], [block, (WAYS[way], 1)]))
    rep = Scanner(engine).scan_file(tmp_path / "a.7z")
    assert rep.verdict == "malicious" and rep.children[-1].path.endswith("!eicar.com")
    assert len(rep.unscanned) == 2


def test_the_files_of_a_damaged_block_cost_no_work():
    data = seven([("a", TEXT)] * 50 + [("b", TEXT)], [pack(LZMA2, *[TEXT] * 50)._replace(streams=(b"",)), (LZMA2, 1)])
    found = said(data, max_work_bytes=2 * len(TEXT))
    assert set(found[:-1]) == {("a", None, "unreadable: the end of its data is missing")} and found[-1] == ("b", TEXT, "")


def test_a_wrong_checksum():
    data = seven([("a", TEXT), ("b", MORE)]).replace(b"some text", b"SOME TEXT", 1)
    assert said(data) == [("a", TEXT.replace(b"some text", b"SOME TEXT", 1), WRONG), ("b", MORE, "")]


@pytest.mark.parametrize("sample", [
    seven(FILES), seven(FILES, [(LZMA, 1), (BZIP2, 2)], header_in=LZMA2), WITH_JUMPS, WITH_JUMPS_APART,
    WITH_WORDS, seven(FILES, external=True, unknown="abfnp", header_in=DEFLATE)])
def test_any_damage(sample):
    begin = time.perf_counter()
    for at in range(6, len(sample)):
        others = [sample[:at] + bytes((byte,)) + sample[at + 1:] for byte in (sample[at] ^ 0xFF, 0, sample[at] + 1 & 0xFF)]
        for damaged in (sample[:at], *others):
            for m in members(damaged):
                assert not (m.note or "").startswith("unreadable 7z")           # no exception that isn't expected
    assert time.perf_counter() - begin < 60


# ------------------------------------------------------------------ headers

EACH = [(COPY, 1), (LZMA, 1), (COPY, 1)]
HEADERS = {
    "something before the packed data": seven(FILES, front=b"something"),
    "something behind the archive": seven(FILES) + b"something",
    "no checksums": seven(FILES, file_sums=False),
    "checksums of the packed data": seven(FILES, EACH, packed_sums=True),
    "checksums of the blocks": seven(FILES, [(COPY, 1), (LZMA, 2)], block_sums=True),
    "nothing about the files in a block": seven(FILES, EACH, parts=False),
    "nothing but the checksum of a block": seven(FILES, EACH, parts=False, block_sums=True),
    "names and more kept elsewhere": seven(FILES, external=True),
    "a start that is wiped": seven(FILES, start=bytes(24)),
    "a start that is wiped, and a packed header": seven(FILES, start=bytes(24), header_in=LZMA),
    "a wrong checksum of the start": seven(FILES)[:8] + b"1234" + seven(FILES)[12:],
    "times": seven(FILES, more=part(0x14, b"\1\0" + bytes(8 * 5))),
    "a filler": seven(FILES, more=part(0x19, bytes(9))),
    "two lists of names": seven([(name[::-1], *more) for name, *more in FILES],
                                more=part(0x11, b"\0" + names16(name for name, *_ in FILES))),
    "a block without files": seven(FILES, [pack(COPY)._replace(streams=(b"abc",), sizes=(3,)), (COPY, 3)]),
    **{f"an unknown property at {where}": seven(FILES, unknown=where) for where in "abfnp"},
}


@pytest.mark.parametrize("header", HEADERS)
def test_headers(header):
    assert read(HEADERS[header]) == KEPT


@pytest.mark.parametrize("n", [7, 8, 9, 100])
def test_many_files_and_folders(n):
    """Bits say which ones have no contents, which of these are files, and which ones have attributes."""
    files = [(str(i), None if i % 7 == 3 else b"%d" % i if i % 3 else b"") for i in range(n)]
    assert read(seven(files)) == [(name, data) for name, data in files if data is not None]
    links = [i for i in range(n) if i % 9 in (1, 5, 8)]
    marks = b"\0" + bits([i in links for i in range(n)]) + b"\0" + struct.pack("<I", UNIX | 0o120777 << 16) * len(links)
    found = members(seven([(str(i), b"to") for i in range(n)], more=part(0x15, marks)))
    assert [int(m.name) for m in found if m.link] == links


def test_an_archive_of_a_whole_disk():
    """The limits on headers have to be high enough for it."""
    begin, n = time.perf_counter(), 200_000
    names = names16("folder %d/a file with a rather long name in it %d.txt" % (i // 100, i) for i in range(n))
    header = b"\1\4\6\0" + number(n) + b"\x09" + b"\1" * n + b"\0\7\x0b" + number(n) + b"\0" + b"\1\1\0" * n
    header += b"\x0c" + b"\1" * n + b"\x0a\1" + bytes(4 * n) + b"\0\x08\0\0\5" + number(n) + part(0x11, b"\0" + names)
    header += part(0x15, b"\1\0" + bytes(4 * n)) + part(0x14, b"\1\0" + bytes(8 * n)) + b"\0\0"
    first, second = members(container(*packed_header(LZMA2, header, bytes(n))), max_members=1)
    assert first.note == f"only the first 1 of {n} members scanned" and second.name.startswith("folder 0/a file with")
    assert time.perf_counter() - begin < 20


def test_how_many_files_there_are():
    assert said(seven(FILES), max_members=2) == [("", None, "only the first 2 of 4 members scanned"), ("a.txt", b"text", ""),
                                                 ("d/b.txt", b"in d", "")]


def test_files_without_a_name_or_contents():
    block = pack(COPY, b"one", b"", b"two", b"")
    data = seven([("a", b"one"), ("b", b"?"), ("c", b"two"), ("d", None), ("e", b""), ("f", b"?")], [block])
    assert read(data) == [("a", b"one"), ("b", b""), ("c", b"two"), ("e", b""), ("f", b"")]
    assert read(container(b"abc", b"\1\4" + streams([pack(COPY, b"abc")]) + b"\5\1\0\0")) == [("", b"abc")]
    for header in b"", b"\1\0", b"\1\5\0\0\0", b"\x17" + streams([]):
        assert read(container(b"", header)) == []


def test_where_an_archive_starts():
    """If the checksum of the first fields is wrong, 7-Zip looks for the next start."""
    one, two = seven([("one", TEXT)]), seven([("two", MORE)], header_in=LZMA)
    assert read(one + two) == [("one", TEXT)]
    assert read(one[:8] + b"1234" + one[12:] + two) == read(one[:32] .replace(one[8:12], b"1234") + two) == [("two", MORE)]
    assert not any(name == "two" for name, *_ in said(one[:8] + b"1234" + one[12:32] + bytes(8 << 20) + two))


ONE, CUT, NONSENSE, TOO_MANY = pack(COPY, TEXT), "it is cut off", "it makes no sense", "it lists too many files"
STEPS_TOO_MANY = "a block in it is packed in too many steps"
MISSING, DIFFER = "a part of it is missing", "the numbers of files in it differ"
WRONG_HEADERS = [
    (b"\1\5", CUT), (b"\1\4\6", CUT), (b"\1\5\1\x11\5\0a\0", CUT), (b"\x17", CUT), (b"\1\5\1\x11\1\1\5\0\0", CUT),
    (b"\5", NONSENSE), (b"\2\1", NONSENSE), (b"\1\7", NONSENSE), (b"\1\6\0\0", NONSENSE), (b"\1\4\5\0\0", NONSENSE),
    (b"\1\4\6\0\0\0", MISSING), (b"\1\5\1\x11\2\1\0\0\0", MISSING), (b"\1\5\xff" + b"\xff" * 8, TOO_MANY),
    (b"\1\4" + streams([ONE]) + b"\0", NONSENSE),                                            # a file, but no list of files
    (b"\1\4" + streams([ONE]) + b"\5\2\0\0", DIFFER),                                      # or a list of two
    (b"\1\5\3" + part(0x0e, b"\xe0") + part(0x0f, b"\xe0") + part(0x11, b"\0a\0\0\0") + b"\0\0", DIFFER),       # fewer names
    (b"\1\4" + streams([pack(COPY, TEXT, MORE)._replace(sizes=(9,))]) + b"\5\2\0\0", "the sizes in it make no sense"),
    (b"\1\4" + streams([ONE], parts=False)[:-1] + b"\x08\x0d\2\0\0\5\2\0\0", "the sizes in it make no sense"),
    (b"\1\4" + streams([ONE, ONE], parts=False)[:-1] + b"\x08\x0d" + number(600_000) * 2 + b"\0\0\5\0\0\0", TOO_MANY),
    (b"\1\4" + streams([ONE._replace(about=b"\0")]) + b"\5\1\0\0", STEPS_TOO_MANY + ", or none"),
    (b"\1\4" + streams([ONE._replace(about=b"\x41" + coder(COPY) * 65)]) + b"\5\1\0\0", STEPS_TOO_MANY + ", or none"),
    (b"\1\4" + streams([ONE._replace(about=b"\1\x14" + BCJ2 + number(1 << 40) + b"\1")]) + b"\5\1\0\0", STEPS_TOO_MANY),
]


@pytest.mark.parametrize("header, why", WRONG_HEADERS)
def test_headers_that_make_no_sense(header, why):
    assert said(container(TEXT, header)) == unreadable(why)


def test_a_packed_header_that_makes_no_sense():
    for contents in [b"\2"], [b"\1\0", b"\1\0"]:
        header = b"\x17" + streams([pack(COPY, data) for data in contents], parts=False)
        assert said(container(b"".join(contents), header)) == unreadable(NONSENSE)
    assert said(seven(FILES)[:-1]) == unreadable("the end of the archive is missing")


HUGE = {
    "empty files": (sevenzip.MAX_FILES, lambda n: b"\1\5" + number(n) + part(0x0e, b"\xff" * (n // 8)) + part(
        0x0f, b"\xff" * (n // 8)) + b"\0\0"),
    "files in a block": (sevenzip.MAX_FILES, lambda n: b"\1\4\6\0\1\x09\0\0\7\x0b\1\0\1\1\0\x0c\0\0\x08\x0d" + number(n)
                         + b"\x09" + bytes(n - 1) + b"\0\0\5" + number(n) + b"\0\0"),
    "blocks": (sevenzip.MAX_BLOCKS, lambda n: b"\1\4\6\0" + number(n) + b"\x09" + bytes(n) + b"\0\7\x0b" + number(n) + b"\0"
               + b"\1\1\0" * n + b"\x0c" + bytes(n) + b"\0\x08\0\0\5" + number(n) + b"\0\0"),
}


@pytest.mark.parametrize("kind", HUGE)
def test_huge_headers(kind):
    begin, (most, header) = time.perf_counter(), HUGE[kind]
    first, *found = members(container(b"", header(most)), max_members=2)
    assert first.note == f"only the first 2 of {most} members scanned" and len(found) == 2
    assert said(container(b"", header(most * 2))) == unreadable(TOO_MANY)
    assert time.perf_counter() - begin < 20


def test_many_streams_besides_those_of_files():
    n = 60_000
    header = b"\1\3\6\0" + number(n) + b"\x09" + bytes(n) + b"\0\7\x0b" + number(n) + b"\0" + b"\1\1\0" * n
    header += b"\x0c" + bytes(n) + b"\0\0\5\0\0\0"
    begin = time.perf_counter()
    assert members(container(b"", header)) == [] and time.perf_counter() - begin < 4


LONG = {                                            # packed, each of them has only a few KB
    "properties of no kind": b"\1\5\0" + b"\x7e\0" * 30_000_000,
    "lists of empty files": b"\1\5" + number(1_000_000) + part(0x0e, b"\xff" * 125_000) * 300,
    "lists of checksums": b"\1\4\6\0" + number(200_000) + b"\x09" + bytes(200_000) + (b"\x0a\0" + bytes(25_000)) * 1500,
}


@pytest.mark.parametrize("kind", LONG)
def test_a_lot_of_header_in_a_small_file(kind):
    data = container(*packed_header(LZMA2, LONG[kind] + b"\0\0\0"))
    begin = time.perf_counter()
    assert len(data) < 20_000 and said(data) == unreadable("it takes too much work")
    assert time.perf_counter() - begin < 15


def test_names_that_are_read_again_and_again():
    names = pack(LZMA2, b"a\0" * 30_000_000)            # kept elsewhere, and there are 200 properties that say so
    header = b"\1\3" + streams([names], parts=False) + b"\5\1" + b"\x11\2\1\0" * 200 + b"\0\0"
    begin = time.perf_counter()
    assert said(container(names.streams[0], header)) == unreadable("it takes too much work")
    assert time.perf_counter() - begin < 8


MANY = sevenzip.MAX_BLOCKS
ABOUT_NOTHING = {                                   # lists that say something of none of all the files or blocks
    "empty files": b"\1\5" + number(sevenzip.MAX_FILES) + b"\x0f\0" * 4000,
    "checksums": b"\1\4\6\0" + number(MANY) + b"\x09" + bytes(MANY) + b"\0\7\x0b" + number(MANY) + b"\0" + b"\1\1\0" * MANY
                 + b"\x0c" + bytes(MANY) + b"\x0a\1" + bytes(4 * MANY) + b"\0\x08" + b"\x0a\1" * 4000 + b"\0",
}


@pytest.mark.parametrize("kind", ABOUT_NOTHING)
def test_many_lists_about_nothing(kind):
    begin = time.perf_counter()
    assert said(container(b"", ABOUT_NOTHING[kind] + b"\0\0")) == unreadable(DIFFER if kind == "empty files" else NONSENSE)
    assert time.perf_counter() - begin < 5


def test_a_header_that_is_larger_than_allowed(monkeypatch):
    data = seven(FILES, header_in=LZMA)
    monkeypatch.setattr(sevenzip, "AT_ONCE", 100)
    assert said(data) == unreadable("it has more than 0 MiB")


# ------------------------------------------------------------------ limits

def test_limits():
    files = [(name, name.encode() * 1000) for name in "abc"]
    for way in COPY, LZMA2:
        data = seven(files, [(way, 3)])
        assert read(data, max_members=3, max_member_bytes=1000, max_total_bytes=3000, max_work_bytes=3000) == files
        assert said(data, max_members=2) == [("", None, "only the first 2 of 3 members scanned"),
                                             *((*file, "") for file in files[:2])]
        assert said(data, max_total_bytes=2500)[2] == ("c", None, "archive size budget used up, skipped")
        for kw in {}, {"bomb_bytes": 3001, "max_ratio": 1}, {"bomb_bytes": 1000, "max_ratio": 1000}:
            found = members(data, max_member_bytes=999, **kw)
            assert [(m.name, m.data, m.note, m.bomb) for m in found] == [
                (name, None, "larger than 0 MiB, skipped", 0) for name in "abc"]
    assert [m.bomb for m in members(data, max_member_bytes=999, bomb_bytes=1000, max_ratio=1)] == [3] * 4
    assert [m.bomb for m in members(data, bomb_bytes=3000, max_ratio=1)] == [0, 0, 0, 3]


def test_files_that_take_too_much_work_to_reach():
    files = [("huge", b"\0" * 200_000), ("small", b"text"), ("other", b"text")]
    note = "solid archive: reading on would mean unpacking more than 0 MiB"
    assert said(seven(files, [(LZMA2, 2), (LZMA2, 1)]), max_member_bytes=100_000, max_work_bytes=150_000) == [
        ("huge", None, "larger than 0 MiB, skipped"), ("small", None, note), ("other", b"text", "")]
    assert said(seven(files[:1], [(LZMA2, 1)]), max_work_bytes=199_999) == [
        ("huge", None, "not read: more than 0 MiB would have to be unpacked")]
    assert read(seven(files[:1], [(LZMA2, 1)]), max_work_bytes=200_000) == files[:1]
    assert said(seven(files, [(COPY, 3)]), max_member_bytes=100_000, max_work_bytes=9)[1:] == [
        ("small", b"text", ""), ("other", b"text", "")]
    assert said(seven(files, [(LZMA2, 3)]), max_member_bytes=100_000)[1:] == [("small", b"text", ""), ("other", b"text", "")]


def test_huge_files_leave_some_work_for_others():
    files = [(str(i), bytes(100_000)) for i in range(20)] + [("small", TEXT)]
    found = said(seven(files, [(LZMA2, 1)] * 21), max_member_bytes=9_999, max_work_bytes=100_000)
    assert {why for _, data, why in found[:-1] if data is None} == {"larger than 0 MiB, skipped"} and len(found) == 21
    assert found[-1] == ("small", TEXT, "")
    # What is only copied takes no work.
    data = seven([("a", TEXT)] * 20, [pack(COPY, TEXT)._replace(sizes=(1 << 40,))] * 20)
    assert said(data, max_member_bytes=9_999, max_work_bytes=100_000) == [("a", TEXT, only(300))] * 20


ALL_JUMPS = {       # programs of nothing else, and what the header says about their step
    "x86": (b"\xe8" * 9_000_000, (b"", b"", bytes(90_000)), FOUR + b"\1\0\0\2\3\4"),
    "ARM64": (b"\0\0\0\x94" * 5_000_000, (), coder(b"\x0a") + b"\1\0"),
}


@pytest.mark.parametrize("kind", ALL_JUMPS)
def test_a_program_with_more_jumps_than_there_can_be(kind):
    code, more, step = ALL_JUMPS[kind]
    block = pack(LZMA, code)
    block = Packed((code,), (*block.streams, *more), b"\2" + block.about[1:] + step, (len(code),) * 2)
    begin = time.perf_counter()
    (_, some, note), other = said(seven([("a", code), ("b", TEXT)], [block, (COPY, 1)]), max_work_bytes=50_000_000)
    assert 1_000_000 < len(some) < 8_000_000 and note == only(len(some)) and other == ("b", TEXT, "")
    assert time.perf_counter() - begin < 5


def test_many_steps_for_many_files():
    """Each step takes some time, even if nothing comes out of it."""
    blocks = [Packed((b"?",), (b"?",), SIXTY_FOUR, (1,) * 64)] * 100
    found = members(seven([("a", b"?")] * 100, blocks), max_work_bytes=2 << 20)
    assert [m.data for m in found] == [b"?"] * 16 + [None] * 84
    assert {m.note for m in found} == {None, "unreadable: it takes too much work"}


def test_steps_that_make_a_lot_of_nothing():
    """One can make a lot of little, and the next one nothing of that."""
    nothing = b"\0\0\0\xff\xff" * 2_000_000                             # empty blocks of Deflate
    block = pack(LZMA2, nothing)
    about = b"\2" + block.about[1:] + coder(DEFLATE) + b"\1\0"
    blocks = [Packed((TEXT,), block.streams, about, (len(nothing), len(TEXT)))] * 300
    notes = [m.note for m in members(seven([("a", TEXT)] * 300, blocks), max_work_bytes=51_000_000)]
    assert notes == ["unreadable: the end of its data is missing"] * 10 + ["unreadable: it takes too much work"] * 290


def test_what_would_take_too_much_memory(monkeypatch):
    """libarchive gets what it unpacks as a whole. That may come out of another step, which can make a lot of little."""
    lots = pack(LZMA2, bytes(300_000))
    about = b"\2" + lots.about[1:] + WORDS_ALONE.about[1:] + b"\1\0"
    data = seven([("a", TEXT), ("b", TEXT)], [Packed((TEXT,), lots.streams, about, (300_000, len(TEXT))), (COPY, 1)])
    asked = []
    monkeypatch.setattr(sevenzip, "AT_ONCE", 299_999)
    monkeypatch.setattr(sevenzip, "_ppmd", lambda *a: asked.append(a) or iter([]))
    assert said(data) == [("a", None, "unreadable: it takes too much memory"), ("b", TEXT, "")] and asked == []
    monkeypatch.setattr(sevenzip, "AT_ONCE", 300_000)
    said(data)
    assert {len(packed) for _, _, packed, *_ in asked} == {300_000}


def test_damaged_blocks_are_not_unpacked_byte_by_byte_without_end():
    block = pack(LZMA2, bytes(60_000))
    block = block._replace(streams=(block.streams[0][:-5] + b"\7" * 5,), sizes=(70_000,))
    data = seven([(str(i), b"?") for i in range(2000)], [block._replace(files=(b"?",))] * 2000)
    begin = time.perf_counter()
    found = members(data, max_work_bytes=200 << 20)
    assert len(found) == 2000 and all(m.data for m in found) and time.perf_counter() - begin < 10


@needs_libarchive
def test_how_often_damaged_words_are_unpacked_again():
    cut = WORDS_ALONE._replace(streams=(WORDS_ALONE.streams[0][:20],))
    found = members(seven([("a", WORDS)] * 9, [cut] * 9), max_work_bytes=100_000_000)
    assert [bool(m.data) for m in found[:2] + found[-2:]] == [True, True, False, False]


def test_a_large_file_with_a_damaged_end():
    """Only its end is unpacked slowly."""
    block = pack(LZMA2, bytes(50_000_000))
    data = seven([("a", b"?")], [block._replace(files=(b"?",), streams=(block.streams[0][:-9] + b"\7" * 9,))])
    begin = time.perf_counter()
    (_, out, note), = said(data)
    assert 49_000_000 < len(out) < 50_000_000 and note == only(len(out)) and time.perf_counter() - begin < 5


# ------------------------------------------------------------------ what is locked

def test_locked_files(engine, tmp_path):
    data = seven([("a", TEXT), ("b", MORE), ("c", TEXT)], [(AES, 2), (COPY, 1)])
    a, b, c = members(data)
    assert [(m.name, m.data, m.encrypted, m.note) for m in (a, b)] == [(n, None, True, "password-protected") for n in "ab"]
    assert (c.data, c.encrypted) == (TEXT, False)
    m, = members(seven(FILES, header_in=AES))
    assert m.encrypted and m.note == "password-protected, even the member names"
    (tmp_path / "a.7z").write_bytes(data)
    assert Scanner(engine).scan_file(tmp_path / "a.7z").verdict == "suspicious"


# ------------------------------------------------------------------ what files are marked as

MARKS = {"folder": FOLDER, "Unix folder": UNIX | 0o040755 << 16, "pipe": UNIX | 0o010644 << 16,
         "device": UNIX | 0o020644 << 16, "socket": UNIX | 0o140644 << 16, "nothing": UNIX | 0o644 << 16,
         "unknown": UNIX | 0o170644 << 16}


@pytest.mark.parametrize("mark", MARKS)
def test_a_file_that_is_marked_as_something_else(engine, tmp_path, mark):
    """7-Zip unpacks it as the file that it is. libarchive makes a folder or a device."""
    (tmp_path / "a.7z").write_bytes(seven([("d", None, FOLDER), ("a.txt", b"a"), ("eicar.com", EICAR, MARKS[mark]),
                                           ("e.txt", b"", MARKS[mark]), ("b.txt", b"b")]))
    rep = Scanner(engine).scan_file(tmp_path / "a.7z")
    assert rep.verdict == "malicious" and not rep.unscanned
    assert [c.path.split("!")[1] for c in rep.children] == ["a.txt", "eicar.com", "e.txt", "b.txt"]


def test_a_file_that_is_marked_as_a_link():
    """7-Zip makes a file of it if it has 4,096 bytes or more, and bsdtar a link, if there is a target."""
    files = [("a", b"/" * 4095), ("b", b"/" * 4096), ("c.exe", b"MZ" + bytes(9000)), ("d", bytes(9))]
    found = members(seven([(*file, UNIX | 0o120777 << 16) for file in files], [(LZMA, 4)]))
    assert [(m.name, m.data, m.note) for m in found] == [(*file, None) for file in files]
    assert [m.link and (m.link.target, m.link.file) for m in found] == [("/" * 4095, False), None, ("MZ", True), None]


# ------------------------------------------------------------------ without libarchive

def test_without_libarchive(monkeypatch):
    monkeypatch.setattr(libarchive, "_load", lambda: None)
    assert read(seven(FILES, [(BCJ2, 3)], header_in=LZMA)) == KEPT
    data = seven([("a", WORDS), ("b", MORE), ("c", WORDS)], [WORDS_ALONE, (COPY, 1), WORDS_ALONE])
    assert said(data) == [("a", None, ""), ("b", MORE, ""), ("c", None, ""),
                          ("", None, "7-Zip archive: 2 compressed member(s) not scanned (libarchive not found)")]
    header = b"\x17" + streams([WORDS_ALONE], parts=False)
    assert said(container(WORDS_ALONE.streams[0], header)) == unreadable("libarchive not found")
