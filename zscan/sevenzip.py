"""7-Zip files, read the way 7-Zip reads them.

ZScan goes through the header itself, and undoes each step in which a block of files was packed, mostly with Python's
decompressors. libarchive has to undo PPMd and Zstandard, and gets nothing but the packed data for it.

It isn't given the archive itself, as 7-Zip reads a lot that libarchive doesn't: parts of the header that it doesn't
know, or that are missing or kept elsewhere, and steps that it can't put together, or puts together in a wrong way. It
also makes a folder or a device of a file that is only marked as one. And of a damaged block, 7-Zip leaves on the disk
whatever it has unpacked.

The format is described in the file 7zFormat.txt of 7-Zip's source, https://www.7-zip.org/sdk.html.
"""
from __future__ import annotations

import array
import bz2
import itertools
import lzma
import re
import struct
import zlib
from typing import Callable, Iterable, Iterator, NamedTuple

from . import libarchive, links
from .archives import Budget, Member, Work, gib, too_large
from .zips import PARTLY, WRONG

MAGIC = b"7z\xbc\xaf\x27\x1c"
FAR = 8 << 20                   # 7-Zip looks so far for the start of an archive
AT_ONCE = 64 << 20              # so much is kept in memory as a whole: a header, or what libarchive has to unpack
MAX_FILES, MAX_BLOCKS = 1_000_000, 250_000
MAX_STEPS = 64                  # as in 7-Zip: how many a block can be packed in, and how many streams they take
PIECE = 1 << 14                 # so much is unpacked at a time
SLOWLY = 100                    # how much harder it is to unpack a byte at a time
PER_JUMP = 50                   # as many bytes are unpacked while a jump is put back in its place
PER_START = 1 << 12             # and while a step is set up
IN_HEADERS = 128 << 20          # the work for a header, in bytes unpacked: packed, a few KB hold a list of millions
PER_FIELD, PER_STEP = 10, 100   # as many are unpacked while a field is read, and while a step of a block is looked at

END, HEADER, PROPERTIES, MORE_STREAMS, STREAMS, FILES, PACKED, UNPACKED, PARTS, SIZES, SUMS, BLOCKS, UNPACKED_SIZES, \
    COUNTS, EMPTY, EMPTY_FILES = range(16)
NAMES, ATTRIBUTES, PACKED_HEADER = 0x11, 0x15, 0x17

# Ways to pack. For AES one needs a password. ZSTD is one of 7-Zip's offshoots, such as NanaZip.
COPY, DELTA, ARM64, LZMA, LZMA2, BZIP2, DEFLATE, PPMD, ZSTD, SWAP2, SWAP4, BCJ2, AES = (
    0, 3, 0x0A, 0x030101, 0x21, 0x040202, 0x040108, 0x030401, 0x04F71101, 0x020302, 0x020304, 0x0303011B, 0x06F10701)
PROGRAMS = {0x03030103: lzma.FILTER_X86, 0x03030205: lzma.FILTER_POWERPC, 0x03030401: lzma.FILTER_IA64,
            0x03030501: lzma.FILTER_ARM, 0x03030701: lzma.FILTER_ARMTHUMB, 0x03030805: lzma.FILTER_SPARC}
WITH_LIBARCHIVE = {PPMD: "7z", ZSTD: "zstd"}                    # and the kind of file libarchive has to know for it
HARDER = {BZIP2: 2, PPMD: 10}                                   # to unpack than the others
KNOWN = {COPY, DELTA, ARM64, LZMA, LZMA2, BZIP2, DEFLATE, PPMD, ZSTD, SWAP2, SWAP4, BCJ2, *PROGRAMS}
BITS = [[bool(byte & 0x80 >> i) for i in range(8)] for byte in range(256)]
JUMP = re.compile(rb"[\xe8\xe9]|(?<=\x0f)[\x80-\x8f]")          # a call, a jump, or one with a condition, for x86
ARM64_TARGET = re.compile(rb"[\x94-\x97\x90\xb0\xd0\xf0]")       # the highest byte of BL, and of ADRP

CUT_OFF = "the end of its data is missing"
BROKEN = (libarchive.ArchiveError, lzma.LZMAError, zlib.error, struct.error, ValueError, IndexError, OSError, EOFError,
          MemoryError)          # what comes of damaged data


class _Locked(Exception):
    """The header is encrypted."""


def spend(work: Work, n: int) -> None:
    if not work.spend(n):
        raise ValueError("it takes too much work")


class How(NamedTuple):
    """How a block is packed. For most blocks of an archive that is the same."""
    about: bytes                        # what the header says
    steps: list[tuple[int, bytes]]      # the ways to pack and their settings, in the header's order
    inputs: list[list[int | None]]      # what each step unpacks: what comes out of another step, or ~n for packed data
    last: int                           # the step that gives the contents
    takes: int                          # how many streams of packed data it has
    ways: set[int]
    wrong: str                          # why it can't be unpacked


class Block(NamedTuple):
    """What is packed as a whole: one file, or several in a solid archive."""
    how: How
    sizes: list[int]                    # of what comes out of each step
    packed: list[memoryview]

    @property
    def size(self) -> int:
        return self.sizes[self.how.last]

    def pieces(self, steps: Work, tries: Work) -> Iterator[bytes | memoryview]:
        """What comes out, a piece at a time. steps: the work that may be done on what goes from step to step, and on
        jumps. tries: the work that may be done once more because of damage."""
        def step(i: int) -> Iterator[bytes | memoryview]:
            (way, settings), left, wrong, last = self.how.steps[i], self.sizes[i], [], i == self.how.last

            def until_damage(pieces):                   # then this step can still give what it holds back
                try:
                    yield from pieces
                except BROKEN as e:
                    wrong.append(e)

            def inputs():
                return [until_damage(step(j)) if j >= 0 else iter(self.packed[~j:][:1]) for j in self.how.inputs[i]]
            try:
                spend(steps, 0 if last else PER_START)
                for piece in _undone(way, settings, left, inputs, steps, tries):
                    spend(steps, 0 if last else len(piece) * HARDER.get(way, 1))
                    yield piece[:left]
                    left -= len(piece)
                    if left <= 0:
                        return
            except BROKEN as e:
                wrong.append(e)
            if wrong:
                raise wrong[0]
        return step(self.how.last)


class File(NamedTuple):
    name: str
    attributes: int             # those of Windows. The upper half of them is the Unix mode, if there is one
    block: Block | None         # an empty file has none
    start: int                  # where its contents start in what comes out of the block
    size: int
    check: int | None           # their CRC-32


# ---------------------------------------------------------------- the header

class _Fields:
    """The fields of a header, one after another. work: what may be done to read it."""

    def __init__(self, data: bytes, work: Work):
        self.data, self.at, self.work = data, 0, work

    def take(self, n: int) -> bytes:
        spend(self.work, PER_FIELD + n // 8)
        self.at += n
        if self.at > len(self.data):
            raise ValueError("it is cut off")
        return self.data[self.at - n:self.at]

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        """The first byte says by its upper bits how many more there are, and its other bits are the highest ones."""
        first = self.byte()
        if first < 0x80:
            return first
        more = 8 - (first ^ 0xFF).bit_length()
        return int.from_bytes(self.take(more), "little") + ((first & (0x7F >> more)) << 8 * more)

    def count(self, most: int = MAX_FILES) -> int:
        """How many things are listed."""
        if (n := self.number()) > most:
            raise ValueError("it lists too many files")
        return n

    def bits(self, n: int) -> list[bool]:
        spend(self.work, n)
        return list(itertools.chain.from_iterable(map(BITS.__getitem__, self.take((n + 7) // 8))))[:n]

    def given(self, n: int) -> list[bool]:
        """Which of so many things have a value here."""
        return [True] * n if self.byte() else self.bits(n)

    def values(self, there: list[bool]) -> list[int | None]:
        spend(self.work, len(there))
        values = iter(struct.unpack(f"<{sum(there)}I", self.take(4 * sum(there))))
        return [next(values) if known else None for known in there]

    def to(self, *kinds: int) -> int:
        """Goes on to one of these kinds, and passes over what 7-Zip doesn't know either."""
        while (kind := self.number()) not in kinds:
            if kind == END:
                raise ValueError("a part of it is missing")
            self.take(self.number())
        return kind

    def apart(self, extra: list[bytes]) -> _Fields:
        """Where the next fields are: here, or in a block of their own."""
        if not self.byte():
            return self
        if (n := self.number()) >= len(extra):
            raise ValueError("a part of it is missing")
        return _Fields(extra[n], self.work)


def _start(data: bytes) -> int:
    """Where the archive starts. If the checksum of its first fields is wrong, 7-Zip looks for the next start."""
    at = 0
    while at >= 0:
        if zlib.crc32(data[at + 12:at + 32]) == int.from_bytes(data[at + 8:at + 12], "little"):
            return at
        at = data.find(MAGIC, at + 1, FAR)
    return 0


def files(data: bytes, most: int = MAX_FILES) -> tuple[int, list[File]]:
    """How many files are in an archive, not counting folders, and the first ones. A ValueError says why its header
    can't be read."""
    if not any(data[8:32]):                             # the start is wiped: 7-Zip looks for the header at the end
        header = data[32:][-512:]
        header = header[max(header.rfind(b"\x01\x04"), header.rfind(b"\x17\x06"), 0):]
    else:
        data = data[_start(data):]
        offset, size = struct.unpack_from("<QQ", data, 12)
        header = data[32 + offset:32 + offset + size]
        if len(header) < size:
            raise ValueError("the end of the archive is missing")
        if not size:
            return 0, []
    f, view = _Fields(header, Work(IN_HEADERS)), memoryview(data)
    if (kind := f.number()) == PACKED_HEADER:
        contents = _contents(f, view)
        if not contents:
            return 0, []
        f = _Fields(contents[0], f.work)
        kind = f.number() if len(contents) == 1 else END
    if kind != HEADER:
        raise ValueError("it makes no sense")
    kind, extra, n, parts = f.number(), [], 0, iter(())
    if kind == PROPERTIES:
        while f.number() != END:
            f.take(f.number())
        kind = f.number()
    if kind == MORE_STREAMS:
        extra = _contents(f, view)
        kind = f.number()
    if kind == STREAMS:
        _, n, parts = _streams(f, view, extra)
        kind = f.number()
    if kind == FILES:
        return _list(f, extra, n, parts, most)
    if kind != END or n:
        raise ValueError("it makes no sense")
    return 0, []


def _contents(f: _Fields, data: memoryview) -> list[bytes]:
    """What comes out of some blocks that belong to the header."""
    out, size = [], 0
    for block in _streams(f, data, [])[0]:
        if AES in block.how.ways:
            raise _Locked
        size += block.size
        if size > AT_ONCE:
            raise ValueError(f"it has more than {AT_ONCE >> 20} MiB")
        spend(f.work, block.size)
        unpacking = _Unpacking(block, Work(block.size), f.work, Work(0))
        out.append(unpacking.read(0, block.size))
        if len(out[-1]) < block.size:
            raise ValueError(unpacking.error)
    return out


def _streams(f: _Fields, data: memoryview, extra: list[bytes]) -> tuple[list[Block], int, Iterator[tuple]]:
    """The blocks, how many files are in them, and for each file its block, where it starts in there, its size and its
    checksum."""
    packed: list[memoryview] = []
    blocks: list[Block] = []
    sums: list[int | None] = []
    kind = f.number()
    if kind == PACKED:
        at, n = 32 + f.number(), f.count(MAX_BLOCKS)
        f.to(SIZES)
        for _ in range(n):
            size = f.number()
            packed.append(data[at:at + size])
            at += size
        while f.to(SUMS, END) != END:
            f.values(f.given(n))
        kind = f.number()
    if kind == UNPACKED:
        f.to(BLOCKS)
        n, there = f.count(MAX_BLOCKS), f.apart(extra)
        hows: list[How] = []
        for _ in range(n):
            if hows and there.data.startswith(hows[-1].about, there.at):
                hows.append(hows[-1])
                there.at += len(hows[-1].about)
            else:
                hows.append(_how(there))
        f.to(UNPACKED_SIZES)
        streams = iter(packed)
        blocks = [Block(how, [f.number() for _ in how.steps], list(itertools.islice(streams, how.takes)))
                  for how in hows]
        sums = [None] * n
        while f.to(SUMS, END) != END:
            sums = f.values(f.given(n))
        kind = f.number()
    counts: list[int] = [1] * len(blocks)
    sizes: list[list[int]] = [[] for _ in blocks]
    missing: list[bool] = [False] * len(blocks)         # the checksums of the files, which are here then
    found: Iterator[int | None] = iter(())
    if kind == PARTS:
        while (kind := f.to(COUNTS, SIZES, SUMS, END)) == COUNTS:
            counts = [f.count() for _ in blocks]
        if sum(counts) > MAX_FILES:
            raise ValueError("it lists too many files")
        if kind == SIZES:
            sizes = [[f.number() for _ in range(n - 1)] for n in counts]
            kind = f.to(SUMS, END)
        missing = [n != 1 or known is None for n, known in zip(counts, sums)]
        without = sum(n for n, left in zip(counts, missing) if left)
        while kind != END:
            found = iter(f.values(f.given(without)))
            kind = f.to(SUMS, END)
        kind = f.number()
    if kind != END:
        raise ValueError("it makes no sense")

    def parts():
        for block, n, some, known, left in zip(blocks, counts, sizes, sums, missing):
            some, at = [*some, block.size - sum(some)][:n], 0
            if len(some) < n or n and some[-1] < 0:
                raise ValueError("the sizes in it make no sense")
            for size in some:
                yield block, at, size, next(found, None) if left else known
                at += size
    return blocks, sum(counts), parts()


def _how(f: _Fields) -> How:
    start, steps, counts = f.at, [], []                 # how many streams each step takes
    if not 0 < (n := f.number()) <= MAX_STEPS:
        raise ValueError("a block in it is packed in too many steps, or none")
    spend(f.work, n * PER_STEP)
    for _ in range(n):
        flags = f.byte()
        way = int.from_bytes(f.take(flags & 0x0F), "big")
        counts.append(f.number() if flags & 0x10 else 1)
        if sum(counts) > MAX_STEPS or flags & 0x10 and f.number() != 1:
            raise ValueError("a block in it is packed in too many steps")
        steps.append((way, f.take(f.number()) if flags & 0x20 else b""))
    bonds: dict[int, int] = {}                          # which step gives what a stream takes
    for _ in range(n - 1):
        to = f.number()
        bonds[to] = f.number()
    takes = sum(counts) - (n - 1)                       # how many streams are packed data
    left = [f.number() for _ in range(takes)] if takes > 1 else [i for i in range(sum(counts)) if i not in bonds][:1]
    sources, streams = {**{stream: ~i for i, stream in enumerate(left)}, **bonds}, iter(range(sum(counts)))
    inputs = [[sources.get(next(streams)) for _ in range(count)] for count in counts]
    last = next((i for i in range(n) if i not in bonds.values()), 0)
    used, to_do = [], [last]                            # each step has to give something to the next one
    while to_do and len(used) < n:
        used.append(to_do.pop())
        to_do += [i for i in inputs[used[-1]] if i is not None and 0 <= i < n]
    ways, wrong = {way for way, _ in steps}, ""
    if len(set(used)) < n or any(None in given or len(given) != (4 if way == BCJ2 else 1)
                                 for (way, _), given in zip(steps, inputs)):
        wrong = "the steps to unpack it don't fit together"
    elif ways - KNOWN:
        wrong = f"it is packed in a way that ZScan doesn't know ({min(ways - KNOWN):02X})"
    return How(f.data[start:f.at], steps, inputs, last, max(takes, 0), ways, wrong)


def _list(f: _Fields, extra: list[bytes], full: int, parts: Iterator[tuple], most: int) -> tuple[int, list[File]]:
    """All files or the first ones. full: how many have contents, and parts: where these are."""
    n, without = f.count(), 0                           # and how many of them have no contents
    names, attributes, empty, are_files = [""] * n, [None] * n, [False] * n, []
    while (kind := f.number()) != END:
        body = _Fields(f.take(f.number()), f.work)
        if kind == EMPTY:
            empty, are_files = body.bits(n), []
            without = sum(empty)
        elif kind == EMPTY_FILES:
            are_files = body.bits(without)
        elif kind == NAMES:
            body = body.apart(extra)
            names = body.take(len(body.data) - body.at).decode("utf-16-le", "replace").split("\0", n)[:n]
        elif kind == ATTRIBUTES:
            there = body.given(n)
            attributes = body.apart(extra).values(there)
    if len(names) < n or full != n - without:
        raise ValueError("the numbers of files in it differ")
    n, are_files = full + sum(are_files), iter(are_files)           # the others are folders
    listed = (File(name, marks or 0, *(next(parts) if not none else (None, 0, 0, None)))
              for name, marks, none in zip(names, attributes, empty) if not none or next(are_files, False))
    return n, list(itertools.islice(listed, most))


# ---------------------------------------------------------------- the contents

class _Inflate:
    """Undoes Deflate, and works as the decompressors of the lzma and bz2 modules do."""

    def __init__(self):
        self._unpack, self.eof, self.needs_input = zlib.decompressobj(-15), False, True

    def decompress(self, data: bytes, most: int) -> bytes:
        out = self._unpack.decompress(self._unpack.unconsumed_tail + data, most)
        self.eof, self.needs_input = self._unpack.eof, len(out) < most
        return out


def _undone(way: int, settings: bytes, size: int, inputs: Callable[[], list[Iterator[bytes]]], steps: Work, tries: Work
            ) -> Iterator[bytes]:
    """What comes out of a step, a piece at a time. The size is all that is needed of it."""
    def first() -> Iterator[bytes]:
        return inputs()[0]
    if way == COPY:
        return first()
    if way == BCJ2:
        return _with_jumps(*inputs(), steps)
    if way == PPMD:
        return _ppmd(settings, size, _whole(first()), tries)
    if way == ZSTD:
        return _with_libarchive(_whole(first()), "zstd")
    if way in (SWAP2, SWAP4):
        return _swapped(first(), "H" if way == SWAP2 else "I")
    if way == ARM64:
        return _for_arm64(first(), *struct.unpack("<I", settings or bytes(4)), steps)
    if way in (BZIP2, DEFLATE):
        return _unpacked(bz2.BZ2Decompressor if way == BZIP2 else _Inflate, first, tries)
    # Python has the filters only along with LZMA2, which can also hold what isn't packed at all.
    pieces, filters = lambda: _as_lzma2(first()), [{"id": lzma.FILTER_LZMA2, "dict_size": 4096}]
    if way in (LZMA, LZMA2):
        pieces, settings_of = first, filters[0]
        if way == LZMA:
            bits, window = struct.unpack("<BI", settings)
            settings_of.update(id=lzma.FILTER_LZMA1, lc=bits % 9, lp=bits // 9 % 5, pb=bits // 45)
        else:
            n, = settings
            window = (2 | n & 1) << n // 2 + 11
        settings_of["dict_size"] = min(max(window, 4096), max(size, 4096), 0xFFFFFFFF)
    elif way == DELTA:
        filters.insert(0, {"id": lzma.FILTER_DELTA, "dist": settings[0] + 1})
    else:
        filters.insert(0, {"id": PROGRAMS[way]})
    return _unpacked(lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters), pieces, tries)


def _unpacked(start: Callable, pieces: Callable[[], Iterable[bytes]], tries: Work) -> Iterator[bytes]:
    """What comes out of one of Python's decompressors. What it gives along with an error is lost. So go there once more
    then, and from there on a byte at a time."""
    done = fed = 0                                      # what came out of it, and what went in before the error
    for again in False, True:
        unpack, at, slowly, fed = start(), 0, fed if again else 1 << 62, 0
        try:
            for piece in pieces():
                piece = memoryview(piece)
                while piece:
                    part = piece[:max(1, min(PIECE, slowly - fed))]
                    more = part
                    while True:
                        out = unpack.decompress(more, min(PIECE, done - at) or 1 if again else PIECE)
                        if out and at == done:
                            yield out
                            done += len(out)
                        at += len(out)
                        if unpack.eof:
                            return
                        if unpack.needs_input:
                            break
                        more = b""
                    fed, piece = fed + len(part), piece[len(part):]
            return
        except BROKEN:
            if again or not tries.spend(done + fed + PIECE * SLOWLY):
                raise


def _as_lzma2(pieces: Iterable[bytes]) -> Iterator[bytes]:
    """Data that aren't compressed, in the form of LZMA2: parts of up to 64 KiB, each with a mark and its size."""
    for piece in pieces:
        for at in range(0, len(piece), PIECE):
            part = piece[at:at + PIECE]
            yield b"\1" + struct.pack(">H", len(part) - 1) + part
    yield b"\0"


def _swapped(pieces: Iterable[bytes], unit: str) -> Iterator[bytes]:
    left, size = b"", struct.calcsize(unit)
    for piece in pieces:
        piece = left + piece
        whole = len(piece) - len(piece) % size
        values, left = array.array(unit, piece[:whole]), piece[whole:]
        values.byteswap()
        yield values.tobytes()
    yield left


class _Bytes:
    """A stream that is read a few bytes at a time."""

    def __init__(self, pieces: Iterator[bytes]):
        self._pieces, self._piece, self._at = pieces, b"", 0

    def take(self, n: int) -> bytes:
        while self._at + n > len(self._piece):
            more = next(self._pieces, None)
            if more is None:
                raise ValueError(CUT_OFF)
            self._piece, self._at = self._piece[self._at:] + bytes(more), 0
        self._at += n
        return self._piece[self._at - n:self._at]


def _with_jumps(program: Iterator[bytes], calls: Iterator[bytes], jumps: Iterator[bytes], marks: Iterator[bytes],
                work: Work) -> Iterator[bytes]:
    """Undoes BCJ2. The targets of calls and of other jumps are apart from the program, as places in it: that way the
    same one always looks the same. The marks say for which jumps, with a bit for each, packed as in LZMA by how likely
    it is."""
    call, jump, mark = _Bytes(calls).take, _Bytes(jumps).take, _Bytes(marks).take
    chances = [1024] * 258                              # of no target: for a call by the byte in front, and other jumps
    span, code, done, last = 0xFFFFFFFF, int.from_bytes(mark(5)[1:], "big"), 0, 0
    for piece in program:
        piece, at, out, found = bytes(piece), 0, [], 0
        try:
            while at < len(piece):
                if span < 1 << 24:
                    span, code = span << 8, code << 8 | mark(1)[0]
                if last == 0x0F and piece[at] & 0xF0 == 0x80:
                    end = at + 1
                elif there := JUMP.search(piece, at):
                    end = there.end()
                else:
                    break
                kind, before = piece[end - 1], piece[end - 2] if end - at > 1 else last
                out.append(piece[at:end])
                done, at, last, found = done + end - at, end, kind, found + 1
                which = before if kind == 0xE8 else 256 if kind == 0xE9 else 257
                chance = chances[which]
                bound = (span >> 11) * chance
                if code < bound:
                    span, chances[which] = bound, chance + (2048 - chance >> 5)
                    continue
                span, code, chances[which] = span - bound, code - bound, chance - (chance >> 5)
                target = int.from_bytes(call(4) if kind == 0xE8 else jump(4), "big")
                done += 4
                out.append((target - done & 0xFFFFFFFF).to_bytes(4, "little"))
                last = out[-1][3]
            if at < len(piece):
                out.append(piece[at:])
                done, last = done + len(piece) - at, piece[-1]
            if not work.spend(found * PER_JUMP):
                raise ValueError("it has too many jumps")
        except BROKEN:
            yield b"".join(out)
            raise
        yield b"".join(out)


def _for_arm64(pieces: Iterable[bytes], at: int, work: Work) -> Iterator[bytes]:
    """Undoes the filter for programs for ARM64: the targets of calls, and the pages of memory that the program looks
    up, are places in it, and not how far away they are. at: where the program starts."""
    left = b""
    for piece in pieces:
        piece = left + piece
        whole = len(piece) & ~3
        piece, left = piece[:whole], piece[whole:]
        words, found = list(struct.unpack(f"<{whole >> 2}I", piece)), 0
        for found, there in enumerate(ARM64_TARGET.finditer(piece[3::4]), 1):
            i = there.start()
            value, here = words[i], at + 4 * i
            if value >> 26 == 0x25:
                words[i] = 0x25 << 26 | value - (here >> 2) & 0x3FFFFFF
                continue
            page = value >> 3 & 0x1FFFFC | value >> 29 & 3
            if not page + 0x20000 & 0x1C0000:           # else it is too far away: the filter has left it as it was
                page = (page - (here >> 12) + 0x20000 & 0x3FFFF) - 0x20000
                words[i] = value & 0x9000001F | (page & 0x1FFFFC) << 3 | (page & 3) << 29
        at += whole
        yield struct.pack(f"<{whole >> 2}I", *words) if found else piece
        if not work.spend(found * PER_JUMP):
            raise ValueError("it has too many jumps")
    yield left


def _whole(pieces: Iterable[bytes]) -> bytes:
    out, left = [], AT_ONCE
    for piece in pieces:
        out.append(piece)
        left -= len(piece)
        if left < 0:
            raise ValueError("it takes too much memory")
    return b"".join(out)


def _ppmd(settings: bytes, size: int, packed: bytes, tries: Work) -> Iterator[bytes]:
    """Undoes PPMd. Of the last 64 KiB before the damage libarchive gives nothing. So it is asked for less then."""
    done, found = 0, b""
    try:
        for piece in _alone(settings, size, packed):
            yield piece
            done += len(piece)
    except libarchive.ArchiveError:
        def works(size: int, used: int) -> bool:
            nonlocal found
            if not tries.spend((done + (1 << 16)) * HARDER[PPMD]):
                return False
            try:
                found = b"".join(_alone(settings, size, packed[:used]))[done:]
            except libarchive.ArchiveError:
                return False
            return True
        # It goes on unpacking behind what it is asked for. So first leave out the packed data behind the damage. If
        # they end at certain places it gives nothing at all.
        used = len(packed)
        if not works(1, used):
            used = _most(lambda n: works(1, n), 0, used)
        _most(lambda n: works(n, used), done, min(done + (1 << 16), size) + 1)
        yield found
        raise


def _most(works: Callable[[int], bool], least: int, most: int) -> int:
    """The highest number below `most` that works, if nearly all lower ones do."""
    failed = [most]
    while True:
        while (most := min(n for n in failed if n > least)) - least > 1:
            half = (least + most) // 2
            if works(half):
                least = half
            else:
                failed.append(half)
        # The next one doesn't work, but that can be one of the few.
        more = next((n for n in range(least + 2, min(least + 5, max(failed))) if n not in failed and works(n)), None)
        if more is None:
            return least
        least = more


def _alone(settings: bytes, size: int, packed: bytes) -> Iterator[bytes]:
    """What libarchive makes of an archive with only one file, which is packed with PPMd."""
    header = bytes((HEADER, STREAMS, PACKED, 0, 1, SIZES)) + _number(len(packed)) + bytes((END, UNPACKED, BLOCKS, 1, 0))
    header += b"\1\x23" + PPMD.to_bytes(3, "big") + _number(len(settings)) + settings
    header += bytes((UNPACKED_SIZES,)) + _number(size)
    header += bytes((END, PARTS, END, END, FILES, 1, NAMES, 5)) + b"\0a\0\0\0" + bytes((END, END))
    start = struct.pack("<QQI", len(packed), len(header), zlib.crc32(header))
    data = b"".join((MAGIC, b"\0\4", struct.pack("<I", zlib.crc32(start)), start, packed, header))
    return _with_libarchive(data, "7z")


def _with_libarchive(data: bytes, kind: str) -> Iterator[bytes]:
    with libarchive.Reader(data, kind) as reader:
        for entry in reader.entries():
            yield from entry.pieces()


def _number(n: int) -> bytes:
    return bytes((n,)) if n < 0x80 else b"\xff" + n.to_bytes(8, "little")


class _Unpacking:
    """What comes out of a block, from its beginning on."""

    def __init__(self, block: Block, work: Work, steps: Work, tries: Work):
        self.block, self.work, self.at, self.error = block, work, 0, block.how.wrong
        self._pieces, self._left = block.pieces(steps, tries), memoryview(b"")

    def read(self, start: int, size: int) -> bytes | None:
        """So many bytes from there on, or as many as there are: `error` then says why. None: that would take too much
        work. It only goes forward."""
        if not (self.error or self.block.how.ways == {COPY} or self.work.spend(start + size - self.at)):
            return None
        for _ in self._next(start - self.at):
            pass
        return b"".join(self._next(size))

    def _next(self, n: int) -> Iterator[memoryview]:
        while n > 0 and not self.error:
            if not self._left:
                try:
                    self._left = memoryview(next(self._pieces))
                except StopIteration:
                    self.error = CUT_OFF
                except BROKEN as e:
                    self.error = str(e) or type(e).__name__
                continue
            piece, self._left = self._left[:n], self._left[n:]
            self.at += len(piece)
            n -= len(piece)
            yield piece


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    lim, lacking = budget.limits, {way for way, kind in WITH_LIBARCHIVE.items() if not libarchive.available(kind)}
    try:
        n, found = files(data, lim.max_members)
    except _Locked:
        yield Member("", encrypted=True, note="password-protected, even the member names")
        return
    except BROKEN as e:
        yield Member("", note=f"7-Zip archive: its header can't be read: {e}")
        return
    if n > len(found):
        yield Member("", note=f"only the first {len(found)} of {n} members scanned")
    # tries: for files that are larger than the limits allow, going by a size that may be wrong, and for damaged ones.
    work, steps, tries = Work(lim.max_work_bytes), Work(lim.max_work_bytes * 2), Work(lim.max_work_bytes // 4)
    unpacking, total, waiting = None, 0, 0
    for file in found:
        member, block, size = Member(file.name), file.block, file.size
        cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
        if block is None:
            member.data = b""
        elif AES in block.how.ways:
            member.encrypted, member.note = True, "password-protected"
        elif block.how.ways & lacking:
            waiting += 1
        elif size > cap and not (block.how.ways == {COPY} or tries.spend(cap)):
            too_large(member, size, len(data), budget)
        else:
            if unpacking is None or unpacking.block is not block:
                unpacking = _Unpacking(block, work, steps, tries)
            body = unpacking.read(file.start, min(size, cap + 1))
            if body is None:
                most = f"more than {lim.max_work_bytes >> 20} MiB"
                member.note = f"solid archive: reading on would mean unpacking {most}" if file.start else \
                    f"not read: {most} would have to be unpacked"
            elif len(body) > cap:
                too_large(member, size, len(data), budget)
            elif not body and size:
                member.note = f"unreadable: {unpacking.error}"
            else:
                budget.take(len(body))
                member.data, size = body, len(body)
                if len(body) < file.size:
                    member.damage = f"{PARTLY} its first {len(body):,} bytes could be read"
                elif file.check is not None and zlib.crc32(body) != file.check:
                    member.damage = WRONG
        total += size
        member.link = links.made(file.name, file.attributes, member.data, not file.attributes & 0x8000)
        yield member
    if waiting:
        yield Member("", note=f"7-Zip archive: {waiting} compressed member(s) not scanned "
                             f"({libarchive.why_not()})")
    if total >= lim.bomb_bytes and total / len(data) > lim.max_ratio:
        yield Member("", bomb=3, note=f"the whole archive expands to {gib(total)} ({total // len(data)}:1); only "
                                      "what fits the limits is read")
