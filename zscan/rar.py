"""RAR archives, read in memory the way WinRAR reads them.

ZScan goes through the headers itself. Files that are only stored are taken straight from the archive.
Compressed ones are unpacked by libarchive, from a small plain archive made for them: given the real
one, it gives up at the first thing it doesn't know, where WinRAR just reads on.

Three things about a RAR archive can't be seen in WinRAR:

- It can hold NTFS streams of its files. WinRAR doesn't list them, but writes them when it unpacks the
  file, and before version 7.13 it followed the "..\\" steps in their names. Attackers put shortcuts
  into the Startup folder that way, behind a harmless document (CVE-2025-8088).
- A RAR 5 archive can hold copies of its headers at the end, to open faster. WinRAR goes by those
  copies and other programs by the headers, so an archive can show each of them other files.
- A folder has no data in the archives that RAR makes. If one has some, WinRAR passes over them when it
  lists the files, but when it unpacks them, it goes on in there. No program shows the files it finds.

RARLAB describes RAR 5 in https://www.rarlab.com/technote.htm.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, field
from heapq import heappop, heappush
from itertools import count
from typing import Iterator, NamedTuple

from . import analysis, libarchive, links
from .archives import Budget, Member, Work, gib, too_large
from .names import short
from .zips import PARTLY, WRONG

FIVE, OLD = b"Rar!\x1a\x07\x01\0", b"Rar!\x1a\x07\0"        # how RAR 5 and RAR 1.5 to 4 archives start
MAX_LEAD = 4 << 20              # where an archive behind something else may start; WinRAR looks at 2 MiB
MAX_TRIES = 16                  # signatures looked at to find it
MAX_COPY = 2 << 20              # the longest copy of a header that WinRAR takes
WORK = 128 << 20                # bytes of headers gone through, where every header counts as 1,000 more
HUGE = 1 << 40                  # a size that makes libarchive read on to the end of a file's data
MAX_WINDOW = 9                  # the largest dictionary that libarchive takes: 64 MiB (see File.window)

# The kinds of blocks in RAR 5 and in RAR 1.5 to 4. Those that both have get RAR 5's numbers here.
MAIN, FILE, SERVICE, LOCKED, END = range(1, 6)
MAIN3, FILE3, COMMENT3, AUTHOR3, SERVICE2, REPAIR3, SIGNED3, SERVICE3, END3 = range(0x73, 0x7C)
_KINDS3 = {MAIN3: MAIN, FILE3: FILE, SERVICE2: SERVICE, SERVICE3: SERVICE, END3: END}
_AS3 = {MAIN: MAIN3, FILE: FILE3, SERVICE: SERVICE3, END: END3}     # WinRAR takes these in old archives, too

_LETTER = re.compile(rb"[\xC0-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF7][\x80-\xBF]{3}|[\0-\x7F]")

HIDES = "RAR structure that keeps some scanners out"
ODD = "Damaged or unusual RAR structure"
SWAPPED = "RAR archive that shows other files in WinRAR than in other programs"
UNLISTED = "RAR archive that unpacks files it doesn't list"

# Why reading an archive stops before its end, and why a file can't be read.
_CUT = "the end of the archive is missing"
_DAMAGED = "a header makes no sense: the rest of the archive is not read"
_MANY = "too many headers: the rest is not read"
_BEGINS = "begins in an earlier part of a multi-part archive, not read"
_GOES_ON = "continues in another part of a multi-part archive, not read"
_OLDER = "packed by RAR 2 or older, which can't be read yet"
_NEWER = "packed in a way that can't be read yet"
_ORPHAN = "can't be unpacked without the file in front of it (a solid archive)"
_SOLID3 = "a solid archive of RAR 4 or older, which libarchive unpacks only the first file of"


@dataclass
class File:
    """A file or link in an archive, an NTFS stream, or other data about a file."""
    at: int                     # where its header is
    name: str                   # that of a stream starts with its file's: "cv.pdf:notes"
    size: int | None            # of its contents; None: the header doesn't say
    check: int | bytes | None   # a CRC-32 or a BLAKE2sp hash of them
    packed: memoryview          # its contents as the archive has them
    stored: bool = True         # they are not compressed
    window: int = 0             # the dictionary they need: 128 KiB, doubled this many times
    solid: bool = False         # they build on those of the file before it
    locked: bool = False
    barred: bool = False        # locked in a way that WinRAR doesn't know. It then takes the data as they are
    folder: bool = False
    older: bool = field(default=False, compare=False)       # an older version, which WinRAR only unpacks if asked for
    link: bool = False          # it only leads to another file
    links: tuple[links.Link, ...] = ()      # what it is then: by the first target its header has, and by the last one
    stream: str = ""            # ":notes"
    why: str = ""               # why it can't be read
    sound: bool = field(default=True, compare=False)        # its header's checksum is right
    hidden: bool = field(default=False, compare=False)                      # WinRAR unpacks it from a folder's data
    run: _Run | None = field(default=None, compare=False, repr=False)       # compressed: how to unpack it,
    nth: int = field(default=0, compare=False)                              # its place there,
    after: int = field(default=0, compare=False)                            # and a number for the files before it

    def right(self, body: bytes) -> bool:
        if self.check is None:
            return self.size in (None, len(body))
        return (zlib.crc32(body) if isinstance(self.check, int) else _blake2(body)) == self.check

    def damage(self, body: bytes) -> str:
        """What is wrong with its contents, or ""."""
        right = self.right(body)
        if right and self.size in (None, len(body)):
            return ""
        whole = right or not body or len(body) >= (self.size or 0)
        return WRONG if whole else f"{PARTLY} its first {len(body):,} bytes could be read"


def _blake2(body: bytes) -> bytes:
    """The BLAKE2sp hash of these bytes: eight BLAKE2s hashes, each over every eighth block of 64 bytes, and one
    over those."""
    tree, parts = {"fanout": 8, "depth": 2, "inner_size": 32}, []
    for n in range(8):
        blocks = map(slice, range(64 * n, len(body), 512), range(64 * n + 64, len(body) + 512, 512))
        part = hashlib.blake2s(b"".join(map(body.__getitem__, blocks)), node_offset=n, last_node=n == 7, **tree)
        parts.append(part.digest())
    return hashlib.blake2s(b"".join(parts), node_depth=1, last_node=True, **tree).digest()


class _Fields:
    """The fields of a header, one after another. What is missing at its end counts as 0, as in WinRAR."""

    def __init__(self, raw: bytes, at: int):
        self.raw, self.at = raw, at

    def take(self, n: int) -> bytes:
        out = self.raw[self.at:self.at + n]
        self.at += len(out)
        return out

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little") if self.at + n <= len(self.raw) else 0

    def number(self) -> int:
        """One of RAR 5's numbers: 7 bits in a byte, the lowest first."""
        n = 0
        for shift in range(0, 70, 7):
            if self.at >= len(self.raw):
                break
            byte = self.raw[self.at]
            self.at += 1
            n |= (byte & 0x7F) << shift
            if byte < 0x80:
                return n & (1 << 64) - 1
        return 0


class _Block(NamedTuple):
    at: int
    head: bytes
    kind: int                   # 0: none that RAR makes
    flags: int
    size: int                   # of the data that follows the header
    fields: _Fields             # what the header has after that
    records: int                # RAR 5: where the records at the header's end start
    sound: bool                 # its checksum is right
    odd: bool                   # other programs don't know its kind, because of how that is written

    @property
    def end(self) -> int:
        return self.at + len(self.head) + self.size


# ---------------------------------------------------------------- the headers

class _Walk:
    """Goes through the headers of the archive that starts at this place in a file. WinRAR takes their copies where
    there are any: behind the first main header those in the list at the place `begin` (0: none), and behind another
    one those in its own list. None: only the headers count. When WinRAR unpacks an archive (unpacking), it goes into
    the data of folders."""

    def __init__(self, data: memoryview, at: int, work: Work, begin: int | None = None, unpacking: bool = False):
        self.data, self.work, self.begin, self.unpacking = data, work, begin, unpacking
        self.five = data[at:at + len(FIVE)] == FIVE
        self.start = at + len(FIVE if self.five else OLD)
        self.files: list[File] = []
        self.solid = False              # it says that its files build on each other
        self.locked = False             # the headers are encrypted
        self.begun = False              # it has a main header, and that is right
        self.stopped = ""               # why the rest of the archive isn't read
        self.damaged = False            # a header's checksum is wrong
        self.unknown = False            # it has a block of a kind that RAR doesn't make, nor say is new
        self.odd = ""                   # a file that other programs don't take for one
        self.filled = False             # a folder has data
        self.passes = False             # a solid file follows one that WinRAR passes over, and other programs don't
        self.lists: list[int] = []      # for every main header, where its list of copies is, or 0
        self._load(0)
        self.front = 0                  # the list that counts at the first file,
        self.comment: int | None = None         # and at the archive's comment, or at the end if there is none

    def read(self, at: int, n: int) -> memoryview:
        """Part of the archive. What is wholly in a copy of a header comes from there, in WinRAR also when
        it is a file's contents."""
        while (self._copy_at + len(self._copy)) % (1 << 64) <= at and (copy := next(self._copies, None)):
            self._copy_at, self._copy = copy
        if self._copy_at <= at and at + n <= self._copy_at + len(self._copy):
            return memoryview(self._copy)[at - self._copy_at:][:n]
        return self.data[at:at + n]

    def go(self) -> _Walk:
        """From block to block, up to the end of the archive or to where it can't be read on. WinRAR doesn't go into
        the data of every folder, and that may change with its version, so all ways count. Its own (0) comes first."""
        ways = [(self.start, 0, "", _Run(self.five))]       # block, way, the file in front, those that it builds on
        last, inside, first, others, files, ends = 0, 0, True, count(1), [], []
        while ways and not self.work.over:
            at, way, host, run = heappop(ways)
            if at == last:
                continue                                    # another way has led here, too
            last, self.stopped = at, ""
            b = self._block(at)
            f = b and self._entry(b, host)
            if not b or b.kind in (LOCKED, END):
                ends.append(self.stopped)
                continue
            if b.kind == FILE:
                host = f.name
            if f and f.folder:
                self.filled |= b.size > 0
                if self.unpacking and b.size:
                    enters = self.solid or not (f.older or f.why == _NEWER or f.why == _BEGINS and first)
                    if b.sound:
                        inside = max(inside, b.end)
                    into, past = (way, run), (next(others), _Run(self.five))
                    if not enters:
                        into, past = past, into
                    heappush(ways, (b.end - b.size, into[0], host, into[1]))
                    way, run = past
            elif f:
                f.hidden = at < inside and not (way or f.older or f.stream or f.why == _BEGINS)
                files.append((way, f))
                if f.stream or f.link:
                    _Run(self.five).add(f)                  # each on its own; no file builds on them
                elif not f.stored and (f.why or f.locked):
                    run.miss()                              # it can't be unpacked, but the next one may not need it
                elif not f.stored:
                    front = run if f.solid else _Run(self.five)
                    self.passes |= front.older
                    if self.unpacking and f.older and not self.solid and self.work.spend(50 * len(front.files)):
                        front = front.copy()                # WinRAR passes over it: nothing builds on it
                    else:
                        run = front
                    if f.packed:
                        front.add(f)
                if len(f.packed) < b.size:
                    ends.append(_CUT)
                    continue
            first &= b.kind != FILE
            if first:
                self.front = self._list
            heappush(ways, (b.end, way, host, run))
        self.files = [f for _, f in sorted(files, key=lambda pair: pair[0])]
        self.stopped = _MANY if self.work.over else min(ends, key=bool, default="")
        self.comment = self._list if self.comment is None else self.comment
        return self

    def _block(self, at: int) -> _Block | None:
        b = self._block5(at) if self.five else self._block3(at)
        return b if b and self.work.spend(1000 + len(b.head)) else None

    def _entry(self, b: _Block, host: str) -> File | None:
        """The file, link, folder or stream that a block is about."""
        self.begun |= b.sound and b.kind in (MAIN, LOCKED)
        self.damaged |= not b.sound
        self.locked |= b.kind == LOCKED
        skip = b.flags & (4 if self.five else 0x4000)           # "skip this if you don't know what it is"
        self.unknown |= b.sound and (b.odd and b.kind != FILE or not b.kind and not skip)
        if b.kind == MAIN:
            self._main(b)
        if b.kind not in (FILE, SERVICE):
            return None
        f = self._file5(b) if self.five else self._file3(b)
        if b.kind == FILE:
            if b.odd and b.sound:
                self.odd = self.odd or f.name
            return f
        if f.name != "STM":
            if f.name == "CMT" and self.comment is None:
                self.comment = self._list
            return None                                         # a comment, access rights, ...
        f.stream = f.stream if f.stream.startswith(":") else f":{f.stream}"
        if f.stream.lower().endswith(":$data") and len(f.stream) > 7:
            f.stream = f.stream[:-6]                            # how Windows writes the kind of a stream
        f.name = host + f.stream
        return f

    def _stop(self, why: str) -> None:
        self.stopped = why

    # ------------------------------------------------------------ RAR 5

    def _block5(self, at: int) -> _Block | None:
        head = _framed(self.read, at)
        if not head:
            return self._stop(_CUT if head is None else _DAMAGED)
        c = _Fields(head, 4)
        _, number, flags = c.number(), c.number(), c.number()
        kind = number & 0xFFFFFFFF              # WinRAR keeps no more than that
        records = len(head) - (c.number() if flags & 1 else 0)
        if records <= 0:
            return self._stop(_DAMAGED)
        size = c.number() if flags & 2 else 0
        return _Block(at, head, kind if kind <= END else 0, flags, size, c, records, _sound(head), number != kind)

    def _records(self, b: _Block) -> Iterator[tuple[int, _Fields, int]]:
        """The records at the end of a header: (kind, fields, where it ends)."""
        at = b.records
        while b.fields.at <= at <= len(b.head) - 2 and self.work.spend(200):
            c = _Fields(b.head, at)
            size = c.number()
            at = c.at + size
            kind = c.number()
            if not c.at <= at <= len(b.head):
                return
            yield kind, c, at

    def _main(self, b: _Block) -> None:
        self.solid = bool(b.flags & 8)
        if not self.five:
            return
        self.solid = bool(b.fields.number() & 4)
        at = 0
        for kind, c, _ in self._records(b):
            if kind == 1 and c.number() & 1 and (offset := c.number()):
                at = (b.at + offset) % (1 << 64)
        self.lists.append(at)
        if self.begin is not None and (at := at if len(self.lists) > 1 else self.begin):
            self._load(at)

    def _load(self, at: int) -> None:
        self._list = at
        self._copies = self.copies(at) if at else iter(())
        self._copy_at, self._copy = 0, b""

    def _file5(self, b: _Block) -> File:
        c = b.fields
        about, size, _ = c.number(), c.number(), c.number()
        if about & 2:
            c.uint(4)                           # the time it was changed
        check = c.uint(4) if about & 4 else None
        folder = b.kind == FILE and bool(about & 1)
        info, _, length = c.number(), c.number(), c.number()
        version, window = info & 0x3F, info >> 10 & 0xF
        if version == 1:                        # RAR 7's, which may still pack the way RAR 5 does
            version, window = int(not info & 1 << 20), info >> 10 & 0x1F
        f = File(b.at, self._utf8(c.take(min(length, 0x10000))), None if about & 8 else size, check,
                 self.read(b.at + len(b.head), b.size), not info >> 7 & 7, window, bool(info & 0x40),
                 folder=folder, sound=b.sound)
        f.why = _BEGINS if b.flags & 8 else _GOES_ON if b.flags & 16 else _NEWER if version and not f.stored else ""
        for kind, c, end in self._records(b):
            if kind == 1:
                f.barred = c.number() & 0xFFFFFFFF > 0  # the version of the encryption
                f.locked = not f.barred
            elif kind == 2 and not c.number():
                f.check = c.take(32)
            elif kind == 4:
                c.number()
                f.older = c.number() & 0xFFFFFFFF > 0
            elif kind == 5:
                how, _, length = c.number() & 0xFFFFFFFF, c.number(), c.number()        # length: of the target's name
                long = length >= 0x10000                            # WinRAR passes over it, 7-Zip reads up to a NUL
                if length and not long:
                    f.link, f.folder = how > 0, folder and how in (0, 5)                # 5: a copy, not a link
                if length and 0 < how < 6 and b.kind == FILE and not (long and f.links):
                    target = self._utf8(c.take(length))             # WinRAR takes the last one, 7-Zip the first
                    target = target.replace("/", "\\") if how in (2, 3) else target
                    link = links.Link(f.name, target, how > 3, how == 5, long or bool(b.size))
                    f.links = *(first for first in f.links[:1] if first != link), link
            elif kind == 7:
                # RAR 5.21 and older wrote a size that is 1 too small; this is then the last record.
                f.stream = self._utf8(b.head[c.at:end + (len(b.head) - end == 1)])
        return f

    def _utf8(self, raw: bytes) -> str:
        """A name as WinRAR reads it. It ends at the first byte that makes no sense. Letters that take more bytes
        than they need, which other programs can't read, do make sense."""
        raw = raw.partition(b"\0")[0]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            if not self.work.spend(40 * len(raw)):
                return raw.decode("utf-8", "replace")
        out, at = [], 0
        while found := _LETTER.match(raw, at):
            first, *more = found.group()
            n = first & (0x7F >> len(more)) if more else first
            for byte in more:
                n = n << 6 | byte & 0x3F
            out.append(n)
            at = found.end()
        name = "".join(chr(n) for n in out if n <= 0x10FFFF).partition("\0")[0]
        return name.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")     # joins halves of letters

    def copies(self, at: int) -> Iterator[tuple[int, bytes] | None]:
        """The copies of headers in the list at this place: (where the header is, the copy), or None for one
        that WinRAR passes over because its own checksum is wrong."""
        walk = _Walk(self.data, at, self.work)
        b = walk._block5(at)
        if not b or b.kind != SERVICE or (f := walk._file5(b)).name != "QO" or f.locked:
            return
        listed, here = self.data[at + len(b.head):][:f.size], 0
        while self.work.spend(1000) and (head := _framed(lambda at, n: listed[at:at + n], here)):
            here += len(head)
            c = _Fields(head, 4)
            _, _, offset, length = c.number(), c.number(), c.number(), c.number()
            right = _sound(head) and length <= MAX_COPY and self.work.spend(length)
            yield ((at - offset) % (1 << 64), c.take(length).ljust(length, b"\0")) if right else None

    # ------------------------------------------------------------ RAR 1.5 to 4

    def _block3(self, at: int) -> _Block | None:
        head = bytes(self.data[at:at + 7])
        if not head:
            return None                         # RAR 2 wrote no end block
        if len(head) < 7:
            return self._stop(_CUT)
        check, number, flags, size = struct.unpack("<HBHH", head)
        kind = _AS3.get(number, number)
        if size < 7:
            return self._stop(_DAMAGED)
        if at + size > len(self.data):
            return self._stop(_CUT)
        head = bytes(self.data[at:at + size])
        c, follows = _Fields(head, 7), 0
        if kind in (FILE3, SERVICE3, SERVICE2, REPAIR3) or flags & 0x8000 and kind not in (MAIN3, COMMENT3):
            follows = c.uint(4)
            if kind in (FILE3, SERVICE3) and flags & 0x100:
                follows |= _Fields(head, 32).uint(4) << 32
        # RAR 2 put comments into the headers of the archive and of files, and its checksums leave them
        # out. In some kinds of blocks they were never right.
        covered = 13 if kind == COMMENT3 or kind == MAIN3 and flags & 2 else size
        sound = zlib.crc32(head[2:covered]) & 0xFFFF == check or kind in (AUTHOR3, SERVICE2, SIGNED3) \
            or kind == FILE3 and bool(flags & 8)
        if kind == MAIN3 and flags & 0x80:
            kind = LOCKED
        else:
            kind = _KINDS3.get(kind, kind if MAIN3 < kind < END3 else 0)
        return _Block(at, head, kind, flags, follows, c, size, sound, number in _AS3)

    def _file3(self, b: _Block) -> File:
        c, packed = b.fields, self.data[b.at + len(b.head):][:b.size]
        if b.head[2] == SERVICE2:               # RAR 2's streams, which are always compressed
            is_stream, _, size, _, crc = c.uint(2) == 0x105, c.uint(1), c.uint(4), c.uint(2), c.uint(4)
            stream = _text(c.take(c.uint(2)))
            return File(b.at, "STM" if is_stream else "", size, crc, packed, why=_OLDER, stream=stream)
        size, system, crc, _, version, method = c.uint(4), c.uint(1), c.uint(4), c.uint(4), c.uint(1), c.uint(1)
        length, mode = c.uint(2), c.uint(4)
        known = size != 0xFFFFFFFF
        if b.flags & 0x100:
            _, high = c.uint(4), c.uint(4)
            known |= high != 0xFFFFFFFF
            size |= high << 32
        raw = c.take(length)
        plain, _, coded = raw.partition(b"\0")
        name = _unicode3(raw, len(plain) + 1) if b.flags & 0x200 and coded and self.work.spend(15 * length) else ""
        f = File(b.at, (name or _text(plain)).replace("\\", "/"), size if known else None, crc, packed,
                 method == 0x30, solid=bool(b.flags & 0x10), locked=bool(b.flags & 4), sound=b.sound)
        if b.kind == SERVICE:
            f.stream = c.take(max(len(b.head) - 32 - length - (8 if b.flags & 0x400 else 0), 0)) \
                .decode("utf-16-le", "replace").partition("\0")[0]
        else:
            f.link = system == 3 and mode & 0xF000 == 0xA000
            if system in (3, 4, 5) and mode & 0xF000 == 0xA000 and not f.locked:
                target = links.target(bytes(packed[:links.ENOUGH]))
                # Those of a Mac or BeOS (4 and 5) are links only for libarchive.
                f.links = (links.Link(f.name, target, file=system > 3),) if target else ()
            f.folder = not f.link and (b.flags & 0xE0 == 0xE0 or version < 20 and bool(mode & 0x10))
            f.older = bool(b.flags & 0x800)
        f.why = _BEGINS if b.flags & 1 else _GOES_ON if b.flags & 2 else \
            "" if f.stored or version == 29 else _OLDER if version < 29 else _NEWER
        return f


def _framed(read, at: int) -> bytes | None:
    """A header of RAR 5: a checksum, the size of the rest in at most 3 bytes, and its fields. None if the data
    ends before it does, and b"" if it makes no sense."""
    head = bytes(read(at, 7))
    c = _Fields(head, 4)
    size = c.number()
    if len(head) < 7:
        return None
    if not size or c.at + size < 7:
        return b""
    rest = read(at + 7, c.at + size - 7)
    return head + bytes(rest) if len(rest) == c.at + size - 7 else None


def _sound(head: bytes) -> bool:
    return zlib.crc32(head[4:]) == int.from_bytes(head[:4], "little")


def _text(raw: bytes) -> str:
    """One of RAR 3's plain names: in UTF-8, as on Unix, or else in the code page of DOS."""
    raw = raw.partition(b"\0")[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp437", "replace")


def _unicode3(raw: bytes, at: int) -> str:
    """RAR 3's Unicode names: the plain name and a zero, and from there on a high byte, then in front of every four
    steps a byte with 2 bits on each. A step adds a letter, given by its low byte (0), its low byte with that high
    byte (1) or both bytes (2), or takes as many letters as it says from the plain name, and may add a number to
    them (3). As in WinRAR, half a step at the end adds nothing, and the plain name may go on behind its zero."""
    out, high, at = bytearray(), raw[at], at + 1
    while at < len(raw):
        codes, at = raw[at], at + 1
        for code in (codes >> 6, codes >> 4 & 3, codes >> 2 & 3, codes & 3):
            if at + (code == 2) >= len(raw):
                continue
            low, at = raw[at], at + 1
            if code < 2:
                out += bytes((low, high * code))
            elif code == 2:
                out += bytes((low, raw[at]))
                at += 1
            else:
                add = top = 0
                if low > 0x7F:
                    if at == len(raw):
                        break
                    add, top, at = raw[at], high, at + 1
                here = len(out) // 2
                for letter in raw[here:here + (low & 0x7F) + 2]:
                    out += bytes((letter + add & 0xFF, top))
    return out.decode("utf-16-le", "replace").partition("\0")[0]


class Rar:
    """What the headers of the first archive in a file say, which is the one that WinRAR opens. files: what WinRAR
    unpacks, then what it only lists, and what only other programs list. locked: the headers are encrypted.
    stopped: why the rest of it isn't read."""

    def __init__(self, data: bytes):
        self.start = start = 0 if data.startswith((FIVE, OLD)) else lead(data)
        walks, rest = {}, Work(WORK)           # rest: for all ways but the first

        def walk(*how) -> _Walk:
            if how not in walks:
                walks[how] = _Walk(memoryview(data), start, rest if how else Work(WORK), *how).go()
            return walks[how]

        headers = walk()
        headers.work = Work(WORK)
        views = [headers]                       # what WinRAR may show
        copies = (copy for at in headers.lists if at for copy in headers.copies(at))
        self.swapped = self.unlisted = ""
        self.odd = "a header's checksum is wrong" if headers.damaged else ""
        if any(copy and data[copy[0]:copy[0] + len(copy[1])] != copy[1] for copy in copies):
            # WinRAR looks for the first file, then for the archive's comment, and starts over behind the first main
            # header each time. The list that it has by then counts there. If that list ends too early, or a block in
            # front of the file is locked, none does.
            begins = dict.fromkeys((walk(headers.lists[0]).front, 0))
            begins |= dict.fromkeys(walk(at).comment for at in begins)
            views = [walk(at) for at in begins]
            broken = bool(headers.damaged or headers.stopped)
            self.odd = "a header is damaged, but not its copy" if broken else ""
            self.swapped = next(filter(None, (_swapped(headers.files, view.files, broken) for view in views)), "")
        unpacked = []                           # and what it unpacks
        for view in views:
            if view.filled or view.passes:
                unpacked.append(walk(view.begin, True))
                shown = {f.at for f in view.files}
                hidden = (f.name for f in unpacked[-1].files if f.hidden and f.sound and f.at not in shown)
                self.unlisted = self.unlisted or next(hidden, "")
        if any(view.filled for view in views) and not self.unlisted:
            self.odd = self.odd or "a folder has data"
        ways, self.files = unpacked + views, []
        for way in (*ways, headers):
            self.files = _join(self.files, way.files)
        if headers.odd and not self.swapped:
            self.swapped = f'"{short(headers.odd)}" stands in a block that only WinRAR takes for a file'
        if not headers.begun:
            self.odd = "its main header is missing or damaged"
        elif start and not data.startswith(b"MZ"):          # a program may unpack what stands behind it
            self.odd = "something stands in front of it"
        self.locked, self.unknown = any(w.locked for w in ways), headers.unknown
        over = headers.stopped == _MANY or headers.work.over or rest.over
        self.stopped = _MANY if over else min((w.stopped for w in ways), key=bool)
        if not (self.files or headers.begun):
            self.stopped = "RAR archive without a readable main header: nothing in it could be read"

    def findings(self) -> list:
        out = []
        if self.swapped:
            out.append(analysis.Finding("archive", SWAPPED, 4, self.swapped, group="rar-lists"))
        if self.unlisted:
            out.append(analysis.Finding("archive", UNLISTED, 4,
                                        f'"{short(self.unlisted)}" stands in the data of a folder, where WinRAR '
                                        "unpacks it, but doesn't list it", group="rar-lists"))
        if self.unknown:
            out.append(analysis.Finding("archive", HIDES, 2, "it has a block of an unknown kind; read all the same"))
        if self.odd and self.files:
            out.append(analysis.Finding("archive", ODD, 1, f"{self.odd}; read all the same"))
        return out


def _swapped(headers: list[File], copies: list[File], broken: bool) -> str:
    """How the files in the headers and those in their copies differ, apart from damaged headers."""
    there, here = {f.at: f for f in copies}, {f.at for f in headers}
    this = next((f for f in headers if f.sound and there.get(f.at) != f), None)
    added = next((f for f in copies if f.at not in here), None)
    if this:
        other = there.get(this.at)
        how = f'"{short(this.name)}" ' + (
            "is missing" if other is None else
            "has other contents" if other.name == this.name else f'is "{short(other.name)}"')
    elif added and not broken:
        how = f'is one more file, "{short(added.name)}"'
    else:
        return ""
    return f"it has two lists of its files; WinRAR usually goes by the second, where {how}"


def _join(files: list[File], more: list[File]) -> list[File]:
    """These files, and those of the others that aren't among them, or that build on other ones there."""
    known = {(f.at, f.after): f for f in files}
    return files + [f for f in more if known.get((f.at, f.after)) != f]


def lead(data: bytes) -> int:
    """How many bytes stand in front of a RAR archive, or 0. WinRAR opens such a file whatever its name is."""
    at = 0
    for _ in range(MAX_TRIES):
        at = data.find(b"Rar!\x1a\x07", at + 1, MAX_LEAD)
        if at < 0:
            break
        if data.startswith((FIVE, OLD), at):
            walk = _Walk(memoryview(data), at, Work(WORK))
            here = walk.start
            for _ in range(16):
                b = walk._block(here)
                if not b or not b.sound:
                    break
                if b.kind in (MAIN, LOCKED):
                    return at
                here = b.end
    return 0


# ---------------------------------------------------------------- the contents

class _TooMuch(Exception):
    """Getting at a file would take more work than the limits allow."""


class _Run:
    """Unpacks a file and, in a solid archive, those that build on it. That goes only from the first to the
    last, so what is in front of a file has to be unpacked too. As in WinRAR, a file that nothing comes out of
    leaves nothing behind, and the next one is unpacked all the same: it may do without it."""

    def __init__(self, five: bool):
        self.five = five
        self.files: list[File] = []
        self.sizes: list[int | None] = []       # what libarchive is told; None: it doesn't get this file
        self.older = False                      # the last one is an older version of a file
        self._gap = HUGE                        # those from here on may build on one that isn't there
        self._reader = self._entries = self._entry = None
        self._at, self._left = -1, 0            # the file that _entry is, and how much of it may still come
        self._over: Exception | None = None     # the rest takes too much work

    def add(self, f: File) -> None:
        if self.files:
            before = self.files[-1]
            f.after = hash((before.after, before.at, len(before.packed)))
            if not self.five:
                f.why = _SOLID3
        f.run, f.nth, self.older = self, len(self.files), f.older
        self.files.append(f)
        self.sizes.append(HUGE if f.size is None or f.check is None else min(f.size, HUGE))        # nothing backs it up

    def copy(self) -> _Run:
        run = _Run(self.five)
        run.files, run.sizes, run._gap = self.files[:], self.sizes[:], self._gap
        return run

    def miss(self, n: int | None = None) -> None:
        """What comes behind the nth file (None: the last one) may miss something."""
        self._gap = min(self._gap, len(self.files) if n is None else n + 1)

    def read(self, f: File, cap: int, work: Work) -> bytes:
        """The contents of one of the files, but at most cap + 1 bytes of them. An ArchiveError says why
        there are none."""
        def unsure() -> bool:
            """Another way may give more."""
            return len(body) <= cap and (not body or (error or len(body) != f.size) and not f.right(body))

        n, others = f.nth, self._others(f, work)
        body, error = self._unpack(n, cap, work)
        while unsure() and (way := next(others, None)):
            self.sizes[n], f.packed = way
            try:
                again, error = self._unpack(n, cap, work)
            except _TooMuch:
                break
            body = max(body, again, key=lambda body: (body != b"" and f.right(body), len(body)))
        gap = n >= self._gap
        if error or self.sizes[n] == HUGE:
            self.close()                # libarchive may not get past it, but it can start again
            self.sizes[n] = (len(body) if len(body) <= cap else f.size) or None
            if not self.sizes[n]:
                self.miss(n)
        if len(body) <= cap and (not body or gap and f.check is not None) and not f.right(body):
            raise libarchive.ArchiveError(_ORPHAN if gap else f"unreadable: {error or 'its data makes no sense'}")
        return body

    def _others(self, f: File, work: Work) -> Iterator[tuple[int, bytes | memoryview]]:
        """Other ways to unpack a file: with any size, as WinRAR doesn't go by the one that the header says, and with
        some zeros behind its data. If those lack their end, WinRAR reads on a little, and may be right."""
        size, packed = self.sizes[f.nth], f.packed
        ways = [(HUGE, _complete(packed, work))] if self.five else [(HUGE, packed), (size, bytes(packed) + bytes(16))]
        yield from (way for way in ways if way != (size, packed))

    def _unpack(self, n: int, cap: int, work: Work) -> tuple[bytes, str]:
        """The contents of the nth file, as far as they can be unpacked, and what went wrong then."""
        if self._over:
            raise self._over.with_traceback(None)
        while True:
            try:
                self._go_to(n, work)
                break
            except (libarchive.ArchiveError, StopIteration) as e:
                stuck = self._at
                self.close()
                if stuck < 0:
                    raise libarchive.ArchiveError(f"unreadable: {e}") from None
                self.sizes[stuck] = None        # libarchive can't get past it
                self.miss(stuck)
        try:
            body, error = self._entry.read(min(cap, work.left)), ""
        except libarchive.ArchiveError as e:
            body, error = e.data, str(e)
        self._left = max(self._left - len(body), 0)
        if len(body) > work.left:
            work.left = 0                       # it was unpacked in vain
        self._spend(work, len(body))
        return body, error

    def window(self) -> int:
        """The dictionary that libarchive needs for these files, as in File.window. WinRAR takes at least 256 KiB, but
        no more is needed than for all that comes out of them."""
        most = sum(size for size in self.sizes if size is not None)
        return min(max(1, *(f.window for f in self.files)), MAX_WINDOW, (most - 1 >> 17).bit_length())

    def _go_to(self, n: int, work: Work) -> None:
        if self._reader is None or self._at >= n:
            self.close()
            self._spend(work, sum(len(f.packed) + 1024 for f, size in zip(self.files, self.sizes) if size is not None))
            self._spend(work, 1 << 11 + self.window())      # 1/64 of it, for wiping it
            self._reader = libarchive.Reader((_plain5 if self.five else _plain3)(self), "rar")
            self._entries = self._reader.__enter__().entries()
        while self._at < n:
            self._spend(work, self._left + 4096)
            self._entry = next(self._entries)
            self._at = int(self._entry.name)
            self._left = self.sizes[self._at]

    def _spend(self, work: Work, n: int) -> None:
        if not work.spend(n):
            self._over = _TooMuch()             # what comes after this file takes even more
            raise self._over

    def close(self) -> None:
        if self._reader is not None:
            self._reader.__exit__(None, None, None)
        self._reader, self._at, self._left = None, -1, 0


def _complete(packed: memoryview, work: Work) -> bytes | memoryview:
    """Compressed data that lack a few bytes at their end get zeros in their place, as in WinRAR. They consist of
    blocks: flags, a checksum, the block's size in 1 to 3 bytes, and that many more bytes."""
    at = 0
    while at < len(packed) - 2 and work.spend(200):
        width = (packed[at] >> 3 & 3) + 1
        at += 2 + width + int.from_bytes(packed[at + 2:at + 2 + width], "little")
    return bytes(packed) + bytes(at - len(packed)) if 0 < at - len(packed) <= 16 else packed


def _plain5(run: _Run) -> bytes:
    """A RAR 5 archive of the files in this run with nothing in it that libarchive doesn't know. Their names are
    their numbers."""
    given = [(b"%d" % n, f, size) for n, (f, size) in enumerate(zip(run.files, run.sizes)) if size is not None]
    out = [FIVE, _head5(MAIN, _number(4 if len(given) > 1 else 0))]             # 4: a solid archive
    info = 3 << 7 | run.window() << 10
    for name, f, size in given:
        fields = _number(0) + _number(size) + _number(0) + _number(info) + _number(0) + _number(len(name)) + name
        out += [_head5(FILE, fields, len(f.packed)), f.packed]
        info |= 0x40                    # the others build on it
    return b"".join(out + [_head5(END, _number(0))])


def _head5(kind: int, fields: bytes, size: int | None = None) -> bytes:
    body = _number(kind) + (_number(0) if size is None else _number(2) + _number(size)) + fields
    head = _number(len(body)) + body
    return struct.pack("<I", zlib.crc32(head)) + head


def _number(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _plain3(run: _Run) -> bytes:
    """The same for the first file, as a RAR 3 archive."""
    f, size = run.files[0], min(run.sizes[0], 0xFFFFFFFE)
    fields = struct.pack("<IIBIIBBHI", len(f.packed), size, 2, f.check, 0, 29, 0x33, 1, 0x20) + b"0"
    return b"".join([OLD, _head3(0x73, 0, bytes(6)), _head3(0x74, 0x8000, fields), f.packed, _head3(0x7B, 0x4000)])


def _head3(kind: int, flags: int, fields: bytes = b"") -> bytes:
    head = struct.pack("<BHH", kind, flags, 7 + len(fields)) + fields
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    archive, lim = Rar(data), budget.limits
    for finding in archive.findings():
        yield Member("", finding=finding)
    if archive.locked:
        yield Member("", encrypted=True, note="password-protected, even the member names")
    if archive.stopped:
        yield Member("", note=archive.stopped)
    files = archive.files
    if len(files) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(files)} members scanned")
        files = files[:lim.max_members]
    try:
        yield from _contents(files, len(data) - archive.start, budget)
    finally:
        for f in files:
            if f.run:
                f.run.close()


def _contents(files: list[File], archive_size: int, budget: Budget) -> Iterator[Member]:
    lim, unpacks = budget.limits, libarchive.available("rar")
    # tries: for files that are larger than the limits allow, going by a size that may be wrong.
    work, tries, total, waiting = Work(lim.max_work_bytes), Work(lim.max_work_bytes // 4), 0, 0
    for f in files:
        member, size = Member(f.name, stream=f.stream), f.size or 0
        cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
        if f.locked:
            member.encrypted, member.note = True, "password-protected"
        elif f.link and not f.packed or f.why:
            member.note = f.why or None
        elif f.packed and not f.stored and not unpacks:
            waiting += 1
        else:
            try:
                member.data = _read(f, cap, work, tries)
            except libarchive.ArchiveError as e:
                member.note = str(e)
            except _TooMuch:
                total += size
                most = f"more than {lim.max_work_bytes >> 20} MiB"
                member.note = f"solid archive: reading on would mean unpacking {most}, not read" if f.nth else \
                    f"not read: {most} would have to be unpacked"
            else:
                if member.data is not None:
                    total += len(member.data)
                    budget.take(len(member.data))
                    member.damage = f.damage(member.data)
                else:
                    total += size
                    too_large(member, size, archive_size, budget)
        if f.run and f.run.files[-1] is f:
            f.run.close()
        if f.barred and (member.data is None or member.damage):
            member = Member(f.name, stream=f.stream, encrypted=True, note="password-protected")
        member.link, *others = f.links or (None,)
        yield member
        for link in others:
            yield Member(f.name, link=link)
    if waiting:
        yield Member("", note=f"RAR archive: {waiting} compressed member(s) not scanned "
                             f"({libarchive.why_not()})")
    if total >= lim.bomb_bytes and total / archive_size > lim.max_ratio:
        yield Member("", bomb=3, note=f"the whole archive expands to {gib(total)} ({total // archive_size}:1); only "
                                      "what fits the limits is read")


def _read(f: File, cap: int, work: Work, tries: Work) -> bytes | None:
    """A file's contents, or None if there are more than cap bytes of them."""
    if f.stored or not f.packed:
        body = f.packed if f.size is None else f.packed[:f.size]
    elif (f.size or 0) > cap and len(f.run.files) == 1 and not tries.spend(cap):
        return None
    else:
        body = f.run.read(f, cap, work)
    return bytes(body) if len(body) <= cap else None
