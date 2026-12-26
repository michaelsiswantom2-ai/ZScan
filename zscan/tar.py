"""Tar archives, read in memory the way the usual programs read them.

An archive is a row of blocks of 512 bytes: a header, the contents of that file, the next header. A header
says where the next one is, by the size and the kind of the file. Programs don't agree on what that means if
it is odd: a link that has contents, two different sizes, a wrong checksum. So they can find different files
in the same archive, which can be used to hide some:

- GNU tar up to version 1.35 passed over the contents of a link, pipe or device when it listed an archive,
  but took them for more files when it unpacked it. The list didn't show those (CVE-2026-5704).
- In the pax format, headers of their own say more about the next file. Faulty programs go by the size in
  the wrong one of the two, and take files of an archive in the archive for some of the outer one
  (TARmageddon, CVE-2025-62518).
- A file with holes is stored without them, together with a map that says where its parts belong. Programs have
  written such maps in five ways, of which 7-Zip knows one, libarchive four and GNU tar all. So a program that is
  stored back to front is one for some of them, and junk for the others.
- 7-Zip looks for an archive behind up to 8 MiB of anything else, also if it can't read the first header.
- npm and Python (which pip uses) have readers of their own, with rules that no other program has. An archive can
  hold a file for these alone.

So ZScan goes every way that GNU tar, 7-Zip or libarchive go (bsdtar is made of that, as are Windows' own tar
and File Explorer), and those of npm (npm.py) and Python (pytar.py), and scans all files that one of them finds.
A map of holes as no program writes it is reported, but not read in every way that one of them may read it.

The formats are described in https://pubs.opengroup.org/onlinepubs/9799919799/utilities/pax.html and
https://www.gnu.org/software/tar/manual/html_node/Tar-Internals.html.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from heapq import heappop, heappush
from operator import itemgetter
from typing import Iterator, NamedTuple

from . import analysis, media, npm, pytar, rar, zips
from .archives import Budget, Member, too_large
from .links import Link
from .names import short, split
from .zips import PARTLY

BLOCK = 512
WORK = 128 << 20                # bytes of headers gone through, where every header counts as 1,000 more
MAX_NAME = 64 << 10             # what is read of a long name; no system takes more than 4 KiB
MAX_PAX = 1 << 20               # what is read of a pax header; libarchive and npm don't take longer ones
MAX_PARTS = 10000               # of a file with holes
MAX_LEAD = 8 << 20              # 7-Zip looks for an archive behind so much of other data
MAX_TRIES = 1000                # places with the mark of one looked at there
GNU = b"ustar  \0"              # the mark of GNU tar's own format, instead of b"ustar\0" and a version

MORE = (b"L", b"K", b"x", b"X", b"g")                           # these headers only say more about the next file
EMPTY = (b"1", b"2", b"3", b"4", b"5", b"6")                    # links, devices, folders, pipes: no contents
KNOWN = {b"\0", b"0", b"7", b"S", b"D", b"M", b"V", b"A", *EMPTY}
# What programs write about the holes of a file into its pax header, in one of three ways (GNU.sparse.size and so on)
HOLES = ({b"size", b"numblocks", b"offset", b"numbytes"}, {b"size", b"numblocks", b"map"},
         {b"realsize", b"major", b"minor"})
MAIN, SIDE, BEHIND = range(3)   # the way that most programs go, that of some, and behind the end of the archive
SURE, STRICT, CARELESS = range(3)       # how certain it is that something is wrong
GNUS, LIBARCHIVES, ZIPS = "GNU tar", "libarchive", "7-Zip"

HIDDEN = "Hidden after the end of a tar archive"
DIFFERS = "Tar archive in which programs find different files"
ODD = "Damaged or unusual tar structure"

FIELDS = ((100, 108), (108, 116), (116, 124), (124, 136), (136, 148), (329, 337), (337, 345))   # numbers in a header
TARGET = 4096                   # 7-Zip takes what is in a link for the name of its target if it is shorter than that

_NUMBER = re.compile(rb" *([0-7]+)(?:[ \0].*)?", re.S)          # as all programs read it
_GNUS = re.compile(rb"\0?[ \t-\r]*([0-7]*)(?:[ \t-\r\0].*)?", re.S)
_GNUS_64 = re.compile(rb"\0?[ \t-\r]*\+([A-Za-z0-9+/]*)(?:[ \t-\r\0].*)?", re.S)
_LIBARCHIVES = re.compile(rb"[ \t]*(-?)([0-7]*)")
_7ZIPS = re.compile(rb" *([0-7]*)(?: .*)?", re.S)
_SUM = re.compile(rb"[ \0]*([0-7]+)")
_ASCII = bytes(range(128))
_LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_SOMETHING = re.compile(rb"[^\0]")
_LINE = re.compile(rb"[ \t]*(\d+)[ \t]+")
_LOOSE = re.compile(rb"[ \t]*0*(\d{0,20})")
_ORDINARY = re.compile(rb"[\0\x80\xff].*| *[0-7]*[ \0]*", re.S)
_STARS = re.compile(rb"\0[0-7].{10} [0-7].{10} ", re.S)
_ENDINGS = {"text": ".txt", "script": ".sh", **analysis.PROGRAM_EXT}
HIDES = analysis.HIDDEN_ARCHIVES | set(analysis.PROGRAM_EXT)


def starts(data: bytes) -> bool:
    """The data start with the header of a tar archive. Its checksum tells, as older ones have no mark."""
    return _is_header(data, 0)


def lead(data: bytes) -> int:
    """How many bytes stand in front of a tar archive, or 0. 7-Zip opens such a file if its name isn't a.tar, and GNU
    tar if these are whole blocks."""
    return next(_marks(data, 1), 0)


def _marks(data: bytes, start: int) -> Iterator[int]:
    """Where headers with a mark are, from there on. This is how 7-Zip looks for an archive behind other data."""
    at = start + 256
    for _ in range(MAX_TRIES):
        at = data.find(b"ustar", at + 1, MAX_LEAD + 262)
        if at < 0:
            break
        if _is_header(data, at - 257):
            yield at - 257


# ---------------------------------------------------------------- headers

class _Head(NamedTuple):
    block: bytes
    kind: bytes
    sizes: tuple[int, ...]      # one, unless programs read an odd number differently, or none can
    refused: bool               # GNU tar doesn't take it for a header because of that number

    @property
    def mark(self) -> bytes:
        return self.block[257:265]

    @property
    def stars(self) -> bool:
        """It is in the format of star, an old tar program."""
        return self.mark[:6] == b"ustar\0" and _STARS.fullmatch(self.block, 475, 500) is not None

    @property
    def odd(self) -> bool:
        """The version of the format or one of its numbers is unusual. libarchive reads what is in a hard link then."""
        return self.mark[:5] == b"ustar" and self.mark != GNU and not (
            self.mark[5:] == b"\x0000" and all(_ORDINARY.fullmatch(self.block, *field) for field in FIELDS))


def _head(data: bytes, at: int) -> _Head | None:
    """The header in this block, or None if its checksum is wrong."""
    block = data[at:at + BLOCK]
    m = _SUM.match(block, 148, 156)
    if not m or len(block) < BLOCK:
        return None
    rest = block[:148] + block[156:]
    over = sum(rest) + 8 * 0x20 - int(m[1], 8)
    if over and over != 256 * len(rest.translate(None, _ASCII)):        # some added the bytes up as signed numbers
        return None
    if m := _NUMBER.fullmatch(block, 124, 136):
        return _Head(block, block[156:157], (int(m[1], 8),), False)
    sizes = [read(block[124:136]) for read in (_gnus_size, _libarchives_size, _7zips_size)]
    return _Head(block, block[156:157], _known(sizes), sizes[0] is None)


def _is_header(data: bytes, at: int) -> bool:
    head = _head(data, at)
    return head is not None and bool(head.sizes)


def _known(numbers) -> tuple[int, ...]:
    """Each once, without None."""
    return tuple(dict.fromkeys(n for n in numbers if n is not None))


def _gnus_size(field: bytes) -> int | None:
    if (m := _GNUS.fullmatch(field)) and field.strip():
        return int(m[1] or b"0", 8)
    if m := _GNUS_64.fullmatch(field):                  # test versions of 1999 wrote these
        n = 0
        for letter in m[1]:
            n = n << 6 | _LETTERS.index(letter)
    else:
        n = int.from_bytes(field[1:], "big")
        if field[0] != 0x80:                            # less than zero, or no number
            return None
    return n if n < 1 << 63 else None


def _libarchives_size(field: bytes) -> int | None:
    if field[0] & 0x80:
        return None                                     # it only takes numbers that GNU tar takes, too
    m = _LIBARCHIVES.match(field)
    return None if m[1] else int(m[2] or b"0", 8)


def _7zips_size(field: bytes) -> int | None:
    if field[:4] == b"\x80\0\0\0":
        return int.from_bytes(field[4:], "big") if field[4] < 0x80 else None
    m = _7ZIPS.fullmatch(_cut(field))
    return int(m[1] or b"0", 8) if m else None


def _7zip_takes(block: bytes) -> bool:
    """7-Zip doesn't take a header if one of these other numbers makes no sense."""
    mode, time, devices = block[100:108], block[136:148], (block[329:337], block[337:345])
    return _7zips_size(block[124:136]) is not None and _7zips_size(mode) is not None and block[148:149] != b"\0" and \
        (not time.strip(b"\0") or time[:4] == b"\xff" * 4 and time[4] >= 0x80 or
         time[:1] != b"\0" and _7zips_size(time) is not None) and \
        all(n[:1] == b"\0" or _NUMBER.fullmatch(n) for n in devices)


class _Map(NamedTuple):
    """How a file with holes is put together."""
    start: int                      # where its parts are,
    parts: tuple                    # where each of them belongs, as (place, length),
    real: int                       # the size of the file,
    inside: int = 0                 # how much of what is stored is the map itself,
    chance: bool = False            # and whether that may be something else, which only one program takes for a map


class _Pax:
    """What a pax header says about the next file, in lines like "14 path=a.txt". The last one of a kind counts."""

    def __init__(self, lines: list, bad: bool = False, odd: bool = False, cut: bytes | None = None):
        self.lines, self.bad, self.odd = lines, bad, odd
        self.get = dict(lines).get
        self.path, self.target = self.get(b"path", b""), self.get(b"linkpath", b"")
        self.name = _cut(self.get(b"GNU.sparse.name", b"")) or _cut(self.path)
        self.size = self._last(b"size")
        self.real = self._last(b"GNU.sparse.size", b"GNU.sparse.realsize")      # that of a file with holes
        self.major = self._last(b"GNU.sparse.major")
        # More that libarchive goes by, whose newer versions also take a line that is cut off, and the third one here.
        stored = self.get(b"GNU.sparse.size") if self.major == 1 else None
        self.sizes = [_loose(text) for text in (self.get(b"size"), cut, stored) if text is not None]
        self.gnus, self.others = self._parts()
        # Does it say something about holes, and is that as programs write it?
        self.holes = {key[11:] for key, _ in lines if key.startswith(b"GNU.sparse")}
        self.usual = self.holes - {b"name"} in HOLES and not odd and self.gnus == self.others and \
            len(self.gnus) == (self._last(b"GNU.sparse.numblocks") or 0) and \
            (b"major" not in self.holes or self.major == 1 and self._last(b"GNU.sparse.minor") == 0)

    def _last(self, *keys: bytes) -> int | None:
        """The last right number."""
        return next((n for key, text in reversed(self.lines)
                     if key in keys and (n := _decimal(text)) is not None), None)

    def _parts(self) -> tuple[tuple, tuple]:
        """What its lines say about the parts of a file with holes, for GNU tar and for libarchive. These two don't
        agree if the lines are in an unusual order."""
        gnus, others, room, start, place, length = [], [], 0, 0, None, None
        for key, text in self.lines:
            n = _decimal(text)
            if key == b"GNU.sparse.numblocks":
                gnus, room, start, place, length = [], n or 0, 0, None, None
            elif key == b"GNU.sparse.map":
                numbers = [_decimal(part) for part in text.split(b",", 2 * MAX_PARTS)]
                numbers = numbers[:numbers.index(None)] if None in numbers else numbers
                found = list(zip(numbers[::2], numbers[1::2]))
                gnus, others = found[:room], others + found
            elif key == b"GNU.sparse.offset":
                start, place = start if n is None else n, _loose(text)
            elif key == b"GNU.sparse.numbytes":
                if n is not None and len(gnus) < room:
                    gnus.append((start, n))
                    start = 0
                length = _loose(text)
            if place is not None and length is not None:
                others.append((place, length))
                place = length = None
        return tuple(gnus[:MAX_PARTS]), tuple(others[:MAX_PARTS])


def _pax(body: bytes) -> _Pax:
    lines, bad, cut, at = [], False, None, 0
    while at < len(body) and body[at]:
        m = _LINE.match(body, at)
        end = at + (_decimal(m[1]) or 0) if m else 0
        equals = body.find(b"=", m.end(), end - 1) if m and m.end() < end <= len(body) else -1
        if equals < 0:
            bad = True                                  # a line makes no sense. GNU tar takes those before it
            break
        key, value = body[m.end():equals], body[equals + 1:end - 1]
        if body[end - 1] != 10:
            bad, cut = True, value if key == b"size" else None
            break
        if key in (b"path", b"linkpath", b"size") or key.startswith(b"GNU.sparse"):
            lines.append((key, value))
        at = end
    return _Pax(lines, bad, at < len(body), cut)        # for libarchive a zero makes no sense there either


def _decimal(text: bytes) -> int | None:
    digits = text.lstrip(b"0")
    if not text.isdigit() or len(digits) > 19:
        return None
    n = int(digits or b"0")
    return n if n < 1 << 63 else None


def _loose(text: bytes) -> int:
    return int(_LOOSE.match(text)[1] or b"0")


class _Told(NamedTuple):
    """What the headers in front of a file say about it."""
    long: bytes = b""               # GNU tar's long name, by its size,
    gnus: bytes = b""               # and up to the end of the block, as GNU tar itself reads it
    targets: tuple[bytes, ...] = ()     # its long target of a link, read in both ways
    own: _Pax | None = None
    all: _Pax | None = None         # what a pax header says about all files that follow. Only GNU tar minds that,
    every: _Pax | None = None       # and goes by both of them


class File(NamedTuple):
    names: tuple[str, ...]          # as programs call it, each once
    start: int                      # where its contents are,
    size: int                       # and how long they should be
    parts: tuple = ()               # if it has holes: where the contents belong, as (place, length),
    real: int = 0                   # its size with them,
    dense: bool = False             # and whether a part starts right behind the last one, not at a new block


class _Fork(NamedTuple):
    """Behind an entry, some programs go on at one place and others at a later one."""
    low: int
    high: int
    name: str
    doubt: int                      # whether that can also be without meaning harm


def _cut(raw: bytes) -> bytes:
    return raw.partition(b"\0")[0]


def _blocks(size: int) -> int:
    return -(-size // BLOCK) * BLOCK


def _names(head: _Head, told: _Told) -> list[str]:
    """What programs call a file. GNU tar's name is the first one, and 7-Zip's the last."""
    name, folder, mark, own = _cut(head.block[:100]), _cut(head.block[345:500]), head.mark, told.own
    whole = folder + b"/" + name if folder and mark[:5] == b"ustar" else name
    seven = whole if mark != GNU or folder[:1] == b"/" or b".." in folder or b":" in folder else name
    if mark == GNU:
        whole = name                                    # GNU tar has times in the place for the folder's name
    # libarchive up to version 3.7 takes the first of two names, and later ones the last.
    both = [n for n in (told.long, own.name if own and not own.odd else b"") if n] or [whole]
    path = own.path if own and not own.bad and b"\0" not in own.path else b""
    found = [told.every and told.every.name or told.gnus or whole, *both,
             path or (told.long if len(told.long) < 16384 else b"") or seven]
    return [raw.decode("utf-8", "replace") for raw in found]


def _targets(head: _Head, told: _Told) -> list[str]:
    """What programs take for the target of a link. For libarchive also what is no link by its kind is a hard one, if a
    header in front of it gives a target."""
    own = told.own.target if told.own else b""
    found = [*told.targets, own]
    if head.kind in (b"1", b"2"):
        found += [pax.target for pax in (told.every, told.all) if pax]
        if not (any(told.targets) and len(told.targets[0]) < 16384) and \
                (not own or b"\0" in own or told.own.odd):       # this is also set if a line makes no sense
            found.append(head.block[157:257])
    return [raw.decode("utf-8", "replace") for raw in dict.fromkeys(map(_cut, found)) if raw]


def _sizes(head: _Head, told: _Told) -> tuple[int, ...]:
    """What programs take for the size of an entry, first what most of them do. None if it can't be read."""
    own, every = told.own, told.every
    if head.kind in MORE:
        return head.sizes
    found = [own and own.size, *head.sizes, *(own.sizes if own else ()), 0 if head.kind == b"V" else None]
    if every and head.sizes:            # GNU tar takes the whole size of a file for that if it sees no map of its holes
        found.append(every.size if every.real is None or _mapped(head, told) else every.real)
    return _known(found)


def _mapped(head: _Head, told: _Told) -> bool:
    """GNU tar puts the file together by what a pax header says."""
    return bool(told.own and head.mark[:6] == b"ustar\0" and not head.stars and (told.every.major or told.every.gnus))


def _in_order(parts: tuple) -> bool:
    return all(place + size <= following for (place, size), (following, _) in zip(parts, parts[1:]))


# ---------------------------------------------------------------- from header to header

class Tar:
    """The files and links that programs find in an archive. differs: some don't find a file that others do. odd: what
    else is unusual about it. stopped: why some of it isn't read."""

    def __init__(self, data: bytes):
        self.data, self.left = data, WORK
        self.files: dict[File, None] = {}
        self.links: dict[Link, None] = {}
        self.odd: dict[str, None] = {}
        self.stopped = ""
        self.others: list[tuple[int, int]] = []     # where something else stands than files, and where that ends
        self._other: int | None = None              # where the last of these started, if there is no end yet
        self._pax = False                           # it has a pax header
        self._forks: list[_Fork] = []
        self._mixed = ""                            # what is wrong with a file that isn't put together alike
        self._things: list[tuple[int, str]] = []    # files with contents, and links: where their headers are
        self._sound: set[int] = set()               # where there is a right header, or nothing more
        self._main: set[int] = set()                # where most programs find one
        self._behind: set[int] = set()              # where there is one behind the end of the archive
        self._zeros = (0, 0)                        # the last row of them that was looked at
        self.lead = 0 if starts(data) else lead(data)
        if self.lead:
            self.odd["something in front of it"] = None
        told = {at: {_Told(): MAIN} for at in (0, self.lead)}       # what is known in each place, by which way
        # 7-Zip takes the first place whose header makes sense to it.
        marks, at = _marks(data, self.lead + 1), self.lead
        while at is not None and not self._opens(at):
            at = next(marks, None)
            if at is not None:
                told.setdefault(at, {_Told(): SIDE})
        self._aside = max(told)
        places = sorted(told)
        while places:
            at = heappop(places)
            for after, what, way in self._read(at, told.pop(at)):
                if after not in told:
                    told[after] = {}
                    heappush(places, after)
                told[after][what] = min(way, told[after].get(what, way))
        if self._other is not None:
            self.others.append((self._other, len(data)))
        others = self._others()
        self.differs = self._differs() or others or self._mixed

    def _opens(self, at: int) -> bool:
        """7-Zip can read the header of the first file in this place."""
        while (head := _head(self.data, at)) and _7zip_takes(head.block) and self._spend(1000):
            size = _7zips_size(head.block[124:136])
            if head.kind == b"S":                               # only newer versions take parts of an odd size
                found = self._old_map(head.block[386:482], head.block[482], head.block[483:495], at + BLOCK, ZIPS)
                return found is not None and found.real >= size and \
                    not any(n % BLOCK for part in found.parts for n in part)
            if head.kind not in MORE:
                return True
            at += BLOCK + _blocks(size)
        return False

    def _spend(self, n: int) -> bool:
        self.left -= n
        if self.left < 0:
            self.stopped = "too many headers: the rest is not read"
        return self.left >= 0

    def _read(self, at: int, told: dict[_Told, int]) -> Iterator[tuple[int, _Told, int]]:
        """Read the entry in this place. Gives the places where programs go on, with what they know by then."""
        way, usual, on = min(told.values()), {*told.values()} != {SIDE}, at + BLOCK
        if not self._spend(1000 * len(told)):
            return
        if at + BLOCK > len(self.data) or not self.data[at] and self._something(at) >= at + BLOCK:
            yield from self._end(at, told, way, usual)
        elif (head := _head(self.data, at)) and any(_sizes(head, t) for t in told):
            self._sound.add(at)
            if way == BEHIND:
                self._behind.add(at)
            if way == MAIN:
                self._main.add(at)
                if not head.sizes:
                    self.odd["a damaged header"] = None
            if usual and self._other is not None:
                self.others.append((self._other, at))
                self._other = None
            name = _names(head, _Told())[0] if head.refused else ""
            for t, how in told.items():
                for end, known, by in (self._more if head.kind in MORE else self._entry)(at, head, t, how):
                    yield end, known, by
                    if head.refused:
                        self._forks.append(_Fork(on, end, name, SURE))
                if head.refused:                    # GNU tar looks for the next header right behind this one
                    yield on, _on(t), max(how, SIDE) if _sizes(head, t) else how
        else:
            if way == MAIN:
                self.odd["a damaged header"] = None
            if usual and self._other is None:
                self._other = self._something(at)
            for t, how in told.items():             # GNU tar and libarchive look for the next right one
                yield on, _on(t), how

    def _something(self, at: int) -> int:
        """The first place from here on that isn't zero."""
        start, end = self._zeros
        if not start <= at < end:
            m = _SOMETHING.search(self.data, at)
            self._zeros = start, end = at, m.start() if m else len(self.data)
        return end

    def _end(self, at: int, told: dict[_Told, int], way: int, usual: bool) -> Iterator[tuple[int, _Told, int]]:
        """Zeros, or no whole block: the archive ends here. Another one can stand behind it, which GNU tar reads if
        it is told to."""
        if any(t.long or t.own for t in told if told[t] == way):
            self.odd["a name for a file that isn't there"] = None
        after = self._something(at) if at < len(self.data) else at
        if after == len(self.data):
            self._sound.add(at)
        elif at + BLOCK <= after < len(self.data):
            for t in told:
                yield after - (after - at) % BLOCK, _on(t), BEHIND
        elif at < len(self.data) and usual:                     # it is less than a block
            if way == MAIN:
                self.stopped = "the end of the archive is missing"
            if self._other is None:
                self._other = after

    def _more(self, at: int, head: _Head, told: _Told, way: int) -> Iterator[tuple[int, _Told, int]]:
        """A header that only says more about the next file."""
        start = at + BLOCK
        for size in head.sizes:
            more = {}
            if head.kind in (b"L", b"K"):
                name = _cut(self.data[start:start + _blocks(min(size, MAX_NAME))])
                more = {"long": name[:size], "gnus": name} if head.kind == b"L" else {"targets": (name[:size], name)}
            else:
                self._pax = True
                body = self.data[start:start + min(size, MAX_PAX)]
                if size > MAX_PAX:
                    self.stopped = "a pax header of more than 1 MiB: the rest of it is not read"
                pax = _pax(body if self._spend(8 * len(body)) else b"")
                own, every = (pax, told.all) if head.kind != b"g" else (told.own, _Pax(pax.lines[::-1]))
                more = {"own": own, "all": every, "every": own or every}
                if own and every and self._spend(sum(100 + len(text) for _, text in every.lines)):
                    more["every"] = _Pax(every.lines + own.lines)
            if start + _blocks(size) > len(self.data):      # 7-Zip then takes the header itself for a file
                self._add(_names(head, _Told()), start, size)
            yield start + _blocks(size), told._replace(**more), way

    def _entry(self, at: int, head: _Head, told: _Told, way: int) -> Iterator[tuple[int, _Told, int]]:
        """A file, link or folder."""
        names, kind, sizes = _names(head, told), head.kind, _sizes(head, told)
        targets = _targets(head, told)
        self._spend(4 * sum(map(len, {*names, *targets})))
        if not sizes:
            return
        if way == BEHIND:
            self.odd["files behind its end"] = None
        if kind not in KNOWN:
            self.odd[f"a file of the unknown kind {kind.decode('latin-1')!r}"] = None
        if told.all and told.all.holes or told.own and told.own.holes and not (
                told.own.usual and kind == b"0" and head.mark[:6] == b"ustar\0" and not head.stars):
            self._mix(names[0])
        if kind == b"2":                                        # 7-Zip takes the contents for the target
            targets += [_cut(self.data[at + BLOCK:at + BLOCK + size]).decode("utf-8", "replace")
                        for size in sizes if size < TARGET]
        for target in dict.fromkeys(filter(None, targets)):
            self.links.update((Link(name, target, kind != b"2"), None) for name in names)
        if targets and kind not in (b"1", b"2"):                # it is one file with its target: both get its contents
            names = [names[0], *targets, *names[1:]]
        if kind == b"D":                                        # a folder, with a list of what is in it. Python makes a
            ends = [at + BLOCK + _blocks(size) for size in sizes]                                   # file of that
            self._forks += [_Fork(min(end, ends[0]), max(end, ends[0]), names[0], SURE) for end in ends[1:]]
            for size in filter(None, sizes):
                self._add(names, at + BLOCK, size)
        elif kind in EMPTY or kind == b"V":
            ends = self._empty(at, head, names, targets, sizes, bool(told.own) and told.own.size is not None)
        else:
            ends = self._file(at, head, told, names, sizes)
        for end in ends:
            yield end, _on(told), max(way, MAIN if end == ends[0] else SIDE)
            if kind in (b"V", b"A"):
                yield end, told, max(way, SIDE)                 # libarchive gives its name to the next one

    def _add(self, names: list, *where) -> None:
        self.files[File(tuple(dict.fromkeys(name.rstrip("/") for name in names)), *where)] = None

    def _empty(self, at: int, head: _Head, names: list, targets: list, sizes: tuple, given: bool) -> list[int]:
        """What should have no contents: a link, folder, device or pipe. If its header gives a size all the same, some
        programs pass over so much, and others read on right behind the header. The place for most comes first."""
        body, kind = at + BLOCK, head.kind
        if kind in (b"1", b"2"):
            self._things.append((at, names[0]))
        ends, target = [body + _blocks(size) for size in sizes], _cut(head.block[157:257])
        for size, end in zip(sizes, ends):
            # Old programs wrote the size of its target into a link, or that of all files in it into a folder.
            usual = kind == b"1" and not self._pax and not head.odd or kind == b"5" and not given or \
                kind == b"2" and size == len(target)
            if end > body and not usual:
                self._forks.append(_Fork(body, end, names[0], CARELESS))
            if kind != b"5":
                self._unexpected([*names, *targets] if kind == b"1" and not usual else names, body, size, not usual
                                 if kind != b"2" else size >= TARGET or end > len(self.data) or not target)
        return [*ends, body] if given or kind == b"V" else [body, *ends]

    def _unexpected(self, names: list, body: int, size: int, unpacked: bool) -> None:
        """Contents where there should be none, unless these are more entries. If some program unpacks them, they are a
        file all the same: a script can start with a header."""
        more = _head(self.data, body) is not None
        if (unpacked or not more) and self._something(body) < body + size:
            if not more:
                self.odd["contents where there should be none"] = None
            self._add(names, body, size)

    def _file(self, at: int, head: _Head, told: _Told, names: list, sizes: tuple) -> list[int]:
        """Where programs go on behind a file. One with holes is read as it should be, and also without them, as
        programs do that don't know about these."""
        maps, starts = self._old_maps(at + BLOCK, head, names[0])
        for pax in dict.fromkeys((told.own, told.every)):
            maps += self._pax_maps(starts[0], pax, names[0]) if pax else ()
        ends = [start + _blocks(size) for start in starts for size in sizes]
        others = [(end, SURE) for end in ends[1:]]
        folders = [name.endswith("/") for name in names]        # that's what most programs take it for then
        folder, file = any(folders), not all(folders)
        for size in sizes:
            if folder and size:
                self._forks.append(_Fork(at + BLOCK, starts[0] + _blocks(size), names[0], SURE if file else CARELESS))
                if not file:
                    self._unexpected(names, starts[0], size, True)
            for m in dict.fromkeys(maps):
                others += self._put_together(names, m, size - m.inside)
            if (size or not any(sizes)) and file:
                for start in starts:
                    self._add(names[-1:] if _mapped(head, told) else names, start, size)
        if any(sizes) and file:
            self._things.append((at, names[0]))
        self._forks += [_Fork(min(end, ends[0]), max(end, ends[0]), names[0], doubt)
                        for end, doubt in others if end != ends[0]]
        return [ends[0], *(end for end, _ in others), *([at + BLOCK] if folder else ())]

    def _put_together(self, names: list, m: _Map, stored: int) -> Iterator[tuple[int, int]]:
        """Read a file with holes, of which so much is stored. Gives more places where programs go on behind it."""
        sizes, doubt = [size for _, size in m.parts], STRICT if m.chance else SURE
        if sizes and self._spend(100 * len(sizes)):
            if not m.chance and not _in_order(m.parts):
                self._mix(names[0], 'the parts of "{}" are stored in the wrong order')
            if not m.chance and sum(sizes) != stored:
                self._mix(names[0])
            stored, real = max(stored, 0), max(m.real, *(sum(part) for part in m.parts))
            self._add(names, m.start, stored, m.parts, real)
            if any(size % BLOCK for size in sizes[:-1]):
                self._add(names, m.start, stored, m.parts, real, True)
            left = max(stored - sum(sizes), 0)
            yield m.start + _blocks(stored), doubt
            if left:                            # libarchive doesn't pass over that up to version 3.7, and later ones
                yield m.start + _blocks(stored) - left, doubt                               # sometimes do so twice
                yield m.start + _blocks(stored) + left, doubt
            if sum(map(_blocks, sizes)) > stored and not m.chance:      # GNU tar goes on there when it unpacks
                yield m.start + sum(map(_blocks, sizes)), STRICT if sum(sizes) == stored else SURE

    def _mix(self, name: str, what: str = 'programs put "{}" together from its parts in different ways') -> None:
        self._mixed = self._mixed or what.format(short(name))

    def _pax_maps(self, body: int, pax: _Pax, name: str) -> Iterator[_Map]:
        """The ways in which programs read a map of holes if a pax header tells of one."""
        if pax.major:                                               # it stands in front of the parts
            parts, start = self._numbers(body, name)
            yield _Map(start, parts, pax.real or 0, start - body)
        for parts in dict.fromkeys((pax.gnus, pax.others)):
            yield _Map(body, parts, pax.real or 0)

    def _numbers(self, at: int, name: str) -> tuple[tuple, int]:
        """How many parts a file with holes has, and the place and length of each, in lines of their own up to the end
        of a block. For GNU tar a line ends at a zero. libarchive passes over lines that start with "#", and takes an
        empty one for 0."""
        numbers, place = [], at
        while (not numbers or len(numbers) <= 2 * numbers[0]) and self._spend(100):
            end = self.data.find(b"\n", place, place + 100)
            line = self.data[place:max(end, place)]
            n = _decimal(_cut(line) or b"0")
            if end < 0 and place + 100 > len(self.data):            # the archive is cut off there
                return (), at
            if not line.isdigit():
                self._mix(name)
            if end < 0 or n is None and line[:1] != b"#" or numbers and numbers[0] > MAX_PARTS:
                return (), at
            if line[:1] != b"#":
                numbers.append(n)
            place = end + 1
        return tuple(zip(numbers[1::2], numbers[2::2])), at + _blocks(place - at)

    def _old_maps(self, body: int, head: _Head, name: str) -> tuple[list[_Map], list[int]]:
        """The ways to read a map of holes in the header itself, and the places where what is stored can start: some
        of these maps go on in blocks of their own behind the header."""
        maps, starts, block = [], [body], head.block
        place = block[386:482], block[482], block[483:495]
        if head.kind == b"S" and head.mark == GNU:
            maps = [self._old_map(*place, body, GNUS)]
            starts = [maps[0].start]
        elif head.kind == b"S":
            found = self._old_map(*place, body, ZIPS)
            if found and found.parts and found.real >= max(head.sizes, default=0):
                maps = [found]
                self._mix(name)
            if head.stars:                                                                  # GNU tar knows that format
                here = not block[345] and block[366]
                found = self._old_map(block[356:452] if here else b"", block[355] if here else 1, block[452:464],
                                      body, GNUS)
                maps.append(found._replace(inside=found.start - body))
        if head.mark == GNU and (block[386] or head.kind == b"S"):              # libarchive minds it for any kind
            maps.append(self._old_map(*place, body, LIBARCHIVES) if block[386] else _Map(body, (), 0))
            if head.kind != b"S" and not all(map(_NUMBER.fullmatch, (block[386:398], block[398:410]))):
                maps[-1] = maps[-1]._replace(chance=True)   # up to 2016, Go's own tar put the name of a folder there
            elif len(set(maps)) > 1 or head.kind != b"S":
                self._mix(name)
            if head.kind == b"S":
                starts.append(maps[-1].start)
        return maps, list(dict.fromkeys(starts))

    def _old_map(self, raw: bytes, more: int, real: bytes, body: int, program: str) -> _Map | None:
        """GNU tar stops at the first part that makes no sense, and doesn't read more blocks then. libarchive does, and
        7-Zip doesn't take such a header at all."""
        parts, real, last = [], _number(real), 0
        while True:
            for at in range(0, len(raw), 24):
                place, size = _number(raw[at:at + 12]), _number(raw[at + 12:at + 24])
                if program == GNUS and (not raw[at + 12] or place + size > real):
                    more = 0
                    break
                if program == LIBARCHIVES and not raw[at]:
                    break
                if program == ZIPS and not any(raw[at:at + 4]) and not more:
                    break
                if program == ZIPS and (more > 1 or place < last or place + size > real or not any(raw[at:at + 4])):
                    return None
                parts.append((place, size))
                last = place + size
            if not more or body + BLOCK > len(self.data) or len(parts) >= MAX_PARTS or not self._spend(1000):
                return _Map(body, tuple(parts), real)
            raw, more = self.data[body:body + 504], self.data[body + 504]
            body += BLOCK

    def _differs(self) -> str:
        """The first file that some programs find, and others take for the contents of another, or "". If that can also
        be without meaning harm, there must be a right header in both places where they go on, as doesn't happen by
        chance."""
        both = {fork for fork in self._forks if fork.doubt == SURE or
                (all if fork.doubt == STRICT else any)(at in self._sound for at in fork[:2])}
        careless = any(fork.high not in self._sound for fork in both if fork.doubt == CARELESS)
        for fork in sorted(both):
            if not (fork.doubt == CARELESS and careless):
                n = bisect_left(self._things, (fork.low, ""))
                if n < len(self._things) and self._things[n][0] < fork.high:
                    return f'"{short(self._things[n][1])}" stands in what some programs take for the contents of ' \
                           f'"{short(fork.name)}"'
        n = bisect_left(self._things, (self._aside, ""))
        if self._aside > self.lead and n < len(self._things) and self._things[n][0] not in self._main:
            return f'7-Zip takes the archive to start at "{short(self._things[n][1])}", and other programs don\'t'
        return ""

    def _others(self) -> str:
        """Add the files that npm and Python find, as they go by rules of their own. Gives the first one that no other
        program finds or that others give other contents, or ""."""
        def where(start: int, size: int, parts: tuple) -> tuple:        # and what is in it, by its parts or its end
            if not all(length for _, length in parts):
                parts = tuple(part for part in parts if part[1])
            return start, parts or min(start + size, len(self.data))

        known: dict[tuple, set[str]] = {}
        for file in self.files:
            endings = known.setdefault(where(file.start, file.size, file.parts), set())
            endings.update(split(name).ending for name in file.names)
        places, new, other = {start for start, _ in known}, {}, ""
        for program, read in (("npm", npm.files), ("Python", pytar.files)):
            self.left, last = WORK, {}
            files, links = read(self.data, self._spend)
            self.links.update((Link(*link), None) for link in links)
            # In the order of their places, as they can be there many times: no row of zeros is gone through twice then.
            for name, start, size, parts in sorted(files, key=itemgetter(1)):
                if parts and not self._spend(100 * len(parts)):
                    break
                name, place = name.rstrip("/"), where(start, size, parts)
                if not parts and self._something(start) >= place[1]:
                    continue                                                    # it is empty, or full of zeros
                if start not in places or start - BLOCK in self._behind:
                    if name in last and self._again(*last[name], *place):
                        continue
                    new.setdefault(start, (short(name), {}))[1][program] = None
                elif place not in known:
                    other = other or f'{program} gives "{short(name)}" other contents than other programs'
                if not parts:
                    last[name] = place
                endings = known.setdefault(place, set())
                if split(name).ending not in endings:
                    endings.add(split(name).ending)
                    self._add([name], start, size, *((parts, max(size, *map(sum, parts)), True) if parts else ()))
        for name, programs in new.values():
            find = "find" if len(programs) > 1 else "finds"
            return f'{" and ".join(programs)} {find} "{name}" in it, and other programs don\'t'
        return other

    def _again(self, before: int, its_end: int, start: int, end) -> bool:
        """It is the same file once more, or the start of it at the end of the archive. Some old programs wrote what was
        still in their buffer behind the end."""
        return type(end) is int and (end - start == its_end - before or end == len(self.data)) and \
            self._spend(end - start) and self.data[start:end] == self.data[before:min(its_end, before + end - start)]

    def findings(self) -> list:
        out = []
        if self.differs:
            out.append(analysis.Finding("archive", DIFFERS, 4, self.differs))
        if self.odd:
            out.append(analysis.Finding("archive", ODD, 1, f"it has {', '.join(self.odd)}; read all the same"))
        return out

    def hidden(self) -> Iterator[tuple[str, int, int]]:
        """What stands in place of more files, if a program opens that: its kind, where it is, and its end. An archive
        at the end of the data is found even if something else is in front of it."""
        for start, end in self.others:
            piece, last = self.data[start:end], end == len(self.data)
            kind = analysis.detect_type(piece)
            if kind in ("data", "tar") or kind in media.TYPES:          # files of another tar archive are read as well
                for kind, lead in (("zip", zips.lead), ("rar", rar.lead)) if last else ():
                    if at := lead(piece):
                        yield kind, start + at, end
                        break
            elif last and len(piece) >= media.MIN_TAIL or kind in HIDES:
                yield kind, start, end

    def contents(self, file: File) -> bytes:
        """Without what is missing at the end. Holes are filled with zeros."""
        if not file.parts:
            return self.data[file.start:file.start + file.size]
        out, at = bytearray(file.real), file.start
        for place, size in file.parts:
            part = self.data[at:at + size]
            out[place:place + len(part)] = part
            at += size if file.dense else _blocks(size)
        return bytes(out)


def _on(told: _Told) -> _Told:
    """What is still known at the next header."""
    return _Told(all=told.all, every=told.all)


def _number(field: bytes) -> int:
    m = _NUMBER.fullmatch(field)
    return int(m[1], 8) if m else _gnus_size(field) or _libarchives_size(field) or 0


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    archive, lim = Tar(data), budget.limits
    for finding in archive.findings():
        yield Member("", finding=finding)
    if archive.stopped:
        yield Member("", note=archive.stopped)
    files = list(archive.files)
    if len(files) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(files)} members scanned")
        files = files[:lim.max_members]
    for file in files:
        name, *others = file.names
        member = Member(name or "(no name)")
        cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
        if file.parts and file.real > cap:
            continue                                    # it is read without its holes as well
        size = file.real if file.parts else min(file.size, len(data) - file.start)
        if size > cap:
            too_large(member, size, len(data), budget)
        else:
            budget.take(size)
            member.data = archive.contents(file)
            if size < file.size and not file.parts:
                member.damage = f"{PARTLY} its first {size:,} bytes could be read"
        yield member
        for other in others:
            # The ending of a name can decide what a file is, so it is scanned once more under this one.
            again = split(other).ending != split(name).ending and member.data is not None and budget.take(size)
            yield Member(other, member.data if again else None, damage=member.damage if again else "")
    links = list(archive.links)
    if len(links) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(links)} links followed")
    for link in links[:lim.max_members]:
        yield Member(link.name, link=link)
    for kind, start, end in archive.hidden():
        size, words = end - start, analysis.PROGRAM_WORDS.get(kind, kind)
        if kind in HIDES:
            # Disk images hold many archives, with anything between them.
            yield Member("", finding=analysis.Finding("archive", HIDDEN, 1 if archive.lead else 3,
                                                      f"{words}, {size:,} bytes"))
        member = Member("after-end-of-archive" + _ENDINGS.get(kind, f".{kind}"))
        if size > min(lim.max_member_bytes, lim.max_total_bytes - budget.used):
            too_large(member, size, len(data), budget)
        else:
            budget.take(size)
            member.data = data[start:end]
        yield member
