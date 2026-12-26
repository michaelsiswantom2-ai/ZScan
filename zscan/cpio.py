"""Cpio archives: what is inside the packages of the Mac's Installer, and what Linux' boot files and old Unix programs
use.

A cpio archive is a row of headers and files, up to an entry called TRAILER!!!. There are five kinds of headers. If
one of them is odd, 7-Zip stops, but libarchive (Windows' own tar.exe, macOS and BSD) and GNU cpio (Linux) go on, each
in its own way. So an odd archive is read twice:

- Both pass over junk in front of a header, but don't always find the same ones. A header with anything but digits in
  its numbers is junk for libarchive, while GNU cpio makes some number of them. In the oldest, binary kind of archive
  libarchive takes whatever comes next for a header, and GNU cpio looks for one.
- libarchive also reads headers of a similar kind. For GNU cpio they are junk.
- libarchive goes on behind an entry called TRAILER!!! if there is more in its name, behind a NUL.
- GNU cpio doesn't pass over what is in a folder or a device, and can find a file in there.

What has contents is a file, whatever its type says, but for a folder or a link: 7-Zip unpacks devices, and it and
libarchive unpack what has a type that they don't know. 7-Zip even makes a file of what has no name.

Files with the same number, on the same device, can be one file with several names. Whose contents that has in the end
is different again: 7-Zip gives a file without contents those of the next one that has some, and can make a file of a
link for that. If the headers say that a file has several names, libarchive writes the contents of each into the same
file, even those of a folder, and GNU cpio only those of one. So each is given as another name of all whose contents it
may have (a hard link, see links.py).
"""
from __future__ import annotations

import io
import lzma
import re
import struct
import zlib
from contextlib import suppress
from typing import BinaryIO, Callable, Iterator, NamedTuple

from . import links, zips
from .analysis import Finding
from .archives import Budget, Limits, Member, Work, gib

ODD = "Damaged or unusual cpio structure"
END = "TRAILER!!!"
LONGEST_NAME = 1 << 16          # what is given of a name
LONGEST_READ = 1 << 20          # libarchive goes no further if there is a longer one
PER_HEADER, PER_JUMP, PER_JUNK = 1000, 50, 8    # what it costs to look at a header, a place without one, and a byte
SKIPPED = "too large or archive size budget used up, skipped"
_CHUNK = 1 << 16
_FOLDER, _FILE, _LINK = 4, 8, 10
_EMPTY = 1, 2, 4, 6, 12         # pipes, devices, folders and sockets: GNU cpio takes it that there is nothing in them

_OLD = {b"\xc7\x71": "<", b"\x71\xc7": ">"}         # the marks of the binary kind, with the order of its bytes
_ODC, _NEW, _CRC, _AFIO = b"070707", b"070701", b"070702", b"070727"
# How long a header is, and what comes behind it and its name starts at a multiple of what.
_SIZES = {_ODC: (76, 1), _NEW: (110, 4), _CRC: (110, 4), _AFIO: (116, 1), **dict.fromkeys(_OLD, (26, 2))}
# Where its numbers are, and how many bits are in a digit: device, number, mode, names, named and size (see _Header).
_FIELDS = {_ODC: ((6, 12, 3), (12, 18, 3), (18, 24, 3), (36, 42, 3), (59, 65, 3), (65, 76, 3)),
           _NEW: ((62, 78, 4), (6, 14, 4), (14, 22, 4), (38, 46, 4), (94, 102, 4), (54, 62, 4)),
           _AFIO: ((6, 14, 4), (14, 30, 4), (31, 37, 3), (53, 61, 4), (86, 90, 4), (99, 115, 4))}
_FIELDS[_CRC] = _FIELDS[_NEW]
_DIGITS, _PLAIN = b"0123456789ABCDEF", {3: re.compile(rb"[0-7]*"), 4: re.compile(rb"[0-9A-Fa-f]*")}

# What libarchive reads in the same archive, the last digits of its marks, and how much it has to see to look for one:
# enough for each kind, and at the end of the archive enough for the shortest.
_ODCS = (re.compile(rb"0707(?:07[0-7]{70}|27[0-9A-Fa-f]{24}m[0-9A-Fa-f]{54}n[0-9A-Fa-f]{12}s[0-9A-Fa-f]{16}:)"), b"7",
         (116, 76))
_NEWS = re.compile(rb"07070[12][0-9A-Fa-f]{104}"), b"12", (110,)
_VALID = {_ODC: _ODCS, _AFIO: _ODCS, _NEW: _NEWS, _CRC: _NEWS}
# What GNU cpio looks for, and first of all.
_MARKS = {mark: re.compile(mark) for mark in (_ODC, _NEW, _CRC)} | dict.fromkeys(_OLD, re.compile(b"|".join(_OLD)))
_ANY = re.compile(b"|".join(_MARKS))
_NAME = re.compile(rb".*\0|[^\0-\x1f\x7f]+", re.S)


class _Header(NamedTuple):
    mark: bytes
    device: int
    number: int
    mode: int
    names: int              # how many the file has
    named: int              # the length of this one, with the NUL at its end
    size: int


class _Enough(Exception):
    """Why the rest isn't read."""


class _Ahead:
    """A stream that can be looked at before it is read."""

    def __init__(self, stream: BinaryIO, work: Work):
        self.stream, self.work = stream, work
        self.kept, self.at, self.before = b"", 0, 0     # what was read, where this is in it, and how much was before it

    def place(self) -> int:
        return self.before + self.at

    def spend(self, work: int) -> None:
        if not self.work.spend(work):
            raise _Enough

    def more(self, n: int) -> bool:
        """Reads up to n bytes more. Returns whether there are any."""
        parts, left = [self.kept[self.at:]], n
        while left and (part := self.stream.read(left)):
            parts.append(part)
            left -= len(part)
        self.kept, self.at, self.before = b"".join(parts), 0, self.before + self.at
        self.spend(n - left)
        return left < n

    def look(self, n: int, start: int = 0) -> bytes:
        """The next n bytes, or as many as there are, but for the first ones."""
        missing = self.at + n - len(self.kept)
        if missing > 0:
            self.more(max(missing, _CHUNK))
        return self.kept[self.at + start:self.at + n]

    def skip(self, n: int) -> None:
        while (beyond := self.at + n - len(self.kept)) > 0:
            self.at, n = len(self.kept), beyond
            if not self.more(min(max(n, _CHUNK), 1 << 20)):
                return
        self.at += n

    def find(self, what: re.Pattern) -> bool:
        """Goes to the next place that looks like this."""
        while not (found := what.search(self.kept, self.at)):
            self.at = max(self.at, len(self.kept) - 5)          # a mark can begin in what is there
            if not self.more(_CHUNK):
                return False
        self.at = found.start()
        return True

    def jump(self, what: re.Pattern, last: bytes, sizes: tuple[int, ...]) -> bool:
        """The same in libarchive's way: it looks at the last byte of a mark first, and can jump over one."""
        for size in sizes:
            more = True
            while more:
                kept, at, end, jumps = self.kept, self.at, len(self.kept) - size, 0
                while at <= end:
                    if (byte := kept[at + 5]) in last:
                        if what.match(kept, at):
                            break
                        at += 2
                    else:
                        at += 1 if byte == 48 else 6
                    jumps += 1
                self.at = at
                self.spend(PER_JUMP * jumps)
                if at <= end:
                    return True
                more = self.more(_CHUNK)
        return False


def _number(digits: bytes, bits: int, gnu: bool) -> int:
    """How libarchive reads a number (up to what is no digit), or GNU cpio (up to a NUL, or behind that)."""
    plain = _PLAIN[bits].match(digits)[0]
    if not gnu or len(plain) == len(digits):
        return int(plain or b"0", 1 << bits)
    value = 0
    for digit in digits.lstrip(b" ").partition(b"\0")[0].upper():
        value <<= bits
        if (n := _DIGITS.find(digit)) < 0:
            break
        value += n
    return value


def _header(data: bytes, mark: bytes, gnu: bool) -> _Header:
    if mark in _OLD:
        device, number, mode, names, named, high, low = struct.unpack_from(_OLD[mark] + "3H4xH6x3H", data, 2)
        return _Header(mark, device, number, mode, names, named, high << 16 | low)
    device, number, *rest = (_number(data[start:end], bits, gnu) for start, end, bits in _FIELDS[mark])
    if mark in (_NEW, _CRC):            # libarchive on Windows and macOS has less room for it: some are the same there
        device = (device >> 32 | device >> 24) & 0xFF, device & 0xFF00FF
    return _Header(mark, device, number, *rest)


def _mark(data: bytes) -> bytes:
    return data[:2] if data[:2] in _OLD else data[:6] if data[:6] in _SIZES else b""


def starts(data: bytes) -> bool:
    """Whether this is a cpio archive. Its mark is short, and can also be a date (070701), so one of the programs has to
    find something in it that has a name: one with an end, or for libarchive also one that can be a name without it."""
    first = _mark(data)
    if first in _VALID and _VALID[first][0].search(data):
        return True
    if first in _OLD or first and b"\0" in data:
        for gnu in False, True:
            ahead, reader = _Ahead(io.BytesIO(data), Work(len(data) + (1 << 26))), _Reader("", Budget(Limits()))
            with suppress(_Enough):
                if any(_NAME.fullmatch(raw) for _, raw in reader.headers(ahead, first, gnu)):
                    return True
    return False


class _Same:
    """Files with the same number, the headers of which say that it is a file with several names."""

    def __init__(self):
        self.files: dict[str, None] = {}
        self.full: dict[str, None] = {}         # those with contents,
        self.contents: set[tuple] = set()       # and these: many programs write them again for each name


class _Reader:
    def __init__(self, prefix: str, budget: Budget, work: Work | None = None):
        self.prefix, self.budget, self.most = prefix, budget, budget.limits.max_members
        self.label = prefix + "/" if prefix else ""
        self.work = work or Work(budget.limits.max_work_bytes)
        self.sure, self.ended = True, False     # nothing was odd so far, and up to the end
        self.odd: dict[str, None] = {}
        self.passed: list[str] = []             # what is only odd if there is something behind it
        self.seen: set[tuple] = set()
        self.files = 0
        self.links: set[links.Link] = set()
        self.firsts: dict[tuple, tuple] = {}    # the first file of several names by its number, and how many are left
        self.waiting: dict[tuple, list] = {}    # files without contents, by their number, and whether they are links
        self.same: dict[tuple, _Same] = {}

    def read(self, stream: BinaryIO, gnu: bool) -> Iterator[Member]:
        """What libarchive finds, or GNU cpio. 7-Zip finds nothing else than libarchive, but may stop earlier."""
        ahead, self.passed = _Ahead(stream, self.work), []
        first = _mark(ahead.look(6))
        if not first and not gnu:
            yield Member(self.prefix, note="not a cpio archive, not unpacked")
        for head, raw in self.headers(ahead, first, gnu):
            name, kind = links.text(raw), head.mode >> 12 & 15
            if name == END if gnu else raw[:-1] == END.encode():
                self.ended = name == END and not self.passed
                return
            path = self.label + ("" if name == "." else name[2:] if name.startswith("./") else name.lstrip("/"))
            if name == END:
                self.passed.append("an entry that only looks like its end")
            if head.size and kind in _EMPTY:
                self.sure = False
            other = "" if gnu else self.first(path, kind, head)
            # A folder can be another name of a file for libarchive, which writes what is in the folder into that file.
            if (kind != _FOLDER or other and path != self.label) and (head.size or name != END):
                if (place := (ahead.place(), path)) not in self.seen:
                    self.odd.update(dict.fromkeys(self.passed or ["files that only GNU cpio finds"] * gnu))
                    self.seen.add(place)
                    yield from self.file(path, kind, head, ahead, other)
                self.passed = []

    def headers(self, ahead: _Ahead, first: bytes, gnu: bool) -> Iterator[tuple[_Header, bytes]]:
        """Each header, and the name behind it. What is in the file comes next; it is passed over if nobody reads it."""
        if gnu:
            if not ahead.find(_ANY):
                return
            first = _mark(ahead.look(6))
        while head := self.header(ahead, first, gnu):
            (start, fill), most = _SIZES[head.mark], min(head.named, LONGEST_NAME)
            raw = ahead.look(start + most, start)
            if len(raw) < most or head.named > LONGEST_READ and not gnu:
                return
            ahead.skip(start + head.named + -(start + head.named) % fill)
            end = ahead.place() + head.size + -head.size % fill
            if not gnu or raw[-1:] == b"\0":
                yield head, raw
            if not gnu or head.mode >> 12 & 15 not in _EMPTY:
                ahead.skip(end - ahead.place())

    def header(self, ahead: _Ahead, first: bytes, gnu: bool) -> _Header | None:
        """The next one. The first in the archive says which can follow."""
        place, mark = ahead.place(), first
        ahead.spend(PER_HEADER)
        if gnu:
            if not ahead.find(_MARKS[first]):
                return None
            ahead.spend(PER_JUNK * (ahead.place() - place))
        elif first in _VALID:
            if not ahead.jump(*_VALID[first]):
                return None
        elif first:                                 # this kind is not looked for
            while (data := ahead.look(_SIZES[first][0])) and not any(data):
                ahead.spend(PER_HEADER)
                ahead.skip(len(data))
            if data[:2] != first:
                self.passed.append("headers without their mark")
        else:
            return None
        if ahead.place() != place:
            self.passed.append("something else in front of a header")
        if gnu or first in _VALID:
            mark = _mark(ahead.look(6))
            if mark != first:
                self.passed.append("headers of several kinds")
        data = ahead.look(_SIZES[mark][0])
        return _header(data, mark, gnu) if len(data) == _SIZES[mark][0] else None

    def first(self, path: str, kind: int, head: _Header) -> str:
        """What libarchive makes this another name of, if both say that they have several: the first with its number,
        unless that is a folder or has no name. It counts how many there are, and then starts again."""
        if head.names < 2:
            return ""
        key = head.device, head.number
        name, left = self.firsts.pop(key, ("" if kind == _FOLDER or path == self.label else path, head.names))
        if left > 1:
            self.firsts[key] = name, left - 1
        return name

    def file(self, path: str, kind: int, head: _Header, ahead: _Ahead, first: str) -> Iterator[Member]:
        if self.files == self.most:
            raise _Enough(f"only the first {self.most} files{f' of {self.prefix}' if self.prefix else ''} scanned")
        self.files += 1
        lim, link, body, damage = self.budget.limits, None, b"", ""
        if head.size:
            cap = min(lim.max_member_bytes, lim.max_total_bytes - self.budget.used)
            most = min(head.size, max(cap + 1, links.ENOUGH))
            body = ahead.look(most)
            if len(body) < most:
                damage = f"{zips.PARTLY} its first {len(body):,} bytes could be read"
            elif kind == _LINK and (target := links.target(body)):      # 7-Zip makes a file of a long one
                link = links.Link(path, target, file=head.size >= links.LONGEST_TARGET)
            if link and not link.file:
                yield Member(path, link=link)
            elif len(body) > cap:
                yield Member(path, note=SKIPPED, link=link)
                return
            else:
                self.budget.take(len(body))
                yield Member(path, body, damage=damage, link=link)
        elif kind == _FILE and path != self.label:
            yield Member(path, b"")
        if first:
            yield from self.other(path, first)
        yield from self.others(path, kind, link is not None, head, body, damage)

    def others(self, path: str, kind: int, link: bool, head: _Header, body: bytes, damage: str) -> Iterator[Member]:
        """Which others get the contents of this one, or the other way round. link: programs make a link of it."""
        key = head.device, head.number
        if head.size:
            yield from self.waited(self.waiting.pop(key, []), path, link, body, damage)
        else:
            self.waiting.setdefault(key, []).append((path, kind == _LINK))
        if head.names < 2 or kind == _LINK or path == self.label or len(self.links) > self.most:
            return
        same = self.same.setdefault(key, _Same())
        if path not in same.files:
            for name in same.full:
                yield from self.other(path, name)
            same.files[path] = None
        if body and (len(body), hash(body)) not in same.contents and path not in same.full:
            for name in same.files:
                yield from self.other(name, path)
            same.full[path] = None
        same.contents.add((len(body), hash(body)))

    def waited(self, names: list, path: str, link: bool, body: bytes, damage: str) -> Iterator[Member]:
        """What 7-Zip makes of files without contents, and of the next one with their number that has some. All become
        names of the first of them: of a link if it is one and this can be a target, or else of a file."""
        target = links.text(body) if len(body) < links.LONGEST_TARGET else ""
        linked = bool(names and names[0][1] and target)
        for name, empty_link in names + [(path, False)] * (not link):
            if linked or empty_link and target:
                yield Member(name, link=links.Link(name, target))
        file = "" if link else path
        for name, empty_link in names:
            if empty_link and linked:
                continue
            if file not in ("", self.label):
                yield from self.other(name, file)
            elif self.budget.take(len(body)):           # this one isn't found by its name
                yield Member(name, body, damage=damage)
                file = name
            else:
                yield Member(name, note=SKIPPED)
        if target and file and not linked and b"\0" in body:        # this link, too. Without a NUL it stays one
            yield from self.other(path, file)

    def other(self, name: str, file: str) -> Iterator[Member]:
        """This can be another name of that file."""
        link = links.Link(name, file, True)
        if self.label not in (name, file) and name != file and link not in self.links and len(self.links) <= self.most:
            self.links.add(link)
            if len(self.links) > self.most:
                yield Member("", note=f"only the first {self.most} links followed")
            else:
                yield Member(name, link=link)


def members(source: Callable[[], BinaryIO], prefix: str, budget: Budget, work: Work | None = None) -> Iterator[Member]:
    """The files and links in an archive that can be read twice. They are named prefix/path. `work` is what may be done
    for this one and others."""
    reader = _Reader(prefix, budget, work)
    try:
        with source() as stream:
            yield from reader.read(stream, gnu=False)
        if not (reader.sure and reader.ended and not reader.odd):
            with source() as stream:
                yield from reader.read(stream, gnu=True)
    except _Enough as e:
        yield Member("", note=str(e) or f"{prefix or 'cpio'}: stopped after unpacking "
                                        f"{gib(budget.limits.max_work_bytes)}; the rest is not scanned")
    except (ValueError, EOFError, OSError, struct.error, lzma.LZMAError, zlib.error) as e:
        yield Member("", note=f"{prefix or 'cpio'}: unreadable from here on ({type(e).__name__}: {e})")
    if reader.odd:
        yield Member("", finding=Finding("archive", ODD, 1, f"it has {', '.join(reader.odd)}; read all the same"))
