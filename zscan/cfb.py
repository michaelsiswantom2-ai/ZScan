"""OLE compound files (MS-CFB): the container of Office 97-2003 documents, macro projects, embedded objects, Outlook's
saved mails and installer packages.

Such a file is a small file system: sectors, a table that says for each sector which one follows, and a directory of
storages (folders) and streams (files). The files may be damaged or hostile, and a scanner must not give up on what
Windows still opens. So what is here is read, whatever the header says about sizes and counts; the time and the memory
that takes grow only with the size of the file: chains of sectors may go in a circle, streams may share their sectors,
and the entries of the directory may form a list of thousands instead of a balanced tree.
"""
from __future__ import annotations

import struct
import sys
import uuid
from array import array
from collections.abc import Iterator

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_DEPTH = 32                              # storages in storages; a mail in a mail needs two for each
_STORAGE, _STREAM = 1, 2                    # what an entry of the directory is
_END, _FREE = 0xFFFFFFFE, 0xFFFFFFFF        # behind the last sector of a chain; a sector that is not used
_CUTOFF = 4096                              # streams under this size are kept together in one, in sectors of 64 bytes
_ENTRY = struct.Struct("<64sHBxIII16s20xIII")


class CfbError(ValueError):
    """What is no compound file, or can't be read from it."""


class Entry:
    """A storage or a stream."""
    __slots__ = ("name", "above", "streams", "storages", "_names", "_class", "_first", "_size", "_file")

    def __init__(self, file: _Sectors, name: str, above: str, clsid: bytes, first: int, size: int):
        self.name, self.above = name, above                 # above: the path of the storage it is in
        self.streams: list[Entry] = []                      # what is in a storage, by name
        self.storages: list[Entry] = []
        self._names: dict[tuple, Entry] = {}
        self._class, self._first, self._size, self._file = clsid, first, size, file

    @property
    def path(self) -> str:
        return f"{self.above}/{self.name}" if self.above else self.name

    @property
    def clsid(self) -> str:
        """The class of the object that a storage holds, "" if it names none."""
        return str(uuid.UUID(bytes_le=self._class)).upper() if any(self._class) else ""

    def stream(self, name: str) -> Entry | None:
        return self._names.get((_STREAM, *_key(name)))

    def storage(self, name: str) -> Entry | None:
        return self._names.get((_STORAGE, *_key(name)))

    def walk(self) -> Iterator[Entry]:
        """This storage and all in it."""
        todo = [self]
        while todo:
            yield (storage := todo.pop())
            todo += reversed(storage.storages)

    @property
    def size(self) -> int:
        """The size of a stream: what the file says, but no more than it can hold."""
        return min(self._size, max(_CUTOFF - 1, self._file.count * self._file.sector))

    def read(self, most: int | None = None) -> bytes:
        """What is in a stream, or the first bytes of it."""
        size = self.size if most is None else min(self.size, most)
        return self._file.stream(self._first, size, self._size < _CUTOFF)


class CompoundFile:
    def __init__(self, data: bytes):
        self._file = file = _Sectors(data)
        directory = file.join(file.chain(file.table, struct.unpack_from("<I", data, 48)[0], file.count))
        if len(directory) < 128:
            raise CfbError("no directory")
        first, size = struct.unpack_from("<II", directory, 116)
        self.root = Entry(file, "", "", directory[80:96], first, size)
        file.small_first = first
        self._read_tree(directory)

    @property
    def damaged(self) -> bool:
        """Whether parts of the file were missing, as far as it was read."""
        return self._file.damaged

    def _read_tree(self, data: bytes) -> None:
        """Every entry counts for one storage: the one that is nearest to the top."""
        seen = bytearray(len(data) // 128)
        seen[0] = 1
        level = [(self.root, struct.unpack_from("<I", data, 76)[0])]
        for _ in range(MAX_DEPTH):
            level = [found for storage, child in level for found in self._read_storage(data, storage, child, seen)]
            if not level:
                return
        self._file.damaged = True

    def _read_storage(self, data: bytes, storage: Entry, child: int, seen: bytearray) -> list[tuple[Entry, int]]:
        """Reads the entries of a storage, and returns the storages among them that hold something.
        They form a tree: what is less than an entry is on its left, what is more on its right. Windows finds a name by
        going down from the top, so of two entries with the same name it takes the one that is on this way: the one
        whose name lies between those of the entries above, where the way turned left or right."""
        above, long = storage.path, self._file.sector == 4096
        found: list[tuple[Entry, int]] = []
        todo: list[tuple] = [(child, None, None)]
        while todo:
            n, low, high = todo.pop()
            if n >= len(seen) or seen[n]:
                continue
            seen[n] = 1
            raw, length, kind, left, right, child, clsid, first, size, upper = _ENTRY.unpack_from(data, n * 128)
            name = raw[:max(0, min(length, 64) - 2)].decode("utf-16-le", "replace")
            key = _key(name)
            right_of, left_of = low is None or low < key, high is None or key < high
            todo += (right, key if right_of else low, high), (left, low, key if left_of else high)
            if kind not in (_STORAGE, _STREAM):
                continue
            # In files with short sectors the upper half of the size may hold anything.
            entry = Entry(self._file, name, above, clsid, first, size | upper << 32 if long else size)
            (storage.streams if kind == _STREAM else storage.storages).append(entry)
            if right_of and left_of:
                storage._names[kind, *key] = entry
            else:
                storage._names.setdefault((kind, *key), entry)
            if kind == _STORAGE and child < len(seen):
                found.append((entry, child))
        for entries in (storage.streams, storage.storages):
            entries.sort(key=lambda e: e.name)
        return found


def _key(name: str) -> tuple[int, str]:
    """What the entries of a storage are ordered by, and found by: the length of the name, and then its capitals."""
    return len(name.encode("utf-16-le", "replace")), name.upper()


class _Sectors:
    """The sectors of a file, and the tables that say in which of them a stream is kept."""

    def __init__(self, data: bytes):
        if data[:8] != MAGIC or len(data) <= 512:
            raise CfbError("no OLE file")
        shift, small_shift = struct.unpack_from("<HH", data, 30)
        if not 7 <= shift <= 16:
            raise CfbError("sectors of an impossible size")
        self.data, self.sector = data, 1 << shift
        self.small_sector = 1 << small_shift if small_shift < 12 else 64
        self.count = (len(data) - 1) // self.sector         # of those behind the header, which takes one as well
        self.left = 16 * len(data) + (1 << 20)              # so much may be read from it
        self.damaged = False
        self.small_first = _END                             # where the streams under 4,096 bytes are
        self.small: tuple[bytes, array] | None = None
        self.table = self._read_table()

    def join(self, sectors: list[int]) -> bytes:
        size = self.sector
        return b"".join([self.data[(n + 1) * size:(n + 2) * size] for n in sectors])

    def _read_table(self) -> array:
        """The table of sectors. It is kept in sectors itself, whose numbers are in the header and in a chain of more."""
        table, wanted = bytearray(), self.count * 4
        *numbers, more = struct.unpack("<110I", self.data[76:512] + self.data[68:72])
        while True:
            for n in numbers:
                piece = b""
                if n < self.count:
                    piece = self.join([n])
                elif n != _FREE and n != _END:
                    self.damaged = True
                table += piece.ljust(self.sector, b"\xff")
                if len(table) >= wanted:                    # it needs no more, also if the list goes on or in a circle
                    return _numbers(table[:wanted])
            if more >= self.count:
                return _numbers(table)
            *numbers, more = _numbers(self.join([more]).ljust(self.sector, b"\xff"))

    def chain(self, table: array, n: int, most: int) -> list[int]:
        """The numbers of the sectors from one on, at most so many: a chain can go in a circle."""
        found: list[int] = []
        while len(found) < most:
            if n >= len(table):
                self.damaged |= n != _END
                break
            found.append(n)
            n = table[n]
        return found

    def stream(self, first: int, size: int, small: bool) -> bytes:
        self.left -= size
        if self.left < 0:
            raise CfbError("its streams share their sectors: the rest was not read")
        if not small:
            return self.join(self.chain(self.table, first, -(-size // self.sector)))[:size]
        if self.small is None:
            start, = struct.unpack_from("<I", self.data, 60)
            table = _numbers(self.join(self.chain(self.table, start, self.count)))
            self.small = self.join(self.chain(self.table, self.small_first, self.count)), table
        data, table = self.small
        unit = self.small_sector
        return b"".join([data[n * unit:(n + 1) * unit] for n in self.chain(table, first, -(-size // unit))])[:size]


def _numbers(data: bytes | bytearray) -> array:
    numbers = array("I", bytes(data[:len(data) // 4 * 4]))
    if sys.byteorder == "big":
        numbers.byteswap()
    return numbers
