"""The names of the functions a Windows program takes from other files, and of those it offers to them.

Both tables are lists of addresses. In a file made for it, very many entries can point at the same names or lists, so each
place is read once, and no more than MAX_ENTRIES in all. Whatever can't be read is left out.
"""
from __future__ import annotations

import re
import struct
from bisect import bisect_right

import ordlookup                # part of pefile: names of functions that are imported by their number

MAX_ENTRIES = 200_000           # of one of the tables
MAX_NAME = 512                  # characters
_NAME = re.compile(rb"[!-~]{1,%d}" % MAX_NAME)


class _Image:
    """The bytes of a program by their addresses in memory."""

    def __init__(self, pe, data: bytes):
        self.pe, self.data, self.names = pe, data, {}
        self.parts = []
        for s in pe.sections:
            start = s.get_PointerToRawData_adj()
            self.parts.append((s.get_VirtualAddress_adj(), start, s.PointerToRawData + s.SizeOfRawData - start))
        self.parts.sort(key=lambda part: part[0])
        self.starts = [part[0] for part in self.parts]

    def place(self, address: int) -> int | None:
        i = bisect_right(self.starts, address) - 1
        if i < 0:
            return address              # the headers are in memory, too
        start, at, size = self.parts[i]
        return at + address - start if address - start < size else None

    def numbers(self, address: int, count: int) -> tuple:
        """`count` numbers of 4 bytes, or none at all."""
        at = self.place(address)
        return struct.unpack_from(f"<{count}I", self.data, at) if at is not None and at + 4 * count <= len(self.data) else ()

    def name(self, address: int) -> str:
        if address not in self.names:
            at = self.place(address)
            m = _NAME.match(self.data, at) if at is not None else None
            ends = m and (m.end() - at == MAX_NAME or self.data[m.end():m.end() + 1] == b"\0")
            self.names[address] = m[0].decode("ascii") if ends else ""
        return self.names[address]

    def table(self, n: int) -> int:
        """The address of one of the tables that the header names; 0: it has none."""
        tables = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        return tables[n].VirtualAddress if n < len(tables) else 0


def imported(pe, data: bytes) -> set[str]:
    """The functions a program takes from other files. One known only by its number is "mfc42.dll#1168"."""
    image, out, read = _Image(pe, data), set(), set()
    header = pe.OPTIONAL_HEADER
    wide = 8 if header.Magic == 0x20B else 4
    left, entry = MAX_ENTRIES, image.table(1)
    while entry and left > 0 and (fields := image.numbers(entry, 5)):
        names, _time, _forwarder, file, functions = fields
        if not file or not functions:
            break
        entry, left, file = entry + 20, left - 1, image.name(file).lower()
        # Windows reads the names from the first list. Old tools leave it out: then they are in the one it fills in.
        first = image.place(names) if header.SizeOfHeaders <= names < header.SizeOfImage else None
        for at in (first, image.place(functions)):
            before = left
            while at is not None and (at, file) not in read and left > 0:
                read.add((at, file))
                value = int.from_bytes(data[at:at + wide], "little")
                if not value:
                    break
                at, left = at + wide, left - 1
                if value >> (8 * wide - 1):
                    known = ordlookup.ordLookup(file.encode(), value & 0xFFFF)
                    out.add(known.decode() if known else f"{file}#{value & 0xFFFF}")
                else:
                    out.add(image.name((value & 0x7FFFFFFF) + 2))
            if left < before:
                break
    return out - {""}


def exported(pe, data: bytes) -> set[str]:
    """The names of the functions that a program offers to others."""
    image = _Image(pe, data)
    at = image.table(0)
    count, names = (*image.numbers(at + 24, 1), *image.numbers(at + 32, 1)) if at else (0, 0)
    start = image.place(names)
    if not count or start is None:
        return set()
    count = min(count, MAX_ENTRIES, max(0, len(data) - start) // 4)
    return {image.name(address) for address in struct.unpack_from(f"<{count}I", data, start)} - {""}
