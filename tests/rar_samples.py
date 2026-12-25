"""RAR archives built by hand from RARLAB's description of the format, with harmless contents.

The names and headers can be as odd as a test needs. UnRAR 7.0 was used to check that it reads the
ones made here the same way. Compressed contents can't be made here, so the packed bytes of LINES
are taken from the real archives in data/rar.
"""
import struct
import zlib
from pathlib import Path
from typing import NamedTuple

REAL = Path(__file__).parent / "data" / "rar"
FIVE = b"Rar!\x1a\x07\x01\x00"
OLD = b"Rar!\x1a\x07\x00"
STREAM = b"STM"

# The same text, packed by RAR 5 and RAR 3 as the only file, and as the next one of a solid archive.
LINES = "".join(f"{i:03}\n" for i in range(512)).encode()
PACKED5, NEXT5 = (REAL / "rar5-solid.rar").read_bytes()[57:115], (REAL / "rar5-solid.rar").read_bytes()[148:161]
PACKED3, NEXT3 = (REAL / "rar3-solid.rar").read_bytes()[64:156], (REAL / "rar3-solid.rar").read_bytes()[200:214]
NORMAL = 3 << 7             # RAR 5's compression word: method 3, and a window of 128 KB, doubled by each step of WINDOW
WINDOW = 1 << 10
SOLID = 0x40


class Block(NamedTuple):
    head: bytes
    data: bytes = b""

    def __bytes__(self):
        return self.head + self.data


# ---------------------------------------------------------------- RAR 5

def number(n: int, width: int = 1) -> bytes:
    """RAR 5's way to write a number: 7 bits in a byte, the lowest first. `width` adds idle bytes."""
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n or len(out) + 1 < width else 0))
        if not n and len(out) >= width:
            return bytes(out)


def record(kind: int, body: bytes = b"") -> bytes:
    """One record of a header's extra area."""
    return number(len(number(kind)) + len(body)) + number(kind) + body


def block5(kind: int, fields: bytes = b"", data: bytes | None = None, flags: int = 0, extra: bytes = b"",
           crc: int | None = None) -> Block:
    """`crc` replaces the header's own checksum."""
    flags |= (1 if extra else 0) | (2 if data is not None else 0)
    body = (number(kind) + number(flags) + (number(len(extra)) if extra else b"")
            + (number(len(data)) if data is not None else b"") + fields + extra)
    head = number(len(body)) + body
    return Block(struct.pack("<I", zlib.crc32(head) if crc is None else crc) + head, data or b"")


def file5(name: str | bytes, data: bytes = b"", *, packed: bytes | None = None, info: int = 0, size: int | None = None,
          kind: int = 2, flags: int = 0, extra: bytes = b"", host: int = 0, about: int = 4, area: bool = True,
          crc: int | None = None, head_crc: int | None = None) -> Block:
    """A file with these contents, stored, or compressed when `packed` gives the packed bytes."""
    raw = name.encode("utf-8") if isinstance(name, str) else name
    check = struct.pack("<I", zlib.crc32(data) if crc is None else crc)
    fields = (number(about) + number(len(data) if size is None else size) + number(0x20)
              + (b"time" if about & 2 else b"") + (check if about & 4 else b"")
              + number(info) + number(host) + number(len(raw)) + raw)
    return block5(kind, fields, (data if packed is None else packed) if area else None, flags, extra, head_crc)


def folder5(name: str, *inside: Block, **kw) -> Block:
    """A folder. RAR gives it no data, which is what these blocks inside are."""
    return file5(name, packed=b"".join(map(bytes, inside)), **{"area": bool(inside), "about": 1, **kw})


def lines5(name: str = "lines.txt", times: int = 1, **kw) -> Block:
    """LINES, compressed. Several `times`: the same packed block again and again. Only the last one is marked as the
    last, in the 7th bit of its first byte, and the second byte is a checksum."""
    first = bytes((PACKED5[0] ^ 0x40, PACKED5[1] ^ 0x40)) + PACKED5[2:]
    return file5(name, LINES * times, **{"packed": first * (times - 1) + PACKED5, "info": NORMAL | 3 * WINDOW, **kw})


def stream5(stream: str | bytes, data: bytes = b"", *, extra: bytes = b"", short: bool = False, **kw) -> Block:
    """An NTFS stream of the file before it. RAR 5.21 and older wrote its name's record one byte `short`."""
    raw = stream.encode("utf-8") if isinstance(stream, str) else stream
    name = number(1 + len(raw) - short) + number(7) + raw
    return file5(STREAM, data, extra=extra + name, **{"kind": 3, "flags": 0x24, **kw})


def link5(name: str, kind: int, target: str, make=file5, *args, **kw) -> Block:
    """1: Unix link, 2: Windows link, 3: junction, 4: hard link, 5: copy of another file."""
    raw = target.encode("utf-8")
    return make(name, *args, extra=record(5, number(kind) + number(0) + number(len(raw)) + raw), **kw)


LOCKED5 = record(1, number(0) + number(0) + bytes([15]) + bytes(32))        # what an encrypted file's header has


def rar5(*blocks: Block, main: Block | None = None, end: bool = True) -> bytes:
    return (FIVE + bytes(main or block5(1, number(0))) + b"".join(map(bytes, blocks))
            + (bytes(block5(5, number(0))) if end else b""))


def quick_open(blocks: list, copies: dict, *, locator: tuple = (1, 1), around: tuple = (b"", b""),
               front: bool = False, tail: bytes = b"", name: bytes = b"QO", **kw) -> bytes:
    """An archive with a quick-open record: `copies` says for some of the blocks, by number, which
    bytes the record has as the copy of their header (RAR writes a true copy), or (its length, bytes).
    A number below 0 stands for a place that far in front of the archive's main header.
    `locator`: the kind and flags of the main header's record that says where the quick-open record is. `around`: what
    stands in front of it and behind it.
    `front`: it stands in front of the archive, and not at its end, where RAR puts it. `tail`: what it has behind
    the copies. Copies in the place of a block stand for another main header, with a record of its own."""
    def main(where: int, locator: tuple = (1, 1), around: tuple = (b"", b"")) -> Block:
        place = record(locator[0], number(locator[1]) + number(where % (1 << 64), 5))
        return block5(1, number(0), extra=place.join(around))

    def listed(where: int, copies: dict, tail: bytes = b"", name: bytes = b"QO", **kw) -> Block:
        body = []
        for n, head in copies.items():
            length, head = head if isinstance(head, tuple) else (len(head), head)
            entry = number(0) + number((where - (at[n] if n >= 0 else n)) % (1 << 64)) + number(length) + head
            entry = number(len(entry)) + entry
            body += struct.pack("<I", zlib.crc32(entry)), entry
        return file5(name, b"".join(body) + tail, **{"kind": 3, "flags": 4, "about": 0, **kw})

    at = [len(main(-1 if front else 0, locator, around).head)]          # where the blocks are
    for b in blocks:
        at.append(at[-1] + len(bytes(main(0) if isinstance(b, dict) else b)))
    blocks, end = blocks[:], at[-1]
    for n, b in enumerate(blocks):
        if isinstance(b, dict):
            blocks[n] = main(end - at[n])
            blocks.append(listed(end, b))
            end += len(bytes(blocks[-1]))
    where = -len(FIVE) - len(bytes(listed(-1, copies, tail, name, **kw))) if front else end
    listed, first = listed(where, copies, tail, name, **kw), main(where, locator, around)
    return bytes(listed) + rar5(*blocks, main=first) if front else rar5(*blocks, listed, main=first)


# ---------------------------------------------------------------- RAR 1.5 to 4

def block3(kind: int, flags: int = 0, fields: bytes = b"", data: bytes = b"", crc: int | None = None) -> Block:
    head = struct.pack("<BHH", kind, flags, 7 + len(fields)) + fields
    return Block(struct.pack("<H", zlib.crc32(head) & 0xFFFF if crc is None else crc) + head, data)


def file3(name: str | bytes, data: bytes = b"", *, packed: bytes | None = None, method: int = 0, version: int = 29,
          size: int | None = None, high: tuple = (), kind: int = 0x74, flags: int = 0, host: int = 2, mode: int = 0x20,
          sub: bytes = b"", crc: int | None = None, head_crc: int | None = None) -> Block:
    """`high`: the upper halves of the packed size and of the size, which only files of 2 GB and more have."""
    raw = name.encode("ascii") if isinstance(name, str) else name
    body = data if packed is None else packed
    fields = struct.pack("<IIBIIBBHI", len(body), len(data) if size is None else size, host,
                         zlib.crc32(data) if crc is None else crc, 0, version, 0x30 + method, len(raw), mode)
    if high:
        fields, flags = fields + struct.pack("<II", *high), flags | 0x100
    return block3(kind, 0x8000 | flags, fields + raw + sub, body, head_crc)


def folder3(name: str, *inside: Block, **kw) -> Block:
    return file3(name, packed=b"".join(map(bytes, inside)), mode=0x10, **{"flags": 0xE0, **kw})


def lines3(name: str = "lines.txt", **kw) -> Block:
    return file3(name, LINES, **{"packed": PACKED3, "method": 3, "flags": 0x80, **kw})


def stream3(stream: str, data: bytes = b"", salt: bytes = b"", **kw) -> Block:
    return file3(STREAM, data, sub=stream.encode("utf-16-le") + salt, **{"kind": 0x7A, **kw})


def stream2(stream: str, packed: bytes = b"packed by RAR 2", kind: int = 0x105, crc: int | None = None) -> Block:
    """A stream as RAR 2 wrote it, always compressed. Another `kind`: access rights and the like."""
    raw = stream.encode("ascii")
    fields = struct.pack("<IHBIBBIH", len(packed), kind, 0, 100, 20, 0x33, 0, len(raw)) + raw
    return block3(0x77, 0x8000, fields, packed, crc)


def unicode3(name: str) -> dict:
    """The arguments for file3 that give a file a Unicode name: the plain one, then every letter as two bytes."""
    raw, units = name.encode("ascii", "replace") + b"\0\0", name.encode("utf-16-le")
    for at in range(0, len(units), 8):
        raw += b"\xaa" + units[at:at + 8]          # four times "two bytes follow"
    return {"name": raw, "flags": 0x200}


def rar3(*blocks: Block, flags: int = 0, end: bool = True) -> bytes:
    return (OLD + bytes(block3(0x73, flags, bytes(6))) + b"".join(map(bytes, blocks))
            + (bytes(block3(0x7B, 0x4000)) if end else b""))
