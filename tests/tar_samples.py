"""Tar archives built by hand, with harmless contents. The headers can be as odd as a test needs.

GNU tar 1.35, bsdtar 3.7.2 and 7-Zip 23.01 were used to see what they make of the ones here.
"""
USTAR, GNU, OLD = b"ustar\x0000", b"ustar  \0", bytes(8)        # the mark in a header; the first archives had none
END = bytes(1024)
BLOCK = 512


def head(name: str | bytes, size: int = 0, kind: str = "0", link: str = "", magic: bytes = USTAR, prefix: str = "",
         put: dict | None = None, check: bytes | None = None) -> bytes:
    """`put` sets other fields, {place: bytes}, and `check` the checksum, which is right otherwise."""
    h = bytearray(BLOCK)
    fields = {0: name if isinstance(name, bytes) else name.encode(), 100: b"0000644\0", 108: b"0001750\0",
              116: b"0001750\0", 124: b"%011o\0" % size, 136: b"14000000000\0", 156: kind.encode(), 157: link.encode(),
              257: magic, 345: prefix.encode(), **(put or {})}
    for at, value in fields.items():
        h[at:at + len(value)] = value
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h) if check is None else check
    assert len(h) == BLOCK
    return bytes(h)


def pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % BLOCK)


def entry(name: str | bytes, data: bytes = b"", kind: str = "0", size: int | None = None, **more) -> bytes:
    """`size` is what the header says, if that isn't the size of the data."""
    return head(name, len(data) if size is None else size, kind, **more) + pad(data)


def record(key: str, value) -> bytes:
    """One line of a pax header: b"14 path=a.txt\\n" says itself how long it is."""
    rest = b" %s=%s\n" % (key.encode(), value if isinstance(value, bytes) else str(value).encode())
    n = len(rest)
    while len(str(n)) + len(rest) != n:
        n = len(str(n)) + len(rest)
    return b"%d" % n + rest


def pax(records: dict | bytes, kind: str = "x") -> bytes:
    """What stands in front of an entry to say more about it than a header can (kind g: about all that follow)."""
    lines = records if isinstance(records, bytes) else b"".join(record(k, v) for k, v in records.items())
    return entry("PaxHeaders/x", lines, kind)


def long(text: str, kind: str = "L") -> bytes:
    """GNU tar's way to give the entry behind it a long name (kind K: a long link target)."""
    return entry("././@LongLink", text.encode() + b"\0", kind, magic=GNU)


def sparse(name: str, parts: list[tuple[int, int]], real: int, data: bytes, more: list | None = None) -> bytes:
    """GNU tar's old way to leave out the holes of a file: `parts` says where the data go, as (place, length), and
    `more` in blocks of their own behind the header."""
    where = b"".join(b"%011o\0%011o\0" % part for part in parts)
    put = {386: where, 482: b"\1" if more else b"\0", 483: b"%011o\0" % real}
    blocks = b"".join(b"".join(b"%011o\0%011o\0" % part for part in block).ljust(504, b"\0")
                      + (b"\1" if n < len(more or ()) else b"\0").ljust(8, b"\0") for n, block in enumerate(more or (), 1))
    return head(name, len(data), "S", magic=GNU, put=put) + blocks + pad(data)


def tar(*entries: bytes, end: bytes = END) -> bytes:
    return b"".join(entries) + end
