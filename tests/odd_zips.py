"""Zip archives with an odd or damaged structure, one trick each. Python's zipfile refuses most of
them, or reads only part; some of the programs people open such files with read on."""
import io
import struct
import zipfile

LOCAL, CENTRAL, END = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"


def layout(b) -> tuple[list, int]:
    """Where a zip's directory entries and its end record start."""
    end = b.rfind(END)
    count, _, at = struct.unpack_from("<HII", b, end + 10)
    out = []
    for _ in range(count):
        out.append(at)
        at += 46 + sum(struct.unpack_from("<HHH", b, at + 28))
    return out, end


def trick(fn):
    def apply(data: bytes) -> bytes:
        b = bytearray(data)
        fn(b, *layout(b))
        return bytes(b)
    return apply


def _own(b, at) -> int:
    """Where the entry listed at at starts."""
    return struct.unpack_from("<I", b, at + 42)[0]


def _add(b, end, n):
    """Count n more bytes in the directory's size."""
    struct.pack_into("<I", b, end + 12, struct.unpack_from("<I", b, end + 12)[0] + n)


def field(central: int, local: int, fmt: str, value, where: str = "both"):
    """Set a field of every entry: in the directory, in the entry's own header, or in both."""
    def apply(b, entries, end):
        for at in entries:
            own = _own(b, at)
            new = value(struct.unpack_from(fmt, b, at + central)[0]) if callable(value) else value
            if where != "local":
                struct.pack_into(fmt, b, at + central, new)
            if where != "central":
                struct.pack_into(fmt, b, own + local, new)
    return trick(apply)


def flag(bits: int, where: str = "both"):
    return field(8, 6, "<H", lambda v: v | bits, where)


def checksum(value, where="both"):
    return field(16, 14, "<I", value, where)


def packed(value, where="both"):
    return field(20, 18, "<I", value, where)


def size(value, where="both"):
    return field(24, 22, "<I", value, where)


def method(value, where="both"):
    return field(10, 8, "<H", value, where)


@trick
def one_new_version(b, entries, end):
    struct.pack_into("<H", b, entries[-1] + 6, 255)


@trick
def cut_extra_field(b, entries, end):
    at = entries[-1]
    n, x = struct.unpack_from("<HH", b, at + 28)
    struct.pack_into("<H", b, at + 30, x + 4)
    b[at + 46 + n + x:at + 46 + n + x] = b"\x99\x99\xff\xff"        # a part of 65,535 bytes that isn't there
    _add(b, end + 4, 4)


def name_not_utf8(data: bytes) -> bytes:
    """One more entry, with a name that says it is UTF-8 and isn't."""
    buf = io.BytesIO(data)
    with zipfile.ZipFile(buf, "a") as z:
        z.writestr("extra/PLACEHOLD", b"x")
    b = bytearray(buf.getvalue().replace(b"extra/PLACEHOLD", b"extra/\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7"))
    at = layout(b)[0][-1]
    struct.pack_into("<H", b, at + 8, 0x800)
    struct.pack_into("<H", b, _own(b, at) + 6, 0x800)
    return bytes(b)


@trick
def junk_in_directory(b, entries, end):
    b[end:end] = b"JUNK" * 16
    _add(b, end + 64, 64)


@trick
def junk_after_directory(b, entries, end):
    b[end:end] = b"JUNK" * 16


@trick
def other_names(b, entries, end):
    for at in entries:
        own = _own(b, at)
        n, = struct.unpack_from("<H", b, own + 26)
        b[own + 30:own + 30 + n] = b"x" * n


@trick
def own_magic(b, entries, end):
    for at in entries[1:]:
        own = _own(b, at)
        b[own:own + 2] = b"XX"


@trick
def short_directory(b, entries, end):
    """The end record gives the size of the last entry alone, but where the directory really starts."""
    struct.pack_into("<I", b, end + 12, end - entries[-1])


@trick
def no_end(b, entries, end):
    del b[end:]


@trick
def no_directory(b, entries, end):
    del b[entries[0]:]


@trick
def directory_cut_out(b, entries, end):
    del b[entries[0]:end]


@trick
def directory_zeroed(b, entries, end):
    b[entries[0]:end] = bytes(end - entries[0])


@trick
def end_points_nowhere(b, entries, end):
    struct.pack_into("<II", b, end + 12, 0x11111111, 0x22222222)


ENCRYPTED, PATCH, STRONG = 0x1, 0x20, 0x40

# Zips that zipfile can't open, or not every entry of; the rest of the structure is in order.
ODD = {
    "one-new-version": one_new_version,
    "new-version": field(6, 4, "<H", 255),
    "cut-extra-field": cut_extra_field,
    "name-not-utf8": name_not_utf8,
    "junk-in-directory": junk_in_directory,
    "junk-after-directory": junk_after_directory,
    "far-from-the-end": lambda data: data + bytes(100_000),
    "patch": flag(PATCH),
    "strong": flag(STRONG),
    "locked-in-directory-only": flag(ENCRYPTED, "central"),
    "other-names": other_names,
    "other-methods": method(0x2525, "local"),
    "called-stored-in-directory": method(zipfile.ZIP_STORED, "central"),
    "own-magic": own_magic,
    "short-directory": short_directory,
}
# Programs have to repair these before they can open them, as Word does.
DAMAGED = {
    "no-end": no_end,
    "no-directory": no_directory,
    "directory-cut-out": directory_cut_out,
    "directory-zeroed": directory_zeroed,
    "end-points-nowhere": end_points_nowhere,
    "first-magic": lambda data: b"XX" + data[2:],
    "in-front": lambda data: b"\x01\x02junk\x00\xff" * 50 + data,
    "text-in-front": lambda data: b"Dear customer, please see below. " * 200 + data,
}
# Wrong numbers about an entry's data; the data itself is in order.
WRONG = {
    "checksum": checksum(0x12345678),
    "checksum-in-directory": checksum(0x12345678, "central"),
    "size-small": size(10),
    "size-zero": size(0),
    "size-big": size(lambda n: n + 5000),
    "size-in-directory-small": size(10, "central"),
    "packed-small": packed(lambda n: min(n, 10)),
    "packed-zero": packed(0),
    "packed-in-directory-small": packed(lambda n: min(n, 10), "central"),
    "packed-in-header-small": packed(lambda n: min(n, 10), "local"),
    "called-stored": method(zipfile.ZIP_STORED),
}
# zipfile gets along with these.
HARMLESS = {
    "as-made": lambda data: data,
    "count": trick(lambda b, entries, end: struct.pack_into("<HH", b, end + 8, 1, 1)),
    "disk": trick(lambda b, entries, end: struct.pack_into("<HH", b, end + 4, 1, 1)),
    "a-little-after-the-end": lambda data: data + bytes(1000),
    "split-in-one-part": lambda data: b"PK00" + data,
}
EVERY = {**ODD, **DAMAGED, **WRONG, **HARMLESS}
