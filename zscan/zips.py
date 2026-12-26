"""Opens zip files that Python's zipfile refuses, the way the programs people use open them.

zipfile gives up on a whole archive when something in its directory is odd: an entry asks for a zip
version above 6.3, its extra field is cut short, its name isn't valid UTF-8, the directory is
followed by something else. It also refuses single entries for a wrong checksum or size, or another
name in the entry's own header. Office programs, 7-Zip, unzip and Java read past many of these, so
one wrong byte in a document that opens normally would keep every check of what it holds from running.

An archive without a usable directory is read from the headers in front of its entries. Word offers
to repair a document like that, and since 2024 phishing mails carry documents damaged on purpose,
because many scanners can't look inside them.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib

LOCAL, CENTRAL, END, END64, LOCATOR = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x06\x06", b"PK\x06\x07"
SIZES = b"PK\x07\x08"           # before the sizes that come after an entry's data
_RECORD = re.compile(b"|".join(map(re.escape, (SIZES, LOCAL, CENTRAL, END))))
_OWN = struct.Struct("<4sHHHIIIIHH")    # an entry's own header: signature, version, flags, method, time, ...
# One that makes sense: a method up to 99, and a name of 1 to 1023 bytes.
_HEADER = re.compile(rb"PK\x03\x04.{4}[\0-c]\0.{16}(?:[^\0][\0-\3]|\0[\1-\3])", re.S)
ENCRYPTED, SIZES_LATER, PATCH, STRONG, UTF8 = 0x1, 0x8, 0x20, 0x40, 0x800      # flag bits
STORED, DEFLATED = zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED
MAX_ENTRIES = 100_000           # entries read from a directory that zipfile refuses, or without one
MAX_ENDS = 16                   # end records tried, from the last
MAX_MEASURED = 256 << 20        # bytes gone through to find where entries of unknown size end
CHUNK = 16 << 10                # bytes unpacked at a time to do so
MAX_LEAD = 1 << 20              # bytes that may stand in front of an archive
# How an archive starts. The second and third: made to be split over several disks, but it fit on one.
_STARTS = (LOCAL, b"PK00" + LOCAL, SIZES + LOCAL, END)
# The header of a part of an Office file.
_OFFICE = re.compile(rb"PK\x03\x04.{26}(?i:\[content_types\]\.xml|(?:_rels|docprops|word|xl|ppt|customxml)/)", re.S)


class Zip:
    """An archive opened for reading, used like a zipfile.ZipFile.

    odd: why other scanners may not look inside, or "". damaged: programs have to repair it before
    they can open it. cut: its last entry is incomplete, as in a download that stopped. left_out: how
    many of the entries aren't in the archive's directory, if it has one."""

    def __init__(self, data: bytes, infos: list, odd: str, damaged: bool, cut: bool, left_out: int) -> None:
        self.data, self.infos, self.odd = data, infos, odd
        self.damaged, self.cut, self.left_out = damaged, cut, left_out

    def infolist(self) -> list[zipfile.ZipInfo]:
        return self.infos

    def namelist(self) -> list[str]:
        return [i.filename for i in self.infos]

    def getinfo(self, name: str) -> zipfile.ZipInfo:
        for info in reversed(self.infos):
            if info.filename == name:
                return info
        raise KeyError(name)

    def content(self, info: zipfile.ZipInfo, limit: int) -> tuple[bytes, str]:
        """An entry's data, up to limit bytes, and what is wrong with it, if anything: programs differ
        on which sizes and checksums they go by. Raises an error if nothing can be read."""
        start = _start(self.data, info)
        if info.flag_bits & ENCRYPTED:
            raise RuntimeError("password-protected")
        end = min(start + info.compress_size, len(self.data))
        if info.compress_type == STORED:
            return self._stored(info, start, end, limit)
        if info.compress_type != DEFLATED:
            return _with_zipfile(self.data[start:end], info, limit), ""
        out, stop, error = _inflate(self.data, start, end, limit)
        if len(out) == limit or stop or _right(out, info):
            return out, "" if len(out) == limit or _right(out, info) else WRONG
        # Broken, or going on after its end: its size is wrong. Take what there is, in small steps.
        out, stop, error = _inflate(self.data, start, end if error else len(self.data), limit, 1024)
        if not out:
            raise zipfile.BadZipFile(f"its data can't be unpacked ({error or 'cut short'})")
        return out, WRONG if stop or len(out) == limit else f"{PARTLY} its first {len(out):,} bytes could be read"

    def _stored(self, info, start: int, end: int, limit: int) -> tuple[bytes, str]:
        out = self.data[start:min(end, start + limit)]
        if len(out) == limit or _right(out, info):
            return out, ""
        # Its own header may have the right size, or it is packed though the archive says it isn't.
        own = start + _OWN.unpack_from(self.data, info.header_offset)[6]
        if own > end and _RECORD.match(self.data, own):
            return self.data[start:min(own, start + limit)], WRONG
        packed, stop, _ = _inflate(self.data, start, end, limit)
        return (packed, WRONG) if packed and stop == end else (out, WRONG)


WRONG = "a size or checksum about it is wrong"
PARTLY = "only"                 # what the remark on an entry that breaks off starts with


def open(data: bytes | Zip) -> Zip:
    """Open an archive (one that is open already stays as it is). When nothing in it can be read,
    raises what zipfile raises for it."""
    if isinstance(data, Zip):
        return data
    try:
        infos = zipfile.ZipFile(io.BytesIO(data)).infolist()
        odd, refused, missing = "", None, _missing(data, infos)
    except Exception as e:  # noqa: BLE001 - zipfile refuses it: read below, or raised again
        infos, odd, refused, missing = [], _refusal(e), e, 0
    if refused or missing:
        found = _directory(data)
        if found and (refused or _missing(data, found) < missing):
            infos, odd = found, odd or "its directory is not where its end record says"
        else:
            odd = odd or "entries are not where its directory says"
    damaged, cut = False, False
    entries, left_out, short = _walk(data, infos)
    if left_out and left_out == len(entries):
        infos, odd, damaged, cut, left_out = entries, "it has no directory of its files", True, short, 0
    elif left_out:
        infos, odd = entries, "its directory leaves out some of its files"
    if refused and not infos:
        raise refused
    if infos and not data.startswith(_STARTS):
        odd, damaged = odd or "something stands in front of it", True
    seen = _look(data, infos)
    return Zip(data, infos, odd or seen, damaged, cut, left_out)


def lead(data: bytes) -> int:
    """How many bytes stand in front of a zip archive that goes on to the end of the data, or 0. An
    Office file with something in front of it, which Word repairs, or a file made that way, such as
    a Chrome extension or a Python program packed in one file."""
    if data.startswith(LOCAL) or data.find(LOCAL, 0, MAX_LEAD) < 0:
        return 0
    if m := _OFFICE.search(data, 0, MAX_LEAD):
        return m.start()
    end = data.rfind(END, max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data) or end + 22 + struct.unpack_from("<H", data, end + 20)[0] != len(data):
        return 0
    return min((i.header_offset for i in _directory(data) if not _missing(data, [i])), default=0)


def _refusal(e: Exception) -> str:
    if isinstance(e, NotImplementedError):
        return f"an entry asks for {e}"                         # "zip file version 25.5"
    if isinstance(e, UnicodeDecodeError):
        return "an entry's name is not valid UTF-8"
    return f"its directory does not check out ({str(e)[:100]})"


def _look(data: bytes, infos: list) -> str:
    """Why zipfile would refuse to read an entry of an archive it opens, or "". Takes the password
    mark off entries whose own header has none: programs go by either."""
    why = ""
    for info in infos:
        at = info.header_offset
        if not 0 <= at <= len(data) - _OWN.size:
            continue
        signature, _, flags, method, *_, n, _ = _OWN.unpack_from(data, at)
        if signature != LOCAL:
            continue
        if info.flag_bits & ENCRYPTED and not flags & ENCRYPTED:
            info.flag_bits &= ~ENCRYPTED
            why = why or "entries are marked as password-protected, but not in their own headers"
        if info.flag_bits & PATCH:
            why = why or "entries claim to be patches"
        if info.flag_bits & (STRONG | ENCRYPTED) == STRONG:
            why = why or "entries claim strong encryption, but are not encrypted"
        if method != info.compress_type:
            why = why or "entries give another compression method in their own headers"
        # Some tools write "\\" for "/" in one place (CryEngine game packs), others the same name in
        # another encoding: only a name in plain letters that is really another one is odd.
        if not why and (name := data[at + 30:at + 30 + n]) != (listed := _raw_name(info)) \
                and (name + listed).isascii() and name.replace(b"\\", b"/") != listed.replace(b"\\", b"/"):
            why = "entries have other names in their own headers"
    return why


def _raw_name(info: zipfile.ZipInfo) -> bytes:
    return info.orig_filename.encode("utf-8" if info.flag_bits & UTF8 else "cp437", "replace")


def _start(data: bytes, info: zipfile.ZipInfo) -> int:
    """Where an entry's data starts, by its own header. That header counts too when only its
    signature is damaged, and the name in it is right."""
    at = info.header_offset
    if 0 <= at <= len(data) - _OWN.size:
        signature, *_, n, x = _OWN.unpack_from(data, at)
        if signature == LOCAL or n and data[at + 30:at + 30 + n] == _raw_name(info):
            return min(at + 30 + n + x, len(data))
    raise zipfile.BadZipFile("it is not where the archive's directory says")


def _missing(data: bytes, infos: list) -> int:
    """How many entries aren't where the directory says."""
    return sum(data[max(i.header_offset, 0):max(i.header_offset, 0) + 4] != LOCAL for i in infos)


# ---------------------------------------------------------------- reading entries

def _directory(data: bytes) -> list[zipfile.ZipInfo]:
    """The entries of the central directory an end record leads to, or []."""
    end, tried = len(data), set()
    for _ in range(MAX_ENDS):
        end = data.rfind(END, 0, end)
        if end < 0:
            break
        if end + 22 > len(data):
            continue
        size, offset = struct.unpack_from("<II", data, end + 12)
        last = end
        if 0xFFFFFFFF in (size, offset) and end >= 20 and data[end - 20:end - 16] == LOCATOR:
            at, = struct.unpack_from("<Q", data, end - 12)
            if data[at:at + 4] == END64 and at + 56 <= len(data):
                size, offset = struct.unpack_from("<QQ", data, at + 40)
                last = at
        # Straight before the end record, as zipfile looks for it (when something was put in front of
        # the archive, all offsets move along), or where the end record says.
        found = []
        for start, moved in ((last - size, last - size - offset), (offset, 0)):
            if 0 <= start < last and data[start:start + 4] == CENTRAL and (start, moved) not in tried:
                tried.add((start, moved))
                entries = _central(data, start, moved)
                found.append((len(entries) - _missing(data, entries), entries))
        there, entries = max(found, key=lambda f: f[0], default=(0, []))
        if there:
            return entries
    return []


def _central(data: bytes, at: int, moved: int) -> list[zipfile.ZipInfo]:
    out = []
    while data[at:at + 4] == CENTRAL and at + 46 <= len(data) and len(out) < MAX_ENTRIES:
        flags, method, _, crc, packed, size, n, x, c = struct.unpack_from("<HHIIIIHHH", data, at + 8)
        attributes, offset = struct.unpack_from("<II", data, at + 38)
        extra = data[at + 46 + n:at + 46 + n + x]
        if 0xFFFFFFFF in (size, packed, offset):                # zip64: the real ones are in the extra field
            big = _extra(extra, 1)
            values = iter(struct.unpack(f"<{len(big) // 8}Q", big[:len(big) // 8 * 8]))
            size, packed, offset = (next(values, v) if v == 0xFFFFFFFF else v for v in (size, packed, offset))
        out.append(_info(data[at + 46:at + 46 + n], flags, method, crc, packed, size, offset + moved, extra))
        out[-1].external_attr, out[-1].create_system = attributes, data[at + 5]
        at += 46 + n + x + c
    return out


def _info(name: bytes, flags: int, method: int, crc: int, packed: int, size: int, at: int, extra: bytes):
    try:
        shown = name.decode("utf-8" if flags & UTF8 else "cp437")
    except UnicodeDecodeError:
        shown, flags = name.decode("cp437"), flags & ~UTF8
    info = zipfile.ZipInfo(shown)
    info.flag_bits, info.compress_type, info.CRC, info.extra = flags, method, crc, extra
    info.compress_size, info.file_size, info.header_offset = packed, size, at
    return info


def _extra(raw: bytes, tag: int) -> bytes:
    """The part of an extra field with this tag, up to where the field is cut short."""
    at = 0
    while at + 4 <= len(raw):
        this, n = struct.unpack_from("<HH", raw, at)
        if this == tag:
            return raw[at + 4:at + 4 + n]
        at += 4 + n
    return b""


def _walk(data: bytes, listed: list) -> tuple[list[zipfile.ZipInfo], int, bool]:
    """Every entry with a header of its own, whether listed in the directory or not: (entries, how
    many of them aren't listed, whether the last of those is cut short). A header inside an entry's
    data belongs to that data. Two archives in a row, of which some programs show only one, have been
    used to hide malware, and an archive kept in a damaged one still has its own directory.
    When listed entries share bytes, as in zip bombs, only those are returned."""
    known = {i.header_offset: i for i in listed}
    if len(known) < len(listed):
        return listed, 0, False
    starts, j = sorted(known), 0
    out, left_out, at, left, cut, last = [], 0, 0, MAX_MEASURED, False, None
    ahead = -1                      # the next header that makes sense: looked for again once it is behind
    while len(out) < MAX_ENTRIES:
        if ahead < at:
            m = _HEADER.search(data, at)
            ahead = m.start() if m else len(data)
        while j < len(starts) and starts[j] < at:
            if last in known and starts[j] > last:
                return listed, 0, False
            j += 1
        here = min(ahead, starts[j]) if j < len(starts) else ahead
        if here + _OWN.size > len(data):
            break
        last = here
        if here in known:
            out.append(known[here])
            try:
                at = max(min(_start(data, known[here]) + known[here].compress_size, len(data)), here + 1)
            except zipfile.BadZipFile:
                at = here + 1
            continue
        _, _, flags, method, _, crc, packed, size, n, x = _OWN.unpack_from(data, here)
        start = here + 30 + n + x
        if start > len(data):
            cut, at = True, here + 4                            # or not a header, but part of something else
            continue
        extra = data[here + 30 + n:start]
        if 0xFFFFFFFF in (packed, size) and len(big := _extra(extra, 1)) >= 16:
            size, packed = struct.unpack_from("<QQ", big)
        end, cut = start + packed, False
        later = flags & SIZES_LATER and not packed
        if later or (end != len(data) and not _RECORD.match(data, end)):
            # The sizes come after the data, or are wrong, or something else follows the entry.
            packed, size, crc, cut, work = _measure(data, start, method, left, None if later else (packed, crc))
            left -= work
        out.append(_info(data[here + 30:here + 30 + n], flags, method, crc, packed, size, here, extra))
        left_out += 1
        at = start + min(packed, len(data) - start)
    return out + [known[i] for i in starts if not 0 <= i <= len(data) - _OWN.size], left_out, cut


def _measure(data: bytes, start: int, method: int, left: int, said: tuple | None) -> tuple[int, int, int, bool, int]:
    """(packed size, size, checksum, cut short, bytes gone through) of an entry's data, found by
    unpacking it. said: the size and checksum in its header, which are right if they fit stored data."""
    work = 0
    if method == DEFLATED:
        unpack, at, todo, size, crc = zlib.decompressobj(-15), start, b"", 0, 0
        try:
            while not unpack.eof and max(size, at - start) < left and (todo or at < len(data)):
                if not todo:
                    todo = data[at:at + CHUNK]
                    at += len(todo)
                piece = unpack.decompress(todo, 1 << 20)
                todo = unpack.unconsumed_tail
                size += len(piece)
                crc = zlib.crc32(piece, crc)
        except zlib.error:
            pass
        work = max(size, at - start)
        if unpack.eof:
            return at - start - len(unpack.unused_data), size, crc, False, work
    elif method == STORED and said and (whole := min(said[0], len(data) - start)) <= left:
        work = whole
        if zlib.crc32(memoryview(data)[start:start + whole]) == said[1]:
            return whole, whole, said[1], False, work
    # Stored, or too much to unpack here: up to the next record, which gives the sizes if it is the entry's own.
    m = _RECORD.search(data, start)
    end = m.start() if m else len(data)
    if data[end:end + 4] == SIZES and end + 16 <= len(data):
        crc, packed, size = struct.unpack_from("<III", data, end + 4)
        if packed == end - start:
            return packed, size, crc, False, work
    return end - start, end - start, zlib.crc32(data[start:end]), m is None, work


# ---------------------------------------------------------------- unpacking

def _right(out: bytes, info: zipfile.ZipInfo) -> bool:
    return len(out) == info.file_size and zlib.crc32(out) == info.CRC


def _inflate(data: bytes, start: int, end: int, limit: int, step: int = 0) -> tuple[bytes, int, str]:
    """Unpack deflated data, step bytes at a time: (up to limit bytes, where the data ends or 0 if
    it doesn't, the error it broke off with). What the step with an error holds is lost."""
    unpack, view, out, room = zlib.decompressobj(-15), memoryview(data), [], limit
    for at in range(start, end, step or max(end - start, 1)):
        piece = view[at:min(at + step, end) if step else end]
        try:
            out.append(unpack.decompress(piece, room))
        except zlib.error as e:
            return b"".join(out), 0, str(e)
        room -= len(out[-1])
        if unpack.eof:
            return b"".join(out), at + len(piece) - len(unpack.unused_data), ""
        if not room:
            break
    return b"".join(out), 0, ""


def _with_zipfile(raw: bytes, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Unpack data in one of zipfile's other methods (bzip2, LZMA), by way of an archive that holds only it."""
    fields = struct.pack("<HHIIIIHH", 0, info.compress_type, 0, info.CRC, len(raw), min(info.file_size, 0xFFFFFFFE), 1, 0)
    local = LOCAL + struct.pack("<H", 63) + fields + b"x"
    listing = CENTRAL + struct.pack("<HH", 63, 63) + fields + bytes(14) + b"x"
    end = END + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(listing), len(local) + len(raw), 0)
    with zipfile.ZipFile(io.BytesIO(local + raw + listing + end)) as z, z.open("x") as f:
        return f.read(limit)
