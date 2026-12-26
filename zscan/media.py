"""Pictures, sound, video and fonts: recognised by their content, and what they carry.

A media file is compressed by design, so its entropy says nothing about it. What matters is what it
carries besides the picture or the sound: a program or an archive after the media's real end, a
program stored whole inside it, or a program written into it as base64 text (malware loaders
download such a picture and decode the program from it).

The parsers only follow lengths and offsets; the one thing decoded is a Flash file's zlib stream, to
learn where it ends. Every read is bounds-checked, and nothing here raises on a malformed file.
"""
from __future__ import annotations

import base64
import binascii
import re
import struct
import zlib
from typing import Iterator

from . import analysis
from .archives import Budget, Member

SOURCE = "media"
HIDING = "media-hiding"     # one group: a file hiding several programs counts once
MIN_TAIL = 64               # bytes after the media's end worth a look
MAX_CHAINED = 8             # pictures or videos appended to the first (a phone's gain map or motion photo)
MAX_CARVED = 8              # programs taken out of one file, raw or decoded
MAX_FONTS = 1000            # of one collection
MIN_BASE64 = 128            # characters of base64 text worth a look
SNIFF = 8192                # bytes decoded from base64 text to see what it holds
MAX_TRIES = 10_000          # program headers or base64 texts looked at in one file
MAX_STEPS = 1_000_000       # chunks, segments, blocks, pages, tags or boxes walked in one file
MAX_INFLATE = 256 << 20     # bytes a Flash file's zlib stream may unpack to while looking for its end

PICTURE, SOUND, VIDEO, FONT = "picture", "sound file", "video", "font"
# Every kind detect() returns, with what a finding calls it.
TYPES = {
    "png": PICTURE, "jpeg": PICTURE, "gif": PICTURE, "bmp": PICTURE, "webp": PICTURE, "tiff": PICTURE,
    "ico": PICTURE, "icns": PICTURE, "ani": PICTURE, "psd": PICTURE, "heic": PICTURE, "avif": PICTURE,
    "jp2": PICTURE, "jxl": PICTURE, "cr3": PICTURE, "dds": PICTURE,
    "mp3": SOUND, "wav": SOUND, "flac": SOUND, "ogg": SOUND, "aiff": SOUND, "midi": SOUND, "m4a": SOUND,
    "amr": SOUND, "wv": SOUND,
    "mp4": VIDEO, "mov": VIDEO, "avi": VIDEO, "mkv": VIDEO, "webm": VIDEO, "flv": VIDEO, "asf": VIDEO,
    "mpeg": VIDEO, "swf": "Flash file",
    "ttf": FONT, "otf": FONT, "ttc": FONT, "woff": FONT, "woff2": FONT, "pfb": FONT,
}

_RIFF_FORMS = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp", b"ACON": "ani", b"RMID": "midi"}
# ISO media files (MP4 and its relatives) name what they are in their first box, the "ftyp".
_BRANDS = {b"heic": "heic", b"heix": "heic", b"heim": "heic", b"heis": "heic", b"hevc": "heic",
           b"hevx": "heic", b"mif1": "heic", b"msf1": "heic", b"avif": "avif", b"avis": "avif",
           b"M4A ": "m4a", b"M4B ": "m4a", b"M4P ": "m4a", b"F4A ": "m4a", b"F4B ": "m4a",
           b"qt  ": "mov", b"crx ": "cr3", b"jp2 ": "jp2", b"jpx ": "jp2", b"jpm ": "jp2",
           b"mjp2": "jp2", b"jxl ": "jxl"}
_QUICKTIME = {b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"}     # older .mov files start so
_ASF = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")                # Windows Media (.wmv, .wma)
# The objects at the top level of a Windows Media file: header, data and the indexes after them.
_ASF_OBJECTS = {_ASF, bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c"),
                bytes.fromhex("90080033b1e5cf1189f400a0c90349cb"),
                bytes.fromhex("d329e2d6da35d111903400a0c90349be"),
                bytes.fromhex("f803b1fead12644c840f2a1d2f7ad48c"),
                bytes.fromhex("d03fb73c4a0c0348953dedf7b6228f0c")}
_DIB_SIZES = {struct.pack("<I", n) for n in (12, 40, 52, 56, 64, 108, 124)}
_SFNT = {b"\0\1\0\0": "ttf", b"true": "ttf", b"typ1": "ttf", b"OTTO": "otf"}
_FONT_TABLES = {b"head", b"cmap", b"maxp", b"name", b"hhea", b"post", b"OS/2", b"glyf", b"CFF ",
                b"CFF2", b"bhed", b"sbix", b"CBDT", b"EBDT"}
_MPEG_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}
_MPEG_KBPS = {   # (MPEG-1 or not, layer bits): kbit/s by index; layer bits 3 = layer I, 1 = layer III
    (True, 3): (0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
    (True, 2): (0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
    (True, 1): (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
    (False, 3): (0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
    (False, 2): (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
    (False, 1): (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
}
# Machine types of Windows programs: x86, x64, ARM, ARMv7, ARM64, Itanium, EFI byte code.
_MACHINES = {0x14C, 0x8664, 0x1C0, 0x1C4, 0xAA64, 0x200, 0xEBC}

_PAD_BYTES = b"\x00\t\n\x0c\r \xff"
# Padding after a picture: zeros, blanks, 0xFF fill (but not the 0xFF that starts another JPEG).
_PAD = re.compile(rb"(?:[\x00\t\n\x0c\r ]|\xff(?!\xd8))*")
_FILL = re.compile(rb"\xff+")
_SCAN_END = re.compile(rb"\xff[^\x00\xd0-\xd7]")      # a marker after a JPEG's compressed picture data
# "MZ" with the offset of the "PE" header (at 0x3C) below 64 KiB, as real programs have it.
_MZ = re.compile(rb"MZ(?=.{60}\x00\x00)", re.S)
_B64_CHARS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_MARKS = bytes(0x62 if c in _B64_CHARS or c in b"\r\n" else 0 for c in range(256))
_RUN = b"b" * MIN_BASE64
# How a program or archive starts once written as base64: MZ, ELF, Mach-O (both byte orders, fat),
# zip, RAR, 7-Zip, gzip.
_ENCODED = re.compile(rb"TV[o-r]|f0VMR|z/rt/|zvrt/|/u36z|yv66v|UEsDB|UmFyIR|N3q8r|H4sI")
_EXT = {"text": ".txt", "script": ".sh"}


def _u16(data: bytes, at: int, e: str = ">") -> int:
    return struct.unpack_from(e + "H", data, at)[0]


def _u32(data: bytes, at: int, e: str = ">") -> int:
    return struct.unpack_from(e + "I", data, at)[0]


def _printable(tag: bytes) -> bool:
    return len(tag) == 4 and all(0x20 <= c < 0x7F for c in tag)


def _size(n: int) -> str:
    return f"{n / 2**20:.1f} MiB" if n >= 2**20 else f"{-(-n // 1024)} KiB"


# ---------------------------------------------------------------- what it is

def detect(data: bytes) -> str:
    """The kind of picture, sound, video or font that data holds, or "" if it is none ZScan knows.
    The first few KiB are enough."""
    if len(data) < 12:
        return ""
    sig = data[:4]
    try:
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return "png"
        if data.startswith(b"\xff\xd8\xff") and data[3] >= 0xC0:
            return "jpeg"
        if data[:6] in (b"GIF87a", b"GIF89a"):
            return "gif"
        if sig in (b"RIFF", b"RIFX"):
            return _RIFF_FORMS.get(data[8:12], "")
        if sig == b"RF64":
            return "wav" if data[8:12] == b"WAVE" else ""
        if data[4:8] == b"ftyp":
            return _brand(data)
        if data[4:8] in _QUICKTIME:
            return "mov" if _quicktime(data) else ""
        if sig == b"\x1a\x45\xdf\xa3":
            head = data[:64]
            return "webm" if b"webm" in head else "mkv" if b"matroska" in head else ""
        if sig == b"OggS":
            return "ogg" if data[4] == 0 else ""
        if sig == b"fLaC":
            return "flac" if data[4] & 0x7F == 0 else ""
        if data[:3] == b"ID3":
            return _id3(data)
        if sig in (b"II*\0", b"MM\0*", b"II+\0", b"MM\0+"):
            return "tiff"
        if data[:2] == b"BM":
            return "bmp" if _bmp(data) else ""
        if sig in (b"\0\0\1\0", b"\0\0\2\0"):
            return "ico" if _icon_entries(data, partial=True) else ""
        if sig == b"icns":
            return "icns" if _u32(data, 4) >= 8 and _printable(data[8:12]) else ""
        if sig == b"8BPS":
            return "psd" if data[4:6] in (b"\0\1", b"\0\2") and data[6:12] == bytes(6) else ""
        if sig == b"FORM":
            return "aiff" if data[8:12] in (b"AIFF", b"AIFC") else ""
        if data[:8] == b"MThd\0\0\0\x06":
            return "midi"
        if data.startswith(b"#!AMR"):
            return "amr"
        if data[:16] == _ASF:
            return "asf"
        if sig == b"FLV\x01":
            return "flv" if data[5:9] == b"\0\0\0\x09" else ""
        if data[:3] in (b"FWS", b"CWS", b"ZWS"):
            return "swf" if 1 <= data[3] <= 60 and _u32(data, 4, "<") >= 8 else ""
        if sig == b"\0\0\1\xba":
            return "mpeg" if data[4] & 0xC4 == 0x44 or data[4] & 0xF1 == 0x21 else ""
        if sig == b"\0\0\1\xb3":
            return "mpeg"
        if data[:12] == b"\0\0\0\x0cjP  \r\n\x87\n" or sig == b"\xff\x4f\xff\x51":
            return "jp2"            # JPEG 2000, in its box format or as a bare code stream
        if sig == b"DDS ":
            return "dds" if _u32(data, 4, "<") == 124 else ""         # textures, as games ship them
        if sig == b"wvpk":
            return "wv" if 0x402 <= _u16(data, 8, "<") <= 0x410 else ""   # WavPack
        if data[:12] == b"\0\0\0\x0cJXL \r\n\x87\n":
            return "jxl"
        if sig in _SFNT:
            return _SFNT[sig] if _font_tables(data, 0, partial=True) else ""
        if sig == b"ttcf":
            return "ttc" if data[4:8] in (b"\0\1\0\0", b"\0\2\0\0") and 1 <= _u32(data, 8) <= 256 else ""
        if sig in (b"wOFF", b"wOF2"):
            return ("woff" if sig == b"wOFF" else "woff2") if data[4:8] in _SFNT else ""
        if data[:2] == b"\x80\x01" and data[6:8] == b"%!":
            return "pfb"
        if _transport_stream(data):
            return "mpeg"
        if _mpeg_audio(data):
            return "mp3"
    except (struct.error, IndexError):
        pass
    return ""


def _brand(data: bytes) -> str:
    size = _u32(data, 0)
    if size < 16 or size > 4096 or size % 4 or not _printable(data[8:12]):
        return ""
    major = data[8:12]
    kind = _BRANDS.get(major)
    if kind and major not in (b"mif1", b"msf1"):     # those two say only "a still image (HEIF)"
        return kind
    compatible = {data[i:i + 4] for i in range(16, min(size, len(data)) - 3, 4)}
    for brand in (b"avif", b"avis", b"heic", b"heix", b"crx "):
        if brand in compatible:
            return _BRANDS[brand]
    return kind or "mp4"


def _quicktime(data: bytes) -> bool:
    """An older QuickTime movie: no "ftyp", but boxes from the first byte."""
    size = _u32(data, 0)
    if size < 8 or size > 1 << 40:
        return False
    return size + 8 > len(data) or _printable(data[size + 4:size + 8])


def _id3(data: bytes) -> str:
    """MP3 (or FLAC) with an ID3 tag in front."""
    if data[3] not in (2, 3, 4) or data[4] == 0xFF or any(b & 0x80 for b in data[6:10]):
        return ""
    size = (data[6] << 21) | (data[7] << 14) | (data[8] << 7) | data[9]
    after = 10 + size + (10 if data[5] & 0x10 else 0)
    return "flac" if data[after:after + 4] == b"fLaC" else "mp3"


def _bmp(data: bytes) -> bool:
    if len(data) < 30:
        return False
    dib = _u32(data, 14, "<")
    if dib not in (12, 16, 40, 52, 56, 64, 108, 124):
        return False
    planes, bpp = (_u16(data, 22, "<"), _u16(data, 24, "<")) if dib == 12 else (_u16(data, 26, "<"),
                                                                              _u16(data, 28, "<"))
    return planes == 1 and bpp in (1, 2, 4, 8, 16, 24, 32, 64)


def _icon_entries(data: bytes, partial: bool = False) -> list | None:
    """(offset, size) of each picture in an icon or cursor file, or None if it is not one."""
    count = _u16(data, 4, "<")
    if not 1 <= count <= 1024:
        return None
    first = 6 + 16 * count
    cursor = data[2] == 2
    entries = []
    for i in range(count):
        at = 6 + 16 * i
        if at + 16 > len(data):
            if partial and entries:
                break
            return None
        _w, _h, _colors, reserved, planes, bpp, size, offset = struct.unpack_from("<BBBBHHII", data, at)
        if reserved not in (0, 255) or size < 12 or offset < first:
            return None
        if not cursor and (planes > 1 or bpp not in (0, 1, 2, 4, 8, 16, 24, 32)):
            return None
        # Each picture is a PNG or a bitmap without its file header (which starts with its size).
        if offset + 8 <= len(data) and (data[offset:offset + 8] != b"\x89PNG\r\n\x1a\n"
                                        and data[offset:offset + 4] not in _DIB_SIZES):
            return None
        entries.append((offset, size))
    return entries


def _font_tables(data: bytes, base: int, partial: bool = False) -> list | None:
    """(tag, offset, length) of each table of a TrueType or OpenType font, or None."""
    if base + 12 > len(data):
        return None
    count = _u16(data, base + 4)
    if not 1 <= count <= 512:
        return None
    tables = []
    for i in range(count):
        at = base + 12 + 16 * i
        if at + 16 > len(data):
            if partial and tables:
                break
            return None
        tag, _checksum, offset, length = struct.unpack_from(">4sIII", data, at)
        if not _printable(tag):
            return None
        tables.append((tag, offset, length))
    if not any(tag in _FONT_TABLES for tag, _, _ in tables):
        return None
    return tables


def _transport_stream(data: bytes) -> bool:
    """MPEG transport stream (.ts, or .m2ts/.mts with a 4-byte time stamp before each packet)."""
    if len(data) > 188 * 4 and all(data[188 * i] == 0x47 for i in range(5)):
        return True
    return len(data) > 4 + 192 * 4 and all(data[4 + 192 * i] == 0x47 for i in range(5))


def _frame(data: bytes, at: int) -> tuple | None:
    """(length, version, layer, rate) of the MPEG audio frame at `at`, or None."""
    if at + 4 > len(data) or data[at] != 0xFF or data[at + 1] & 0xE0 != 0xE0:
        return None
    b1, b2 = data[at + 1], data[at + 2]
    version, layer, rate_index, kbps_index = (b1 >> 3) & 3, (b1 >> 1) & 3, (b2 >> 2) & 3, b2 >> 4
    if version == 1 or layer == 0 or rate_index == 3 or kbps_index in (0, 15):
        return None
    bits = _MPEG_KBPS[(version == 3, layer)][kbps_index] * 1000
    rate = _MPEG_RATES[version][rate_index]
    pad = (b2 >> 1) & 1
    if layer == 3:
        length = (12 * bits // rate + pad) * 4
    elif layer == 1 and version != 3:
        length = 72 * bits // rate + pad
    else:
        length = 144 * bits // rate + pad
    return length, version, layer, rate


def _mpeg_audio(data: bytes) -> bool:
    """MP3 without an ID3 tag: three frames of the same stream one after another."""
    first = _frame(data, 0)
    if first is None:
        return False
    at, seen = first[0], 1
    while seen < 3 and at < len(data):
        nxt = _frame(data, at)
        if nxt is None or nxt[1:] != first[1:]:
            return False
        at += nxt[0]
        seen += 1
    return seen >= 2


# ---------------------------------------------------------------- where it ends

def _png_end(data: bytes) -> int | None:
    at, n = 8, len(data)
    for _ in range(MAX_STEPS):
        if at + 12 > n:
            return None
        length, ctype = struct.unpack_from(">I4s", data, at)
        if length > 0x7FFFFFFF or not ctype.isalpha():
            return None
        at += 12 + length
        if ctype == b"IEND":
            return at if at <= n else None
    return None


def _jpeg_end(data: bytes) -> int | None:
    at, n = 2, len(data)
    for _ in range(MAX_STEPS):
        if at >= n or data[at] != 0xFF:
            return None
        at = _FILL.match(data, at).end()         # 0xFF fill bytes may come before any marker
        if at >= n:
            return None
        marker = data[at]
        at += 1
        if marker == 0xD9:                        # end of image
            return at
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if marker in (0x00, 0xD8) or at + 2 > n:
            return None
        length = _u16(data, at)
        if length < 2:
            return None
        at += length
        if marker == 0xDA:                        # start of scan: compressed data up to the next marker
            m = _SCAN_END.search(data, at)
            if m is None:
                return None
            at = m.start()
    return None


def _gif_end(data: bytes) -> int | None:
    n = len(data)
    flags = data[10]
    at = 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    in_blocks = False                             # walking the sub-blocks of an image or extension
    for _ in range(MAX_STEPS):
        if at >= n:
            return None
        if in_blocks:
            size = data[at]
            at += 1 + size
            in_blocks = size != 0
            continue
        block = data[at]
        if block == 0x3B:                         # trailer
            return at + 1
        if block == 0x21:                         # extension: label, then sub-blocks
            at += 2
        elif block == 0x2C:                       # image: descriptor, colour table, LZW code size
            if at + 10 > n:
                return None
            f = data[at + 9]
            at += 10 + (3 << ((f & 7) + 1) if f & 0x80 else 0) + 1
        else:
            return None
        in_blocks = True
    return None


def _bmp_end(data: bytes) -> int | None:
    size = _u32(data, 2, "<")
    return size if 26 <= size <= len(data) else None


def _riff_end(data: bytes) -> int | None:
    if data[:4] == b"RF64":                       # the real size is in the "ds64" chunk
        if data[12:16] != b"ds64" or len(data) < 28:
            return None
        size = struct.unpack_from("<Q", data, 20)[0]
    else:
        size = _u32(data, 4, ">" if data[:4] == b"RIFX" else "<")
    return _chunked_end(data, size)


def _aiff_end(data: bytes) -> int | None:
    return _chunked_end(data, _u32(data, 4))


def _chunked_end(data: bytes, size: int) -> int | None:
    """RIFF and IFF files: 8 bytes of header, then `size` bytes, padded to an even length."""
    if size < 4 or size == 0xFFFFFFFF:            # 0xFFFFFFFF: a recorder that never wrote the size
        return None
    end = 8 + size + (size & 1)
    if end > len(data) + (size & 1):
        return None
    return min(end, len(data))


# Formats with no end marker are walked element by element. One that doesn't fit in the file ends
# the walk there: either the file was cut short or something else follows; both are looked at as
# what follows the media (the rest of a cut-off file is harmless data).

def _midi_end(data: bytes) -> int | None:
    if data[:4] == b"RIFF":
        return _riff_end(data)
    at, n = 0, len(data)
    for _ in range(MAX_STEPS):
        if at + 8 > n or data[at:at + 4] not in (b"MThd", b"MTrk"):
            return at or None
        nxt = at + 8 + _u32(data, at + 4)
        if nxt > n:
            return at or None
        at = nxt
    return None


def _ico_end(data: bytes) -> int | None:
    entries = _icon_entries(data)
    if not entries:
        return None
    end = max(offset + size for offset, size in entries)
    return end if end <= len(data) else None


def _icns_end(data: bytes) -> int | None:
    size = _u32(data, 4)
    return size if 8 <= size <= len(data) else None


def _box_end(data: bytes) -> int | None:
    """ISO media (MP4, MOV, HEIC, AVIF, JPEG 2000, JPEG XL): boxes one after another."""
    at, n = 0, len(data)
    for _ in range(MAX_STEPS):
        if at + 8 > n:
            return at
        size, btype = struct.unpack_from(">I4s", data, at)
        if not _printable(btype):
            return at or None
        if size == 1:                             # 64-bit size
            size = struct.unpack_from(">Q", data, at + 8)[0] if at + 16 <= n else 0
            if size < 16:
                return at or None
        elif size == 0:                           # the last box: runs to the end of the file
            return n
        elif size < 8:
            return at or None
        if at + size > n:
            return at or None
        at += size
    return None


def _vint_length(first: int) -> int:
    return 9 - first.bit_length() if first else 0


def _ebml_end(data: bytes) -> int | None:
    """Matroska and WebM: the EBML header, then the segment (whose size may be "unknown")."""
    at, n, elements = 0, len(data), 0
    while elements < 16 and at < n:
        id_length = _vint_length(data[at])
        if not 1 <= id_length <= 4 or data[at:at + id_length] not in (b"\x1a\x45\xdf\xa3",
                                                                       b"\x18\x53\x80\x67", b"\xec"):
            break
        size_at = at + id_length
        if size_at >= n:
            return None
        size_length = _vint_length(data[size_at])
        if not size_length or size_at + size_length > n:
            return None
        unknown = (1 << (7 * size_length)) - 1
        size = int.from_bytes(data[size_at:size_at + size_length], "big") & unknown
        if size == unknown:                       # a live recording: runs to the end of the file
            return None
        if size_at + size_length + size > n:
            break
        at = size_at + size_length + size
        elements += 1
    return at if elements >= 2 else None


def _ogg_end(data: bytes) -> int | None:
    at, n = 0, len(data)
    for _ in range(MAX_STEPS):
        if at + 27 > n or data[at:at + 4] != b"OggS":
            return at or None
        segments = data[at + 26]
        nxt = at + 27 + segments + sum(data[at + 27:at + 27 + segments])
        if nxt > n:
            return at or None
        at = nxt
    return None


def _asf_end(data: bytes) -> int | None:
    at, n = 0, len(data)
    for _ in range(MAX_STEPS):
        if at + 24 > n or data[at:at + 16] not in _ASF_OBJECTS:
            return at or None
        size = struct.unpack_from("<Q", data, at + 16)[0]
        if size < 24 or at + size > n:
            return at or None
        at += size
    return None


def _flv_end(data: bytes) -> int | None:
    """Flash video: tags (sound, video, script data), each followed by its own size."""
    at, n = 9 + 4, len(data)                      # header, then the size of "tag 0"
    for _ in range(MAX_STEPS):
        if at + 11 > n or data[at] & 0x1F not in (8, 9, 18) or data[at + 8:at + 11] != b"\0\0\0":
            return at
        size = 11 + int.from_bytes(data[at + 1:at + 4], "big")
        if at + size + 4 > n or _u32(data, at + size) != size:
            return at
        at += size + 4
    return None


def _swf_end(data: bytes) -> int | None:
    if data[:3] == b"FWS":
        size = _u32(data, 4, "<")
        return size if size <= len(data) else None
    if data[:3] == b"ZWS":                        # LZMA: the compressed size is in the header
        end = 17 + _u32(data, 8, "<")
        return end if end <= len(data) else None
    return _zlib_end(data, 8)


def _zlib_end(data: bytes, start: int) -> int | None:
    stream = zlib.decompressobj()
    at, produced, pending = start, 0, b""
    try:
        while not stream.eof:
            if not pending:
                if at >= len(data):
                    return None
                pending = data[at:at + (1 << 20)]
                at += len(pending)
            produced += len(stream.decompress(pending, 1 << 20))
            if produced > MAX_INFLATE:
                return None
            pending = stream.unconsumed_tail
    except zlib.error:
        return None
    return at - len(stream.unused_data)


def _sfnt_end(data: bytes, base: int = 0) -> int | None:
    tables = _font_tables(data, base)
    if not tables:
        return None
    end = max(offset + length for _, offset, length in tables)
    return end if end <= len(data) else None


def _ttc_end(data: bytes) -> int | None:
    """Real collections have up to a few dozen fonts. In others some can be in the same place, so each is read once."""
    count = _u32(data, 8)
    if 12 + 4 * count > len(data):
        return None
    ends = [_sfnt_end(data, base) for base in sorted({_u32(data, 12 + 4 * i) for i in range(count)})[:MAX_FONTS]]
    return None if None in ends else max(ends)


def _woff_end(data: bytes) -> int | None:
    size = _u32(data, 8)
    return size if 44 <= size <= len(data) else None


def _pfb_end(data: bytes) -> int | None:
    at, n = 0, len(data)
    for _ in range(MAX_STEPS):
        if at + 2 > n or data[at] != 0x80:
            return None
        if data[at + 1] == 3:                     # end of file
            return at + 2
        if data[at + 1] not in (1, 2) or at + 6 > n:
            return None
        at += 6 + _u32(data, at + 2, "<")
    return None


_ENDS = {"png": _png_end, "jpeg": _jpeg_end, "gif": _gif_end, "bmp": _bmp_end, "webp": _riff_end,
         "wav": _riff_end, "avi": _riff_end, "ani": _riff_end, "midi": _midi_end, "ico": _ico_end,
         "icns": _icns_end, "aiff": _aiff_end, "heic": _box_end, "avif": _box_end, "mp4": _box_end,
         "mov": _box_end, "m4a": _box_end, "cr3": _box_end, "jp2": _box_end, "jxl": _box_end,
         "mkv": _ebml_end, "webm": _ebml_end, "ogg": _ogg_end, "asf": _asf_end, "flv": _flv_end,
         "swf": _swf_end, "ttf": _sfnt_end, "otf": _sfnt_end, "ttc": _ttc_end, "woff": _woff_end,
         "woff2": _woff_end, "pfb": _pfb_end}


def _end(kind: str, data: bytes) -> int | None:
    reader = _ENDS.get(kind)
    if reader is None:
        return None
    try:
        return reader(data)
    except (struct.error, IndexError, ValueError, OverflowError):
        return None


def media_end(data: bytes, kind: str) -> int | None:
    """Where the media ends, counting the pictures and videos appended to it the way phones store a
    gain map or a motion photo; None when the format doesn't say where it ends (MP3, TIFF, FLAC)."""
    end = _end(kind, data) or None
    for _ in range(MAX_CHAINED):
        if end is None or end >= len(data):
            return end
        start, following = _following(data, end, detect)
        if not following:
            return end
        more = _end(following, data[start:])
        if more is None:
            return None
        end = start + more
    return end


def _following(data: bytes, end: int, kind_of) -> tuple:
    """(where, kind) of what follows the media's end: right there (an MP4 box starts with zeros, a
    disk image with 32 KiB of them) or after padding."""
    kind = kind_of(data[end:end + 65536])
    if kind and kind != "data":
        return end, kind
    start = _PAD.match(data, end).end()
    return start, kind_of(data[start:start + 65536]) if start > end else kind


# ---------------------------------------------------------------- what it hides

def _pe_header(data: bytes, at: int) -> bool:
    """A Windows program's headers start at `at`: MZ, then "PE\\0\\0" and a known machine type."""
    if at + 0x40 > len(data):
        return False
    lfanew = _u32(data, at + 0x3C, "<")
    pe = at + lfanew
    return (4 <= lfanew <= 0x10000 and data[pe:pe + 4] == b"PE\0\0"
            and pe + 6 <= len(data) and _u16(data, pe + 4, "<") in _MACHINES)


def _pe_end(data: bytes, at: int) -> int:
    """Where the program starting at `at` ends: after its last section, or its signature."""
    pefile = analysis.pefile
    if pefile is None:
        return len(data)
    piece = data[at:]
    try:
        start = pefile.PE(data=piece, fast_load=True).get_overlay_data_start_offset()
    except Exception:  # noqa: BLE001 - hostile headers: take the rest of the file
        return len(data)
    if start is None:
        return len(data)
    cert = analysis.certificate_table(piece)
    if cert and cert[0] >= start:
        start = min(len(piece), cert[0] + cert[1])
    return at + start


def _b64decode(text: bytes) -> bytes:
    text = text[:len(text) - len(text) % 4] if len(text) % 4 == 1 else text
    try:
        return base64.b64decode(text + b"=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return b""


class Media:
    """What a media file carries besides its picture, sound or glyphs."""

    def __init__(self, data: bytes, kind: str):
        self.data, self.kind, self.noun = data, kind, TYPES.get(kind, "media file")
        self.end = media_end(data, kind)
        self.found: list = []
        self.hidden: list = []          # (member name, bytes) to scan
        self.notes: list = []           # what was not looked at
        self.tail_start: int | None = None
        self._tail()
        self._programs()
        self._base64()

    def _tail(self) -> None:
        """A program, archive, document or text after the media's end. Other leftovers (a phone's
        extra data, padding) are left to the checks on the whole file."""
        data, end = self.data, self.end
        if end is None or end >= len(data) or len(data[end:].strip(_PAD_BYTES)) < MIN_TAIL:
            return
        start, kind = _following(data, end, analysis.detect_type)
        if kind == "data" or kind in TYPES:
            return
        tail = data[start:]
        if kind in analysis.PROGRAM_EXT:
            self._found(f"Program hidden after the end of the {self.noun}", 3,
                        f"{analysis.PROGRAM_WORDS[kind]}, {_size(len(tail))}")
            ext = analysis.PROGRAM_EXT[kind]
        elif kind in analysis.HIDDEN_ARCHIVES:
            self._found(f"Archive hidden after the end of the {self.noun}", 3, f"{kind}, {_size(len(tail))}")
            ext = f".{kind}"
        else:
            ext = _EXT.get(kind, f".{kind}")
        self.tail_start = start
        self.hidden.append((f"after-end-of-file{ext}", tail))

    def _programs(self) -> None:
        """Windows programs stored whole somewhere inside the file."""
        data = self.data
        stop = self.tail_start if self.tail_start is not None else len(data)
        skip_to = 0             # a program's own icons and resources are its own
        for tries, m in enumerate(_MZ.finditer(data, 0, stop)):
            if len(self.hidden) >= MAX_CARVED:
                return
            if tries >= MAX_TRIES:
                self.notes.append(f"more than {MAX_TRIES:,} program headers to check: "
                                  "not all were looked at for hidden programs")
                return
            at = m.start()
            if at < skip_to or not _pe_header(data, at):
                continue
            end = _pe_end(data, at)
            where = "after the end of" if self.end is not None and at >= self.end else "inside"
            self._found(f"Program hidden {where} the {self.noun}", 3,
                        f"a Windows program at byte {at:,}, {_size(end - at)}")
            self.hidden.append((f"program-at-{at}.exe", data[at:end]))
            skip_to = end

    def _base64(self) -> None:
        """Programs and archives written into the file as base64 text, forwards or backwards."""
        data = self.data
        marks = data.translate(_MARKS)
        at, tries = marks.find(_RUN), 0
        while at >= 0 and len(self.hidden) < MAX_CARVED:
            if tries >= MAX_TRIES:
                self.notes.append(f"more than {MAX_TRIES:,} runs of base64 text: "
                                  "not all were looked at for hidden programs")
                return
            tries += 1
            end = marks.find(b"\0", at)
            end = len(data) if end < 0 else end
            run = data[at:end].translate(None, b"\r\n").strip(b"=")
            if not self._decode(run, at, backwards=False):
                self._decode(run, at, backwards=True)
            at = marks.find(_RUN, end)

    def _decode(self, run: bytes, at: int, backwards: bool) -> bool:
        if backwards:
            m = _ENCODED.search(run[-80:][::-1])
            text = run[:len(run) - m.start()][::-1] if m else b""
        else:
            m = _ENCODED.search(run, 0, 80)
            text = run[m.start():] if m else b""
        if not text:
            return False
        kind = analysis.detect_type(_b64decode(text[:SNIFF // 3 * 4]))
        if kind not in analysis.PROGRAM_EXT and kind not in analysis.HIDDEN_ARCHIVES:
            return False
        payload = _b64decode(text)
        how = ", written backwards" if backwards else ""
        if kind in analysis.PROGRAM_EXT:
            self._found(f"Program hidden in the {self.noun} as base64 text", 4,
                        f"{analysis.PROGRAM_WORDS[kind]} at byte {at:,}, {_size(len(payload))}{how}")
            ext = analysis.PROGRAM_EXT[kind]
        else:
            self._found(f"Archive hidden in the {self.noun} as base64 text", 3,
                        f"{kind} at byte {at:,}, {_size(len(payload))}{how}")
            ext = f".{kind}"
        self.hidden.append((f"base64-at-{at}{ext}", payload))
        return True

    def _found(self, title: str, severity: int, detail: str) -> None:
        self.found.append(analysis.Finding(SOURCE, title, severity, detail, group=HIDING))

    def members(self, budget: Budget) -> Iterator[Member]:
        lim = budget.limits
        for name, blob in self.hidden:
            if len(blob) > lim.max_member_bytes or not budget.take(len(blob)):
                yield Member(name, note="too large or archive size budget used up, skipped")
            else:
                yield Member(name, blob)
