"""7-Zip files built by hand from 7zFormat.txt (https://www.7-zip.org/sdk.html), with harmless contents.

py7zr writes ordinary ones. These can be as odd as a test needs. What 7-Zip 23.01 and 26.02 make of them was tried out.
"""
import bz2
import lzma
import struct
import zlib
from typing import NamedTuple

FOLDER, UNIX = 0x10, 0x8000             # attributes. UNIX: 7-Zip sets it if the upper half of them is a Unix mode
COPY, LZMA, LZMA2, BZIP2, DEFLATE, PPMD, BCJ2, AES = (bytes.fromhex(h) for h in (
    "00", "030101", "21", "040202", "040108", "030401", "0303011b", "06f10701"))
UNKNOWN = b"\x3f\x05\0\x09\x0a\x0b\x0d"     # a property of a kind that doesn't exist. What it says looks like others

# Made by 7-Zip 23.01: bytes with jumps as in a program (BCJ, LZMA; the second one BCJ2, LZMA2), some as in one for ARM64
# (ARM64, LZMA), and nine times the same words (PPMd)
JUMPS = b"\x55\x8b\xec\xe8\x10\0\0\0\xe9\x7f\0\0\0\xc3" * 4 + b"\xe8\1\2\3"
WITH_JUMPS = bytes.fromhex(
    "377abcaf271c0004a9dd11fd24000000000000004e00000000000000091ab32e002aa2d98e80bfd36043c709b643b1f34f479e986a219a0583f6"
    "f6d82c74ecf98dc654720104060001092400070b01000223030101055d00100000040303010301000c3c3c00080a011f31109900000501111300"
    "63006f00640065002e00620069006e0000001900150601002080a4810000")
WITH_JUMPS_APART = bytes.fromhex(
    "377abcaf271c00044af83ef138000000000000006e00000000000000ba48d1b4e0002f00195d002aa2d98e8773b499f7233798fb11600eaf64b2"
    "053628588a800000a6fbfc80000000680480f3d009ce984c00000000000001040600040921060c0500070b01000423030101056c001000002303"
    "0101056c0010000021210100140303011b0401050004010302020601000c000c303c00080a011f3110990000050119010011130063006f006400"
    "65002e00620069006e0000001900150601002080a4810000")
ARM64_CODE = struct.pack("<12I", 0x94000010, 0xD503201F, 0x97FFFFF0, 0x90000001, 0xB0FFFFE2, 0xF0000043, 0xD0100004,
                         0x91000421, 0x90800005, 0xF07FFFE6, 0x14000004, 0x95555555) * 3 + b"end"
WITH_ARM64_CODE = bytes.fromhex(
    "377abcaf271c00048b5d87ee48000000000000005e00000000000000f59d2ddd000800303917c35e035312eb34b3ec75f716e2ae40b69b696516"
    "ff70e19a027c3196db124aee91ef253dd98d87c88824d5c1b319b713f2ba7c92385526f5652bc58d02e5fcddf4530104060001094800070b0100"
    "0223030101055d00100000010a01000c8093809300080a017867c57800000501190f000000000000000000000000000000111500610072006d00"
    "360034002e00620069006e000000150601002080a4810000")
WORDS = b"a harmless text, " * 9
WITH_WORDS = bytes.fromhex(
    "377abcaf271c0004fc3935e71b000000000000004e00000000000000b56347240060bf0e7eb1f9a266c690ef38e4642389d3cd31000000000000"
    "000104060001091b00070b010001230304010502000001000c809900080a01d1ce056c00000501190500000000001113006e006f00740065002e"
    "0074007800740000001900150601002080a4810000")


class Packed(NamedTuple):
    """A block of files."""
    files: tuple                        # their contents
    streams: tuple                      # as they are packed
    about: bytes                        # how, as the header says it
    sizes: tuple                        # of what comes out of each step


WORDS_ALONE = Packed((WORDS,), (WITH_WORDS[32:59],), WITH_WORDS[71:82], (len(WORDS),))


def number(n: int) -> bytes:
    """7-Zip's way to write a number: the first byte says how many more there are, and holds the highest bits."""
    more = next((k for k in range(8) if n < 1 << 7 * (k + 1)), 8)
    first = 0xFF << 8 - more & 0xFF | (n >> 8 * more if more < 8 else 0)
    return bytes([first]) + (n & (1 << 8 * more) - 1).to_bytes(more, "little")


def numbers(values) -> bytes:
    return b"".join(map(number, values))


def sums(contents) -> bytes:
    return b"\x0a\1" + b"".join(struct.pack("<I", zlib.crc32(data)) for data in contents)


def bits(values: list) -> bytes:
    return bytes(sum(1 << 7 - i for i, bit in enumerate(values[at:at + 8]) if bit) for at in range(0, len(values), 8))


def part(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + number(len(body)) + body


def names16(names) -> bytes:
    return b"".join(name.encode("utf-16-le", "surrogatepass") + b"\0\0" for name in names)


def coder(way: bytes, properties: bytes = b"") -> bytes:
    return bytes([len(way) | (0x20 if properties else 0)]) + way + (part(len(properties), properties)[1:] if properties
                                                                    else b"")


class _Marks:
    """Writes down for the jumps in a program which ones are changed, a bit for each. The likelier that is, the shorter."""

    def __init__(self):
        self.low, self.span, self.held, self.out, self.chances = 0, 0xFFFFFFFF, b"\0", b"", [1024] * 258

    def add(self, kind: int, bit: bool) -> None:
        bound, chance = (self.span >> 11) * self.chances[kind], self.chances[kind]
        self.chances[kind] += -(chance >> 5) if bit else 2048 - chance >> 5
        self.low, self.span = (self.low + bound, self.span - bound) if bit else (self.low, bound)
        while self.span < 1 << 24:
            self.span <<= 8
            self.shift()

    def shift(self) -> None:
        if self.low >> 24 != 0xFF:              # the bytes held back don't change any more
            held = int.from_bytes(self.held, "big") + (self.low >> 32)
            self.out, self.held = self.out + held.to_bytes(len(self.held), "big"), b""
        self.held, self.low = self.held + bytes([self.low >> 24 & 0xFF]), (self.low & 0xFFFFFF) << 8

    def end(self) -> bytes:
        for _ in range(5):
            self.shift()
        return self.out


def jumps_apart(program: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """BCJ2: a program without the targets of its calls and its jumps, these targets, and which ones that are. Not all
    of them are taken out."""
    rest, calls, jumps, marks, at, last = bytearray(), b"", b"", _Marks(), 0, 0
    while at < len(program):
        byte, at = program[at], at + 1
        rest.append(byte)
        if byte in (0xE8, 0xE9) or last == 0x0F and byte & 0xF0 == 0x80:
            target = program[at:at + 4]
            out = len(target) == 4 and target[3] < 0x80
            marks.add(last if byte == 0xE8 else 256 + (byte != 0xE9), out)
            if out:
                at += 4
                where = (int.from_bytes(target, "little") + at & 0xFFFFFFFF).to_bytes(4, "big")
                calls, jumps = (calls + where, jumps) if byte == 0xE8 else (calls, jumps + where)
        last = program[at - 1]
    return bytes(rest), calls, jumps, marks.end()


def pack(way: bytes, *files: bytes) -> Packed:
    data = b"".join(files)
    about = coder(way)
    if way == BCJ2:                     # its settings are how many streams it makes: the program and three more
        streams = jumps_apart(data)
        main = pack(LZMA, streams[0])
        about = b"\2" + main.about[1:] + b"\x14" + way + b"\4\1" + b"\1\0" + b"\0\2\3\4"
        return Packed(files, (*main.streams, *streams[1:]), about, (len(streams[0]), len(data)))
    if way == LZMA:
        packed = lzma.compress(data, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}])
        about = coder(LZMA, b"\x5d" + struct.pack("<I", 1 << 16))
    elif way == LZMA2:
        packed = lzma.compress(data, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
        about = coder(way, b"\x08")
    elif way == BZIP2:
        packed = bz2.compress(data)
    elif way == DEFLATE:
        packed = zlib.compress(data)[2:-4]
    elif way == AES:                    # nobody has the password
        packed, about = data + bytes(-len(data) % 16), coder(way, b"\x53\x07" + bytes(8))
    else:
        packed = data
    return Packed(files, (packed,), b"\1" + about, (len(data),))


def streams(blocks: list, start: int = 0, *, unknown: str = "", parts: bool = True, packed_sums: bool = False,
            block_sums: bool = False, file_sums: bool = True, external: int | None = None) -> bytes:
    """What the header says about packed blocks."""
    def more(where: str) -> bytes:
        return UNKNOWN if where in unknown else b""
    packed = [stream for block in blocks for stream in block.streams]
    out = b"\x06" + number(start) + number(len(packed)) + more("p") + b"\x09" + numbers(map(len, packed))
    out += (sums(packed) if packed_sums else b"") + more("p") + b"\0"
    out += b"\x07" + more("b") + b"\x0b" + number(len(blocks))
    out += b"\0" + b"".join(block.about for block in blocks) if external is None else b"\1" + number(external)
    out += b"\x0c" + numbers(size for block in blocks for size in block.sizes)
    out += (sums(b"".join(block.files) for block in blocks) if block_sums else b"") + more("b") + b"\0"
    if parts:
        out += b"\x08" + more("f") + b"\x0d" + numbers(len(block.files) for block in blocks) + more("f")
        if any(len(block.files) > 1 for block in blocks):
            out += b"\x09" + numbers(len(data) for block in blocks for data in block.files[:-1])
        left = [data for block in blocks for data in block.files if len(block.files) != 1 or not block_sums]
        out += (sums(left) if file_sums and left else b"") + more("f") + b"\0"
    return out + b"\0"


def container(body: bytes, header: bytes, start: bytes | None = None) -> bytes:
    if start is None:
        start = struct.pack("<QQI", len(body), len(header), zlib.crc32(header))
        start = struct.pack("<I", zlib.crc32(start)) + start
    return b"7z\xbc\xaf\x27\x1c\0\4" + start + body + header


def packed_header(way: bytes, header: bytes, body: bytes = b"") -> tuple[bytes, bytes]:
    """The archive's body and header, if the header is packed itself."""
    block = pack(way, header)
    return body + b"".join(block.streams), b"\x17" + streams([block], len(body), parts=False, block_sums=True)


def seven(files: list, blocks: list | None = None, *, header_in: bytes = b"", front: bytes = b"", unknown: str = "",
          external: bool = False, start: bytes | None = None, more: bytes = b"", **kw) -> bytes:
    """An archive of files: (name, contents) or (name, contents, Windows attributes). A folder has None for its contents.

    blocks: how they are packed, as (way, how many files with contents), or as a Packed one.
    front: what stands before the packed data. more: more properties of the files.
    unknown: letters that say where a property of an unknown kind stands. external: names and more are kept elsewhere."""
    full = [data for _, data, *_ in files if data]
    made, at = [], 0
    for block in [(COPY, len(full))] if blocks is None else blocks:
        if not isinstance(block, Packed):
            block = pack(block[0], *full[at:at + block[1]])
        made.append(block)
        at += len(block.files)
    assert at == len(full)
    body = front + b"".join(stream for block in made for stream in block.streams)
    names = b"".join([names16(name for name, *_ in files)])
    attributes = b"".join(struct.pack("<I", *(marks or [0x20])) for _, _, *marks in files)
    header = b"\1" + (b"\2" + UNKNOWN + b"\0" if "a" in unknown else b"")
    if external:
        apart = [names, attributes, b"".join(block.about for block in made)]
        header += b"\3" + streams([pack(COPY, data) for data in apart], len(body), parts=False)
        body += b"".join(apart)
    if any(block.files for block in made):
        header += b"\4" + streams(made, len(front), unknown=unknown, external=2 if external else None, **kw)
    header += b"\5" + number(len(files)) + (UNKNOWN if "n" in unknown else b"")
    if not all(data for _, data, *_ in files):
        header += part(0x0e, bits([not data for _, data, *_ in files]))                         # those without contents,
        header += part(0x0f, bits([data is not None for _, data, *_ in files if not data]))     # and which are files
    header += part(0x11, b"\1\0" if external else b"\0" + names)
    header += part(0x15, b"\1\1\1" if external else b"\1\0" + attributes) + more + b"\0\0"
    if header_in:
        body, header = packed_header(header_in, header, body)
    return container(body, header, start)


def stored_7z(*entries: tuple) -> bytes:
    """Files without compression: (name, contents, Windows attributes)."""
    return seven(list(entries))
