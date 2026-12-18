"""Opening password-protected zip members with a password found next to the archive (in the message
that carried it), so that what the password was meant to keep from scanners gets scanned.

Zip files are encrypted in one of two ways: the classic PKWARE method ("ZipCrypto"), which Windows
opens by itself and which mailed malware therefore uses, and WinZip's AES (AE-1 and AE-2), which
7-Zip and WinZip write. Python's zipfile reads only the classic one, and slowly; both are here, AES
through ciphers.py. PKWARE's own "strong encryption" is not read.
"""
from __future__ import annotations

import bz2
import functools
import hashlib
import hmac
import struct
import zlib

from .ciphers import aes_ecb_encrypt

MAX_MISSES = 64                 # members of one file that no password opens before the rest go untried
AES = 99                        # the compression method an AES-encrypted member is stored with
_STEP = 1 << 20                 # bytes decrypted at a time in counter mode
_AES_KEYS = {1: 16, 2: 24, 3: 32}


@functools.lru_cache(maxsize=1)
def _tables() -> tuple[list[int], bytes]:
    """The CRC-32 table the classic method updates its keys with, and its key stream byte for each
    value of the low 16 bits of its third key (all the byte depends on)."""
    crc = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        crc.append(c)
    stream = bytes((((k | 2) * ((k | 2) ^ 1)) >> 8) & 0xFF for k in range(65536))
    return crc, stream


def _classic(keys: tuple[int, int, int], data: bytes) -> tuple[bytes, tuple[int, int, int]]:
    """data decrypted the classic way, and the keys after it."""
    crc, stream = _tables()
    k0, k1, k2 = keys
    out = bytearray(len(data))
    for i, c in enumerate(data):
        p = c ^ stream[k2 & 0xFFFF]
        out[i] = p
        k0 = crc[(k0 ^ p) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = crc[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)
    return bytes(out), (k0, k1, k2)


def _classic_keys(password: bytes) -> tuple[int, int, int]:
    crc, _ = _tables()
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    for c in password:
        k0 = crc[(k0 ^ c) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = crc[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)
    return k0, k1, k2


def _forms(password: str) -> list[bytes]:
    """The bytes a zip tool may have made of the password: UTF-8, or the Windows or DOS code page."""
    out: list[bytes] = []
    for encoding in ("utf-8", "cp1252", "cp437"):
        try:
            form = password.encode(encoding)
        except UnicodeEncodeError:
            continue
        if form not in out:
            out.append(form)
    return out


def _stored(data: bytes, info) -> bytes | None:
    """The member's bytes as stored, after its local header."""
    at = info.header_offset
    if data[at:at + 4] != b"PK\x03\x04" or len(data) < at + 30:
        return None
    name, extra = struct.unpack_from("<HH", data, at + 26)
    start = at + 30 + name + extra
    raw = data[start:start + info.compress_size]
    return raw if len(raw) == info.compress_size else None


def _inflate(method: int, data: bytes, limit: int) -> bytes | None:
    """Unpacked, at most limit + 1 bytes (one more says that it is too large); None if it can't be."""
    try:
        if method == 0:
            return data[:limit + 1]
        if method == 8:
            return zlib.decompressobj(-15).decompress(data, limit + 1)
        if method == 12:
            return bz2.BZ2Decompressor().decompress(data, max_length=limit + 1)
    except (zlib.error, OSError, EOFError, ValueError):
        return None
    return None                 # another method (LZMA, Deflate64...): not read here


def open_member(data: bytes, info, budget, limit: int) -> tuple[bytes, str] | None:
    """The content of an encrypted member and the password that opened it, or None when none of
    the passwords budget holds (an archives.Budget) does, the member can't be read, or the budget
    for decrypting is used up. info: its zipfile.ZipInfo; limit: the most bytes it may unpack to.
    The password that works is tried first on the next member."""
    raw = _stored(data, info)
    if raw is None or not budget.passwords or budget.misses >= MAX_MISSES:
        return None
    if info.compress_type == AES:
        opened = _open_aes(raw, info, budget, limit)
    elif info.flag_bits & 0x40:         # PKWARE's strong encryption
        return None
    else:
        opened = _open_classic(data, raw, info, budget, limit)
    if opened is None:
        budget.misses += 1
    else:
        budget.passwords = (opened[1],) + tuple(p for p in budget.passwords if p != opened[1])
    return opened


def _affordable(budget, n: int) -> bool:
    """Whether n more bytes may be decrypted (counting them if so)."""
    if budget.decrypted + n > budget.limits.max_decrypt_bytes:
        return False
    budget.decrypted += n
    return True


def _open_classic(data: bytes, raw: bytes, info, budget, limit: int) -> tuple[bytes, str] | None:
    if len(raw) < 12:
        return None
    # The last of the 12 bytes the data starts with is a check: the top byte of the CRC, or with
    # the CRC written after the data, of the modification time. A wrong password passes it about
    # once in 128 tries, and then only the CRC of the whole content tells.
    (time,) = struct.unpack_from("<H", data, info.header_offset + 10)
    checks = {info.CRC >> 24, time >> 8}
    for password in budget.passwords:
        for form in _forms(password):
            head, keys = _classic(_classic_keys(form), raw[:12])
            if head[11] not in checks:
                continue
            if not _affordable(budget, len(raw) - 12):
                return None
            content = _inflate(info.compress_type, _classic(keys, raw[12:])[0], limit)
            if content is not None and len(content) <= limit and zlib.crc32(content) == info.CRC:
                return content, password
    return None


def _aes_field(extra: bytes) -> tuple[int, int, int] | None:
    """(AE version, key bytes, compression method) from a member's AES extra field."""
    at = 0
    while at + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, at)
        if kind == 0x9901 and size >= 7 and at + 11 <= len(extra):
            version, vendor, strength, method = struct.unpack_from("<H2sBH", extra, at + 4)
            if vendor == b"AE" and strength in _AES_KEYS:
                return version, _AES_KEYS[strength], method
            return None
        at += 4 + size
    return None


def _ctr(key: bytes, data: bytes) -> bytes:
    """WinZip's counter mode: AES of a 16-byte little-endian counter that starts at 1."""
    out = []
    for at in range(0, len(data), _STEP):
        piece = data[at:at + _STEP]
        first = at // 16 + 1
        counters = b"".join(i.to_bytes(16, "little") for i in range(first, first + -(-len(piece) // 16)))
        stream = aes_ecb_encrypt(key, counters)[:len(piece)]
        out.append((int.from_bytes(piece, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(piece), "big"))
    return b"".join(out)


def _open_aes(raw: bytes, info, budget, limit: int) -> tuple[bytes, str] | None:
    field = _aes_field(info.extra)
    if field is None:
        return None
    version, n, method = field
    salt = n // 2                       # 8, 12 or 16 bytes
    if len(raw) < salt + 12:
        return None
    check, body, code = raw[salt:salt + 2], raw[salt + 2:-10], raw[-10:]
    for password in budget.passwords:
        for form in _forms(password):
            # The key, the authentication key and a 2-byte check, which a wrong password passes
            # once in 65536 tries; the authentication code over the encrypted data says for sure.
            keys = hashlib.pbkdf2_hmac("sha1", form, raw[:salt], 1000, 2 * n + 2)
            if keys[-2:] != check or hmac.new(keys[n:2 * n], body, hashlib.sha1).digest()[:10] != code:
                continue
            if not _affordable(budget, len(body)):
                return None
            content = _inflate(method, _ctr(keys[:n], body), limit)
            if content is None or len(content) > limit:
                return None
            if version == 1 and zlib.crc32(content) != info.CRC:     # AE-2 leaves the CRC out
                return None
            return content, password
    return None
