"""Ciphers for opening encrypted files: RC4 and AES (FIPS 197), in plain Python.

The standard library has neither, and zscan needs them to read what encryption hides from a
scanner (PDFs that open without a password, archives and documents whose password the message
gives). The `cryptography` package does the same work much faster when it is installed; without
it, AES runs over whole buffers at once, which is several times faster in plain Python than going
block by block.
"""
from __future__ import annotations

import functools
import struct
import warnings

# ---------------------------------------------------------------- the optional fast backend

_backend: tuple | None = None


def _fast():
    """(Cipher, algorithms, modes, ARC4) from the cryptography package, or None without it."""
    global _backend
    if _backend is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            try:
                from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
            except ImportError:         # before version 43
                ARC4 = getattr(algorithms, "ARC4", None)
            _backend = (Cipher, algorithms, modes, ARC4)
        except Exception:  # noqa: BLE001 - not installed, or broken: plain Python does the same
            _backend = ()
    return _backend or None


def fast() -> bool:
    """Whether decryption runs at native speed (the cryptography package is installed)."""
    return _fast() is not None


# ---------------------------------------------------------------- RC4

def rc4(key: bytes, data: bytes) -> bytes:
    backend = _fast()
    if backend and backend[3] is not None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                return backend[0](backend[3](key), mode=None).decryptor().update(data)
        except Exception:  # noqa: BLE001 - a build without RC4: plain Python below
            pass
    s = list(range(256))
    j, n = 0, len(key)
    for i in range(256):
        j = (j + s[i] + key[i % n]) & 255
        s[i], s[j] = s[j], s[i]
    stream = bytearray(len(data))
    i = j = 0
    for k in range(len(data)):
        i = (i + 1) & 255
        si = s[i]
        j = (j + si) & 255
        sj = s[j]
        s[i], s[j] = sj, si
        stream[k] = s[(si + sj) & 255]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


# ---------------------------------------------------------------- AES

def _tables():
    exp, log = [0] * 512, [0] * 256
    x = 1
    for i in range(255):                    # powers of 3, a generator of GF(2^8)
        exp[i] = exp[i + 255] = x
        log[x] = i
        x ^= (x << 1) ^ (0x11B if x & 0x80 else 0)
    sbox, inv = [0] * 256, [0] * 256
    for a in range(256):
        b = exp[255 - log[a]] if a else 0   # the inverse in GF(2^8), then the affine map
        s = b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6)) ^ ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4))
        s = (s ^ 0x63) & 0xFF
        sbox[a], inv[s] = s, a

    def mul(a, b):
        return exp[log[a] + log[b]] if a and b else 0

    te = [[0] * 256 for _ in range(4)]      # SubBytes and MixColumns for one byte, by its row
    for a in range(256):
        s = sbox[a]
        w = (mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3)
        for r in range(4):
            te[r][a] = ((w >> (8 * r)) | (w << (32 - 8 * r))) & 0xFFFFFFFF
    # SubBytes followed by multiplying by the MixColumns coefficients 2 and 3, and InvSubBytes
    # followed by each InvMixColumns coefficient, for bytes.translate.
    forward = [bytes(mul(m, sbox[a]) for a in range(256)) for m in (2, 3)] + [bytes(sbox)]
    inverse = [bytes(mul(m, inv[a]) for a in range(256)) for m in (14, 11, 13, 9)]
    return sbox, bytes(inv), te, forward, inverse, mul


_SBOX, _INV, _TE, _MIX, _INV_MIX, _mul = _tables()
# ShiftRows and InvShiftRows: where each byte of a 16-byte block comes from (state byte r + 4c is
# row r, column c).
_SHIFT = [r + 4 * ((c + r) % 4) for c in range(4) for r in range(4)]
_UNSHIFT = [r + 4 * ((c - r) % 4) for c in range(4) for r in range(4)]
_CHUNK = 1 << 14                            # bytes worked on at a time (the fastest size)


@functools.lru_cache(maxsize=512)
def _expand(key: bytes) -> tuple[tuple[int, ...], tuple[bytes, ...], tuple[bytes, ...], int]:
    """The round keys as words and as 16-byte blocks (for encrypting), the round keys of the
    equivalent inverse cipher as blocks in the order decrypting uses them, and the number of rounds."""
    nk = len(key) // 4
    rounds = nk + 6
    w = list(struct.unpack(f">{nk}I", key))
    rcon, s = 1, _SBOX
    for i in range(nk, 4 * (rounds + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((s[(t >> 16) & 255] << 24) | (s[(t >> 8) & 255] << 16) | (s[t & 255] << 8) | s[t >> 24]) ^ (rcon << 24)
            rcon = _mul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = (s[t >> 24] << 24) | (s[(t >> 16) & 255] << 16) | (s[(t >> 8) & 255] << 8) | s[t & 255]
        w.append(w[i - nk] ^ t)
    raw = struct.pack(f">{len(w)}I", *w)
    blocks = [raw[16 * r:16 * r + 16] for r in range(rounds + 1)]
    m14, m11, m13, m9 = (bytes(_mul(m, a) for a in range(256)) for m in (14, 11, 13, 9))
    inverse = [blocks[rounds]]
    for r in range(rounds - 1, 0, -1):      # InvMixColumns of the middle round keys
        b = blocks[r]
        inverse.append(bytes(m14[b[i]] ^ m11[b[i - i % 4 + (i + 1) % 4]] ^ m13[b[i - i % 4 + (i + 2) % 4]]
                             ^ m9[b[i - i % 4 + (i + 3) % 4]] for i in range(16)))
    inverse.append(blocks[0])
    return tuple(w), tuple(blocks), tuple(inverse), rounds


@functools.lru_cache(maxsize=1)
def _masks():
    """Byte masks over a whole chunk, for turning the bytes of each 4-byte column."""
    def mask(pattern):
        return int.from_bytes(bytes(pattern) * (_CHUNK // 4), "big")
    return tuple(mask(p) for p in ([0, 255, 255, 255], [255, 0, 0, 0], [0, 0, 255, 255],
                                   [255, 255, 0, 0], [0, 0, 0, 255], [255, 255, 255, 0]))


def _encrypt_blocks(key: bytes, data: bytes) -> bytes:
    """AES encryption of each 16-byte block of data (at most _CHUNK bytes) on its own, all blocks at
    once, as _decrypt_blocks below does it: ShiftRows, then SubBytes and MixColumns through three
    byte tables (the coefficients 2, 3 and 1) whose results are turned within their columns."""
    _, keys, _, rounds = _expand(key)
    size = len(data)
    n = size // 16
    drop = 8 * (_CHUNK - size)
    hi3, lo1, hi2, lo2, hi1, lo3 = (m >> drop for m in _masks())
    m2, m3, m1 = _MIX
    shift = _SHIFT
    s = (int.from_bytes(data, "big") ^ int.from_bytes(keys[0] * n, "big")).to_bytes(size, "big")
    t = bytearray(size)
    for r in range(1, rounds):
        for j in range(16):
            t[j::16] = s[shift[j]::16]
        b = int.from_bytes(t.translate(m3), "big")
        c = int.from_bytes(t.translate(m1), "big")
        s = (int.from_bytes(t.translate(m2), "big") ^ int.from_bytes(keys[r] * n, "big")
             ^ ((b & hi3) << 8) ^ ((b & lo1) >> 24) ^ ((c & hi2) << 16) ^ ((c & lo2) >> 16)
             ^ ((c & hi1) << 24) ^ ((c & lo3) >> 8)).to_bytes(size, "big")
    for j in range(16):
        t[j::16] = s[shift[j]::16]
    return (int.from_bytes(t.translate(m1), "big") ^ int.from_bytes(keys[rounds] * n, "big")).to_bytes(size, "big")


def _decrypt_blocks(key: bytes, data: bytes) -> bytes:
    """AES decryption of each 16-byte block of data (at most _CHUNK bytes) on its own, all blocks at
    once: whole-buffer operations instead of a loop over the blocks, about eight times faster in
    plain Python. Each round is InvShiftRows, then InvSubBytes and InvMixColumns through four
    byte tables whose results are turned within their columns and added up, then the round key."""
    _, _, keys, rounds = _expand(key)
    size = len(data)
    n = size // 16
    drop = 8 * (_CHUNK - size)
    hi3, lo1, hi2, lo2, hi1, lo3 = (m >> drop for m in _masks())
    m14, m11, m13, m9 = _INV_MIX
    unshift = _UNSHIFT
    s = (int.from_bytes(data, "big") ^ int.from_bytes(keys[0] * n, "big")).to_bytes(size, "big")
    t = bytearray(size)
    for r in range(1, rounds):
        for j in range(16):
            t[j::16] = s[unshift[j]::16]
        b = int.from_bytes(t.translate(m11), "big")
        c = int.from_bytes(t.translate(m13), "big")
        d = int.from_bytes(t.translate(m9), "big")
        s = (int.from_bytes(t.translate(m14), "big") ^ int.from_bytes(keys[r] * n, "big")
             ^ ((b & hi3) << 8) ^ ((b & lo1) >> 24) ^ ((c & hi2) << 16) ^ ((c & lo2) >> 16)
             ^ ((d & hi1) << 24) ^ ((d & lo3) >> 8)).to_bytes(size, "big")
    for j in range(16):
        t[j::16] = s[unshift[j]::16]
    return (int.from_bytes(t.translate(_INV), "big") ^ int.from_bytes(keys[rounds] * n, "big")).to_bytes(size, "big")


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES in CBC mode, without removing padding (data is a whole number of blocks)."""
    backend = _fast()
    if backend:
        cipher, algorithms, modes, _ = backend
        return cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(data)
    out = []
    for at in range(0, len(data), _CHUNK):
        piece = data[at:at + _CHUNK]
        before = iv + piece[:-16] if at == 0 else data[at - 16:at + len(piece) - 16]
        plain = int.from_bytes(_decrypt_blocks(key, piece), "big") ^ int.from_bytes(before, "big")
        out.append(plain.to_bytes(len(piece), "big"))
    return b"".join(out)


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES in CBC mode, without padding (data is a whole number of blocks)."""
    backend = _fast()
    if backend:
        cipher, algorithms, modes, _ = backend
        return cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(data)
    rk, _, _, rounds = _expand(key)
    te0, te1, te2, te3 = _TE
    s = _SBOX
    words = struct.unpack(f">{len(data) // 4}I", data)
    c0, c1, c2, c3 = struct.unpack(">4I", iv)
    out = []
    last = 4 * rounds
    for i in range(0, len(words), 4):
        s0, s1, s2, s3 = (words[i] ^ c0 ^ rk[0], words[i + 1] ^ c1 ^ rk[1],
                          words[i + 2] ^ c2 ^ rk[2], words[i + 3] ^ c3 ^ rk[3])
        for k in range(4, last, 4):
            s0, s1, s2, s3 = (
                te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ rk[k],
                te0[s1 >> 24] ^ te1[(s2 >> 16) & 255] ^ te2[(s3 >> 8) & 255] ^ te3[s0 & 255] ^ rk[k + 1],
                te0[s2 >> 24] ^ te1[(s3 >> 16) & 255] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ rk[k + 2],
                te0[s3 >> 24] ^ te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ rk[k + 3])
        c0 = (s[s0 >> 24] << 24 | s[(s1 >> 16) & 255] << 16 | s[(s2 >> 8) & 255] << 8 | s[s3 & 255]) ^ rk[last]
        c1 = (s[s1 >> 24] << 24 | s[(s2 >> 16) & 255] << 16 | s[(s3 >> 8) & 255] << 8 | s[s0 & 255]) ^ rk[last + 1]
        c2 = (s[s2 >> 24] << 24 | s[(s3 >> 16) & 255] << 16 | s[(s0 >> 8) & 255] << 8 | s[s1 & 255]) ^ rk[last + 2]
        c3 = (s[s3 >> 24] << 24 | s[(s0 >> 16) & 255] << 16 | s[(s1 >> 8) & 255] << 8 | s[s2 & 255]) ^ rk[last + 3]
        out += (c0, c1, c2, c3)
    return struct.pack(f">{len(out)}I", *out)


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """AES encryption of each 16-byte block on its own (data is a whole number of blocks): the
    building block of counter modes."""
    backend = _fast()
    if backend:
        cipher, algorithms, modes, _ = backend
        return cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)
    return b"".join(_encrypt_blocks(key, data[at:at + _CHUNK]) for at in range(0, len(data), _CHUNK))


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """AES decryption of each 16-byte block on its own (data is a whole number of blocks)."""
    backend = _fast()
    if backend:
        cipher, algorithms, modes, _ = backend
        return cipher(algorithms.AES(key), modes.ECB()).decryptor().update(data)
    return b"".join(_decrypt_blocks(key, data[at:at + _CHUNK]) for at in range(0, len(data), _CHUNK))
