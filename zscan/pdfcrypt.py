"""Opening encrypted PDFs that open without a password, so that their scripts and files get checked.

Most encrypted PDFs need no password to open: the encryption only sets what a reader allows
(printing, copying), and malicious ones use it to hide their scripts from scanners. A reader opens
them with the empty password, and so does this: the PDF standard security handler, revisions 2 to
6 (RC4 with 40 to 128-bit keys, AES-128 and AES-256), as ISO 32000-2 section 7.6 describes it. The
standard library has neither RC4 nor AES, so both are here in plain Python; the `cryptography`
package does the same work much faster when it is installed. Only decryption is needed, apart from
the AES encryption inside the AES-256 password check.
"""
from __future__ import annotations

import functools
import hashlib
import struct
import warnings

# The padding the standard appends to a password (ISO 32000-2, 7.6.4.3.2).
PAD = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")

RC4, AES128, AES256, IDENTITY = "RC4", "AES-128", "AES-256", "none"


class Locked(Exception):
    """The document can't be opened with the empty password; the message says why, in a few words
    ("needs a password", "damaged settings")."""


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


# ---------------------------------------------------------------- AES (FIPS 197)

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
    # InvSubBytes followed by multiplying by each InvMixColumns coefficient, for bytes.translate.
    inverse = [bytes(mul(m, inv[a]) for a in range(256)) for m in (14, 11, 13, 9)]
    return sbox, bytes(inv), te, inverse, mul


_SBOX, _INV, _TE, _INV_MIX, _mul = _tables()
# InvShiftRows: where each byte of a 16-byte block comes from (state byte r + 4c is row r, column c).
_UNSHIFT = [r + 4 * ((c - r) % 4) for c in range(4) for r in range(4)]
_CHUNK = 1 << 14                            # bytes decrypted at a time (the fastest size)


@functools.lru_cache(maxsize=512)
def _expand(key: bytes) -> tuple[tuple[int, ...], tuple[bytes, ...], int]:
    """The round keys as words (for encrypting), the round keys of the equivalent inverse cipher as
    16-byte blocks in the order decrypting uses them, and the number of rounds."""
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
    return tuple(w), tuple(inverse), rounds


@functools.lru_cache(maxsize=1)
def _masks():
    """Byte masks over a whole chunk, for turning the bytes of each 4-byte column."""
    def mask(pattern):
        return int.from_bytes(bytes(pattern) * (_CHUNK // 4), "big")
    return tuple(mask(p) for p in ([0, 255, 255, 255], [255, 0, 0, 0], [0, 0, 255, 255],
                                   [255, 255, 0, 0], [0, 0, 0, 255], [255, 255, 255, 0]))


def _decrypt_blocks(key: bytes, data: bytes) -> bytes:
    """AES decryption of each 16-byte block of data (at most _CHUNK bytes) on its own, all blocks at
    once: whole-buffer operations instead of a loop over the blocks, about eight times faster in
    plain Python. Each round is InvShiftRows, then InvSubBytes and InvMixColumns through four
    byte tables whose results are turned within their columns and added up, then the round key."""
    _, keys, rounds = _expand(key)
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
    rk, _, rounds = _expand(key)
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


def aes_open(key: bytes, data: bytes, whole: bool = True) -> bytes:
    """A string or stream as PDF AES encryption stores it: 16 bytes of IV, then CBC with padding.
    whole=False: data is only the beginning, so there is no padding to take off."""
    body = data[16:len(data) - (len(data) - 16) % 16] if len(data) > 16 else b""
    if not body:
        return b""
    out = aes_cbc_decrypt(key, data[:16], body)
    if whole:
        n = out[-1]
        if 1 <= n <= 16 and out.endswith(bytes([n]) * n):
            out = out[:-n]
    return out


# ---------------------------------------------------------------- the standard security handler

def _hash_r6(password: bytes, salt: bytes, udata: bytes = b"") -> bytes:
    """Algorithm 2.B of ISO 32000-2: the AES-256 (revision 6) password hash."""
    k = hashlib.sha256(password + salt + udata).digest()
    rounds = 0
    while True:
        e = aes_cbc_encrypt(k[:16], k[16:32], (password + k + udata) * 64)
        k = hashlib.new(("sha256", "sha384", "sha512")[sum(e[:16]) % 3], e).digest()
        rounds += 1
        if rounds >= 64 and e[-1] <= rounds - 32:
            return k[:32]


class Decryptor:
    """An opened document's key, and how each kind of its data is encrypted."""

    def __init__(self, revision: int, key: bytes, strings: str, streams: str, files: str,
                 metadata: bool, filters: dict):
        self.revision, self.key = revision, key
        self.strings, self.streams, self.files = strings, streams, files
        self.metadata = metadata            # whether metadata streams are encrypted too
        self.filters = filters              # crypt filter name -> method, for streams that name one
        self._keys: dict[tuple, bytes] = {}

    def method(self, name) -> str:
        """The method of the crypt filter a stream names (its own /Crypt filter)."""
        return IDENTITY if name in (None, "Identity") else self.filters.get(name, IDENTITY)

    def _object_key(self, num: int, gen: int, method: str) -> bytes:
        if method == AES256:
            return self.key
        key = self._keys.get((num, gen, method))
        if key is None:
            salt = b"sAlT" if method == AES128 else b""
            digest = hashlib.md5(self.key + (num & 0xFFFFFF).to_bytes(3, "little")
                                 + (gen & 0xFFFF).to_bytes(2, "little") + salt).digest()
            key = digest[:min(len(self.key) + 5, 16)]
            if len(self._keys) > 4096:
                self._keys.clear()
            self._keys[num, gen, method] = key
        return key

    def open(self, data: bytes, num: int, gen: int, method: str, whole: bool = True) -> bytes:
        """data as decrypted for object num gen. whole=False: data is only the beginning."""
        if method == IDENTITY or not data:
            return data
        key = self._object_key(num, gen, method)
        return rc4(key, data) if method == RC4 else aes_open(key, data, whole)

    def string(self, data: bytes, num: int, gen: int) -> bytes:
        return self.open(data, num, gen, self.strings)


def _key_bytes(length, default: int) -> int:
    """A key length given in bits (as the standard says) or in bytes (as some writers put it)."""
    if type(length) is int:
        if 40 <= length <= 256 and length % 8 == 0:
            return min(length // 8, 16)
        if 5 <= length <= 16:
            return length
    return default


def open_document(encrypt, first_id, resolve) -> Decryptor:
    """The decryptor for a document, from its /Encrypt dictionary and the first string of its
    trailer's /ID, opened with the empty password. resolve: gives the value a reference points at
    (strings as stored). Raises Locked, saying why in plain words, when that doesn't open it."""
    if not isinstance(encrypt, dict):
        raise Locked("damaged settings")
    handler = resolve(encrypt.get("Filter"))
    if not isinstance(handler, str):
        raise Locked("damaged settings")
    if handler != "Standard":
        if handler == "Adobe.PubSec":
            raise Locked("only for the holders of certain certificates")
        raise Locked(f"unknown method /{handler}")
    v, r, p = (resolve(encrypt.get(k)) for k in ("V", "R", "P"))
    o, u = (bytes(x) if isinstance(x, bytes) else b"" for x in (resolve(encrypt.get("O")), resolve(encrypt.get("U"))))
    if type(v) is not int or type(r) is not int or type(p) is not int:
        raise Locked("damaged settings")
    if not 2 <= r <= 6:
        raise Locked(f"unknown method (revision {r})")
    metadata = resolve(encrypt.get("EncryptMetadata")) is not False
    filters, lengths = {}, {}
    table = resolve(encrypt.get("CF"))
    if v >= 4 and isinstance(table, dict):
        for name, spec in table.items():
            spec = resolve(spec)
            cfm = resolve(spec.get("CFM")) if isinstance(spec, dict) else None
            method = {"V2": RC4, "AESV2": AES128, "AESV3": AES256}.get(cfm, IDENTITY)
            filters[name] = AES256 if r >= 5 and method != IDENTITY else method
            lengths[name] = resolve(spec.get("Length")) if isinstance(spec, dict) else None
    if v >= 4:
        def chosen(key, fallback):
            name = resolve(encrypt.get(key))
            return fallback if name is None else IDENTITY if name == "Identity" else filters.get(name, IDENTITY)
        strings, streams = chosen("StrF", IDENTITY), chosen("StmF", IDENTITY)
        files = chosen("EFF", streams)
    else:
        strings = streams = files = RC4
    if r >= 5:
        key = _open_aes256(encrypt, r, u, resolve)
        return Decryptor(r, key, strings, streams, files, metadata, filters)
    # Revisions 2 to 4: an MD5-based key of 40 to 128 bits.
    if r == 2:
        n = 5
    elif AES128 in (strings, streams, files):
        n = 16
    elif v >= 4:
        name = resolve(encrypt.get("StmF"))
        n = _key_bytes(lengths.get(name), _key_bytes(resolve(encrypt.get("Length")), 16))
    else:
        n = _key_bytes(resolve(encrypt.get("Length")), 5)
    if len(o) < 32 or len(u) < 16:
        raise Locked("damaged settings")
    first_id = bytes(first_id) if isinstance(first_id, bytes) else b""
    key = _file_key(PAD, o, p, first_id, r, n, metadata)
    if not _user_key_ok(key, u, first_id, r):
        # The empty password can also be the owner password, which unlocks the user password
        # kept (encrypted) in /O. Readers ask for one then, but zscan can read it all the same.
        digest = hashlib.md5(PAD).digest()
        if r >= 3:
            for _ in range(50):
                digest = hashlib.md5(digest).digest()
        owner = digest[:n]
        password = o[:32]
        for i in range(19, -1, -1) if r >= 3 else (0,):
            password = rc4(bytes(b ^ i for b in owner), password)
        key = _file_key(password, o, p, first_id, r, n, metadata)
        if not _user_key_ok(key, u, first_id, r):
            raise Locked("needs a password")
    return Decryptor(r, key, strings, streams, files, metadata, filters)


def _file_key(password: bytes, o: bytes, p: int, first_id: bytes, r: int, n: int, metadata: bool) -> bytes:
    """Algorithm 2: the file key of revisions 2 to 4, from a password padded to 32 bytes."""
    digest = hashlib.md5(password + o[:32] + struct.pack("<I", p & 0xFFFFFFFF) + first_id
                         + (b"" if r < 4 or metadata else b"\xff\xff\xff\xff")).digest()
    if r >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest[:n]).digest()
    return digest[:n]


def _user_key_ok(key: bytes, u: bytes, first_id: bytes, r: int) -> bool:
    """Algorithms 4 and 5: whether the key makes the document's /U."""
    if r == 2:
        return rc4(key, PAD) == u[:32]
    check = rc4(key, hashlib.md5(PAD + first_id).digest())
    for i in range(1, 20):
        check = rc4(bytes(b ^ i for b in key), check)
    return check == u[:16]


def _open_aes256(encrypt: dict, r: int, u: bytes, resolve) -> bytes:
    """The file key of an AES-256 document (revisions 5 and 6), with the empty password as the
    user password or else as the owner password."""
    o, ue, oe, perms = (resolve(encrypt.get(k)) for k in ("O", "UE", "OE", "Perms"))
    o, ue, oe, perms = (bytes(x) if isinstance(x, bytes) else b"" for x in (o, ue, oe, perms))
    if len(u) < 48 or len(ue) < 32:
        raise Locked("damaged settings")

    def digest(salt: bytes, udata: bytes = b"") -> bytes:
        return hashlib.sha256(salt + udata).digest() if r == 5 else _hash_r6(b"", salt, udata)

    def right(key: bytes) -> bool:
        # /Perms holds the permissions encrypted with the file key, with "adb" in the middle.
        return len(perms) >= 16 and aes_cbc_decrypt(key, bytes(16), perms[:16])[9:12] == b"adb"

    # The key first, checked against /Perms: in plain Python the revision 6 hash takes a fifth of a
    # second, so this saves doing it twice. Only the password check can say that it is wrong.
    key = aes_cbc_decrypt(digest(u[40:48]), bytes(16), ue[:32])
    if right(key) or digest(u[32:40]) == u[:32]:
        return key
    if len(o) >= 48 and len(oe) >= 32 and digest(o[32:40], u[:48]) == o[:32]:
        return aes_cbc_decrypt(digest(o[40:48], u[:48]), bytes(16), oe[:32])
    raise Locked("needs a password")
