"""Opening encrypted PDFs that open without a password, so that their scripts and files get checked.

Most encrypted PDFs need no password to open: the encryption only sets what a reader allows
(printing, copying), and malicious ones use it to hide their scripts from scanners. A reader opens
them with the empty password, and so does this: the PDF standard security handler, revisions 2 to
6 (RC4 with 40 to 128-bit keys, AES-128 and AES-256), as ISO 32000-2 section 7.6 describes it. The
ciphers are in ciphers.py.
"""
from __future__ import annotations

import hashlib
import struct
import unicodedata

from .ciphers import aes_cbc_decrypt, aes_cbc_encrypt, fast, rc4

# A password check of AES-256 (revision 6) takes a fifth to a third of a second in plain Python (a
# millisecond or two with the cryptography package), so without it only the first few of the
# passwords a message gives are tried.
MAX_SLOW_TRIES = 4
# The padding the standard appends to a password (ISO 32000-2, 7.6.4.3.2).
PAD = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")

RC4, AES128, AES256, IDENTITY = "RC4", "AES-128", "AES-256", "none"


class Locked(Exception):
    """The document can't be opened with the empty password; the message says why, in a few words
    ("needs a password", "damaged settings")."""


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
                 metadata: bool, filters: dict, password: str = ""):
        self.revision, self.key = revision, key
        self.password = password            # the password that opened it ("": the empty one)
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


def open_document(encrypt, first_id, resolve, passwords=()) -> Decryptor:
    """The decryptor for a document, from its /Encrypt dictionary and the first string of its
    trailer's /ID, opened with the empty password or else one of passwords (str: the ones that the
    message carrying the document gives). resolve: gives the value a reference points at (strings
    as stored). Raises Locked, saying why in plain words, when none of them opens it."""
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
        key, password = _open_aes256(encrypt, r, u, resolve, passwords)
        return Decryptor(r, key, strings, streams, files, metadata, filters, password)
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
    for password in ("", *passwords):
        for padded in _padded(password):
            # A password is the user password, or the owner password, which unlocks the user
            # password kept (encrypted) in /O. Readers then ask for it, but zscan can read it all
            # the same: that is how the empty password opens a document without a user password.
            for user in (padded, _unlocked_by_owner(padded, o, r, n)):
                key = _file_key(user, o, p, first_id, r, n, metadata)
                if _user_key_ok(key, u, first_id, r):
                    return Decryptor(r, key, strings, streams, files, metadata, filters, password)
    raise Locked("needs a password")


def _padded(password: str) -> list[bytes]:
    """A password of revisions 2 to 4 as the standard pads it to 32 bytes, in the encodings it may
    have been written in (PDFDocEncoding, which Latin-1 matches in its letters, or UTF-8)."""
    forms = []
    for encoding in ("latin-1", "utf-8"):
        try:
            form = password.encode(encoding)
        except UnicodeEncodeError:
            continue
        if form not in forms:
            forms.append(form)
    return [(form + PAD)[:32] for form in forms]


def _unlocked_by_owner(padded: bytes, o: bytes, r: int, n: int) -> bytes:
    """Algorithm 7: the user password that a (padded) owner password unlocks from /O."""
    digest = hashlib.md5(padded).digest()
    if r >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest).digest()
    owner, user = digest[:n], o[:32]
    for i in range(19, -1, -1) if r >= 3 else (0,):
        user = rc4(bytes(b ^ i for b in owner), user)
    return user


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


def _open_aes256(encrypt: dict, r: int, u: bytes, resolve, passwords=()) -> tuple[bytes, str]:
    """The file key of an AES-256 document (revisions 5 and 6) and the password that gives it: the
    empty one or one of passwords, as the user password or else as the owner password."""
    o, ue, oe, perms = (resolve(encrypt.get(k)) for k in ("O", "UE", "OE", "Perms"))
    o, ue, oe, perms = (bytes(x) if isinstance(x, bytes) else b"" for x in (o, ue, oe, perms))
    if len(u) < 48 or len(ue) < 32:
        raise Locked("damaged settings")

    def digest(salt: bytes, udata: bytes = b"", password: bytes = b"") -> bytes:
        return hashlib.sha256(password + salt + udata).digest() if r == 5 else _hash_r6(password, salt, udata)

    def right(key: bytes) -> bool:
        # /Perms holds the permissions encrypted with the file key, with "adb" in the middle.
        return len(perms) >= 16 and aes_cbc_decrypt(key, bytes(16), perms[:16])[9:12] == b"adb"

    # The key first, checked against /Perms: in plain Python the revision 6 hash takes a fifth of a
    # second, so this saves doing it twice. Only the password check can say that it is wrong.
    key = aes_cbc_decrypt(digest(u[40:48]), bytes(16), ue[:32])
    if right(key) or digest(u[32:40]) == u[:32]:
        return key, ""
    owner = len(o) >= 48 and len(oe) >= 32
    if owner and digest(o[32:40], u[:48]) == o[:32]:
        return aes_cbc_decrypt(digest(o[40:48], u[:48]), bytes(16), oe[:32]), ""
    # Then the passwords the message gives, as revisions 5 and 6 take them: normalised (as SASLprep
    # does), UTF-8, at most 127 bytes. Each is checked before the key is worked out from it, since
    # most will be wrong; the user password first, as that is the one a sender hands out.
    tries = [(p, unicodedata.normalize("NFKC", p).encode("utf-8")[:127]) for p in passwords if p]
    if r >= 6 and not fast():
        tries = tries[:MAX_SLOW_TRIES]
    for password, form in tries:
        if digest(u[32:40], password=form) == u[:32]:
            return aes_cbc_decrypt(digest(u[40:48], password=form), bytes(16), ue[:32]), password
    for password, form in tries if owner else ():
        if digest(o[32:40], u[:48], form) == o[:32]:
            return aes_cbc_decrypt(digest(o[40:48], u[:48], form), bytes(16), oe[:32]), password
    raise Locked("needs a password")
