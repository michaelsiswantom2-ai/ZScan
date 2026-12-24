"""Opening encrypted Office files, so that the macros, links and objects their encryption hides
get the same checks as in any other document.

An Office 2007 or later document (docx, xlsx, pptx and their macro variants) saved with a
password is a zip encrypted whole and kept in an OLE file, in the streams EncryptionInfo and
EncryptedPackage. An Excel 97-2003 workbook (xls) encrypts the records of its Workbook stream,
its Excel 4.0 macro sheets among them, but not its VBA project. Excel opens a file encrypted with
the password "VelvetSweatshop" without asking for one, which exploit documents use to get past
scanners; others come with their password in the message that carries them. Both are tried:

- ECMA-376 Agile encryption (AES, with SHA-1 to SHA-512) and Standard encryption (AES-128 to
  256 with SHA-1), as MS-OFFCRYPTO 2.3.4 describes them;
- the RC4 encryption of Excel workbooks, with an MD5 key (2.3.6) or through CryptoAPI (2.3.5),
  as MS-XLS 2.2.10 applies it to the Workbook stream.

Word and PowerPoint 97-2003 documents, and documents protected with Rights Management, are
recognised as encrypted but not decrypted.
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
from collections import deque
from typing import Iterator
from xml.parsers import expat

from . import zips
from .analysis import Finding
from .archives import UNLOCKED, Budget, Member
from .ciphers import aes_cbc_decrypt, aes_ecb_decrypt, fast, rc4

try:
    import olefile
except ImportError:  # pragma: no cover - a dependency; the document checks note its absence
    olefile = None

VELVET = "VelvetSweatshop"          # the password Excel tries by itself
SOURCE = "document"
VELVET_TITLE = "Encrypted with Excel's built-in password (VelvetSweatshop)"
LOCKED_TITLE = "Password-protected Office document"
# Hash rounds spent trying passwords: on one document (Office's 100,000-round key takes about
# 0.1 s a password in Python), and on all the documents of one file scanned, such as an archive.
MAX_SPINS = 2_000_000
MAX_SPINS_TOTAL = 20_000_000
MAX_DECRYPT = 256 << 20             # bytes decrypted of one document with the cryptography package...
MAX_DECRYPT_PLAIN = 16 << 20        # ...and in plain Python (about 5 MB a second)

BOF, FILEPASS, BOUNDSHEET = 0x0809, 0x002F, 0x0085
# Records of the Workbook stream that stay unencrypted (MS-XLS 2.2.10): BOF, FilePass, UsrExcl,
# FileLock, InterfaceHdr, RRDInfo and RRDHead; of BoundSheet8, the stream position it starts with.
_PLAIN_RECORDS = {BOF, FILEPASS, 0x0194, 0x0195, 0x00E1, 0x0196, 0x0138}

_AGILE_KEYS = (bytes.fromhex("fea7d2763b4b9e79"),      # the block keys of 2.3.4.13: verifier input,
               bytes.fromhex("d7aa0f6d3061344e"),      # its hash,
               bytes.fromhex("146e0be7abacd0d6"))      # and the secret key
_HASHES = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA384": hashlib.sha384,
           "SHA512": hashlib.sha512, "MD5": hashlib.md5}
_AES_IDS = {0x660E: 16, 0x660F: 24, 0x6610: 32}         # CryptoAPI algorithm ids, key bytes
_RC4_ID = 0x6801
_SEGMENT = 4096                     # Agile encrypts the package in segments of this size
_RC4_BLOCK = 1024                   # and Excel's RC4 starts a new key every this many bytes
_STEP = 256 * _SEGMENT              # package bytes decrypted at a time

# Encrypted kinds that are only recognised, and why.
_NOT_DECRYPTED = {
    "doc": "a Word 97-2003 document, which zscan does not decrypt",
    "ppt": "a PowerPoint 97-2003 presentation, which zscan does not decrypt",
    "irm": "with Rights Management, which only the sender's server unlocks",
}


class Locked(Exception):
    """The file could not be decrypted; the message says why, in plain words. password: the one that
    fits, when it was found but the content was too large to decrypt (size)."""

    def __init__(self, why: str, password: str | None = None, size: int = 0):
        super().__init__(why)
        self.password = password
        self.size = size


class _Spins:
    """The hash rounds still to spend on trying passwords."""

    def __init__(self, left: int) -> None:
        self.left = left
        self.used = 0

    def take(self, n: int) -> None:
        if n > self.left:
            raise Locked("trying passwords on it would take too long")
        self.left -= n
        self.used += n


def _size(n: int) -> str:
    return f"{n >> 20} MiB" if n >= 1 << 20 else f"{n >> 10} KiB"


def _utf16(password: str) -> bytes:
    return password.encode("utf-16-le")


def _iv(value: bytes) -> bytes:
    """An AES initialization vector from a salt or hash: padded with 0x36 or cut to 16 bytes (2.3.4.12)."""
    return (value + b"\x36" * 16)[:16]


# ---------------------------------------------------------------- Office 2007 and later (ECMA-376)

_KEEP = 8                           # settings elements of one name kept from the start, and from the end


def _settings(raw: bytes) -> tuple[list[dict], list[dict]]:
    """The keyData elements and the password encryptedKey elements (those with a spinCount) of Agile
    encryption settings, read with an XML parser: comments, CDATA sections and processing instructions
    hold no elements, and a quoted value may hold ">". Elements match by name whatever their place or
    namespace, as LibreOffice reads them, and come in the order to try them: the last (the one
    LibreOffice uses), then the first, then those between, at most 16. Reading stops at an error, such
    as junk after the root element, keeping what came before it; a DOCTYPE is refused, so no entity
    can be declared."""
    found = {"keyData": ([], deque(maxlen=_KEEP)), "encryptedKey": ([], deque(maxlen=_KEEP))}

    def start(name, attrs):
        local = name.rpartition(":")[2]
        if local == "keyData" or (local == "encryptedKey" and "spinCount" in attrs):
            first, last = found[local]
            (first if len(first) < _KEEP else last).append(attrs)

    def refuse(*_args):
        raise Locked("damaged encryption settings")

    parser = expat.ParserCreate()
    parser.StartElementHandler, parser.StartDoctypeDeclHandler = start, refuse
    try:
        parser.Parse(raw, True)
    except expat.ExpatError:
        pass
    kept = [first + list(last) for first, last in found.values()]
    return tuple(items[-1:] + items[:-1] for items in kept)


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(value)
    except ValueError as e:
        raise Locked("damaged encryption settings") from e


def _number(attrs: dict, name: str, low: int, high: int) -> int:
    try:
        n = int(attrs[name])
    except (KeyError, ValueError) as e:
        raise Locked("damaged encryption settings") from e
    if not low <= n <= high:
        raise Locked("damaged encryption settings")
    return n


def _cipher(attrs: dict) -> tuple:
    """The hash function, key size in bytes and salt of a keyData or encryptedKey element, checked."""
    algorithm = attrs.get("hashAlgorithm", "").upper().replace("-", "")
    if attrs.get("cipherAlgorithm", "").upper() != "AES" or attrs.get("cipherChaining") != "ChainingModeCBC":
        how = f"{attrs.get('cipherAlgorithm', '?')} in {attrs.get('cipherChaining', '?')}"
        raise Locked(f"encrypted with {how[:60]}, which zscan does not decrypt")
    if algorithm not in _HASHES:
        raise Locked(f"hashed with {algorithm[:20] or '?'}, which zscan does not support")
    key_bytes = _number(attrs, "keyBits", 128, 256) // 8
    salt = _b64(attrs.get("saltValue", ""))
    if key_bytes not in (16, 24, 32) or not salt or len(salt) > 65536:
        raise Locked("damaged encryption settings")
    return _HASHES[algorithm], key_bytes, salt


def _password_key(attrs: dict) -> tuple:
    """An encryptedKey element's settings, checked: those of _cipher, the spin count, and the
    encrypted verifier input, verifier hash and secret key."""
    settings = (*_cipher(attrs), _number(attrs, "spinCount", 0, 10_000_000))
    blobs = [_b64(attrs.get(name, "")) for name in
             ("encryptedVerifierHashInput", "encryptedVerifierHashValue", "encryptedKeyValue")]
    if not all(blob and len(blob) % 16 == 0 for blob in blobs):
        raise Locked("damaged encryption settings")
    return (*settings, *blobs)


def _checked(elements: list[dict], check) -> list[tuple]:
    """The settings of each element that passes the check; when none does, the first one's reason."""
    passed, why = [], None
    for attrs in elements:
        try:
            passed.append(check(attrs))
        except Locked as e:
            why = why or e
    if not passed:
        raise why or Locked("damaged encryption settings")
    return passed


def _package_key(keys: list[tuple], secret: bytes, package: bytes) -> tuple:
    """The hash, salt and key that decrypt the package: those of the first keyData element whose
    settings make the package's first block the start of a zip (as every Office package is), or else
    of the first that fits the secret key."""
    fits = [(hash_new, salt, secret[:n]) for hash_new, n, salt in keys if n <= len(secret)]
    if not fits:
        raise Locked("damaged encryption settings")
    block = package[8:24]
    for hash_new, salt, key in fits:
        iv = _iv(hash_new(salt + bytes(4)).digest())
        if len(block) == 16 and aes_cbc_decrypt(key, iv, block)[:4] == b"PK\x03\x04":
            return hash_new, salt, key
    return fits[0]


def _package_size(package: bytes, limit: int, password: str) -> tuple[int, bytes]:
    """The size of the zip an EncryptedPackage stream holds, and its encrypted bytes, whole blocks.
    The size takes 8 bytes, but only the low 4 are read, as Office writes nothing above them."""
    if len(package) < 8:
        raise Locked("damaged encryption settings")
    (size,) = struct.unpack_from("<I", package)
    if size > limit:
        raise Locked("too large", password, size)
    need = -(-size // 16) * 16
    if len(package) - 8 < need:
        raise Locked("cut off")
    return size, package[8:8 + need]


def _cbc_segments(key: bytes, salt: bytes, hash_new, body: bytes) -> bytes:
    """Agile's package encryption: AES-CBC over segments of 4096 bytes, each with its own IV (the
    hash of the salt and the segment number). Done a megabyte at a time: decrypt every block on its
    own, then add the block before it, or the segment's IV for its first."""
    out = []
    for start in range(0, len(body), _STEP):
        piece = body[start:start + _STEP]
        before = b"".join(_iv(hash_new(salt + struct.pack("<I", at // _SEGMENT)).digest())
                          + body[at:min(at + _SEGMENT, len(body)) - 16]
                          for at in range(start, start + len(piece), _SEGMENT))
        plain = aes_ecb_decrypt(key, piece)
        out.append((int.from_bytes(plain, "big") ^ int.from_bytes(before, "big")).to_bytes(len(piece), "big"))
    return b"".join(out)


def _agile(xml: bytes, package: bytes, passwords, spins: _Spins, limit: int) -> tuple[bytes, str]:
    """Agile encryption (2.3.4.10 to 2.3.4.13). Readers differ on settings written more than once, so
    each password key encryptor is tried, and the package is decrypted with the keyData that opens it."""
    keys, encryptors = _settings(xml)
    if not keys:
        raise Locked("damaged encryption settings")
    if not encryptors:                      # only key encryptors for certificates
        raise Locked("encrypted for a certificate, not a password")
    keys, encryptors = _checked(keys, _cipher), _checked(encryptors, _password_key)
    too_long = None
    for hash_new, key_bytes, salt, spin_count, hash_input, hash_value, secret in encryptors:
        iv = _iv(salt)
        for password in passwords:
            try:
                spins.take(spin_count + 1)
            except Locked as e:             # costs more than is left: the next one may cost less
                too_long = e
                break
            h = hash_new(salt + _utf16(password)).digest()
            for i in range(spin_count):
                h = hash_new(struct.pack("<I", i) + h).digest()
            k1, k2, k3 = ((hash_new(h + block).digest() + b"\x36" * key_bytes)[:key_bytes] for block in _AGILE_KEYS)
            verifier = aes_cbc_decrypt(k1, iv, hash_input)[:len(salt)]
            digest = hash_new(verifier).digest()
            if aes_cbc_decrypt(k2, iv, hash_value)[:len(digest)] != digest:
                continue
            data_hash, data_salt, key = _package_key(keys, aes_cbc_decrypt(k3, iv, secret), package)
            size, body = _package_size(package, limit, password)
            return _cbc_segments(key, data_salt, data_hash, body)[:size], password
    raise too_long or Locked("needs a password")


def _crypto_api(blob: bytes) -> tuple[int, int, bytes, bytes, bytes]:
    """(algorithm id, key bytes, salt, encrypted verifier, encrypted verifier hash) from the
    EncryptionHeader and EncryptionVerifier of CryptoAPI encryption (2.3.2, 2.3.3), as they follow
    the version: flags, header size, header, verifier."""
    if len(blob) < 8:
        raise Locked("damaged encryption settings")
    flags, size = struct.unpack_from("<II", blob)
    header, verifier = blob[8:8 + size], blob[8 + size:]
    if len(header) < 32 or len(verifier) < 40:
        raise Locked("damaged encryption settings")
    _flags, _extra, alg, alg_hash, bits = struct.unpack_from("<5I", header)
    if alg == 0:                                 # 0: as the flags say (fAES or not)
        alg = 0x660E if flags & 0x20 else _RC4_ID
    if alg_hash not in (0, 0x8004):              # SHA-1 (0: the default for the algorithm)
        raise Locked("damaged encryption settings")
    if bits == 0:
        bits = 40 if alg == _RC4_ID else 128
    salt_size, hash_size = struct.unpack_from("<I", verifier)[0], struct.unpack_from("<I", verifier, 36)[0]
    if salt_size != 16 or hash_size != 20:
        raise Locked("damaged encryption settings")
    return alg, bits // 8, verifier[4:20], verifier[20:36], verifier[40:]


def _standard(info: bytes, package: bytes, passwords, spins: _Spins, limit: int) -> tuple[bytes, str]:
    alg, n, salt, encrypted, encrypted_hash = _crypto_api(info[4:])
    if _AES_IDS.get(alg) != n or len(encrypted_hash) < 32:
        if alg == _RC4_ID:
            raise Locked("encrypted with RC4, which zscan does not decrypt for this kind of file")
        raise Locked("damaged encryption settings")
    for password in passwords:
        spins.take(50_001)
        h = hashlib.sha1(salt + _utf16(password)).digest()
        for i in range(50_000):
            h = hashlib.sha1(struct.pack("<I", i) + h).digest()
        h = hashlib.sha1(h + bytes(4)).digest().ljust(64, b"\0")
        x1 = hashlib.sha1(bytes(b ^ 0x36 for b in h)).digest()
        x2 = hashlib.sha1(bytes(b ^ 0x5C for b in h)).digest()
        key = (x1 + x2)[:n]
        verifier = aes_ecb_decrypt(key, encrypted)
        if aes_ecb_decrypt(key, encrypted_hash[:32])[:20] != hashlib.sha1(verifier).digest():
            continue
        size, body = _package_size(package, limit, password)
        return aes_ecb_decrypt(key, body)[:size], password
    raise Locked("needs a password")


def open_package(info: bytes, package: bytes, passwords, limit: int = MAX_DECRYPT,
                 spins: _Spins | None = None) -> tuple[bytes, str]:
    """The zip an encrypted Office 2007+ document keeps in its EncryptedPackage stream, and the one
    of passwords that opened it. info: its EncryptionInfo stream. Raises Locked."""
    spins = spins or _Spins(MAX_SPINS)
    if len(info) < 8:
        raise Locked("damaged encryption settings")
    major, minor, flags = struct.unpack_from("<HHI", info)
    if (major, minor) == (4, 4):
        return _agile(info[8:], package, passwords, spins, limit)
    if minor == 2 and major in (2, 3, 4) and flags & 0x24 == 0x24:      # fCryptoAPI and fAES
        return _standard(info, package, passwords, spins, limit)
    if minor == 3 and major in (3, 4):
        raise Locked("encrypted with an add-on method (extensible encryption), which zscan does not decrypt")
    raise Locked("damaged encryption settings")


# ---------------------------------------------------------------- Excel 97-2003 workbooks

def filepass(stream: bytes) -> bytes | None:
    """The body of a Workbook stream's FilePass record (its encryption settings), or None when the
    workbook is not encrypted. FilePass comes right after the first record, BOF."""
    if len(stream) < 8 or struct.unpack_from("<H", stream)[0] != BOF:
        return None
    pos = 4 + struct.unpack_from("<H", stream, 2)[0]
    if pos + 4 > len(stream) or struct.unpack_from("<H", stream, pos)[0] != FILEPASS:
        return None
    return stream[pos + 4:pos + 4 + struct.unpack_from("<H", stream, pos + 2)[0]]


def _rc4_keys(settings: bytes, password: str):
    """A function giving the RC4 key of each 1024-byte block of the stream, if password is right
    (else None), from a FilePass body using RC4."""
    major, minor = struct.unpack_from("<HH", settings, 2)
    if (major, minor) == (1, 1):
        if len(settings) < 54:
            raise Locked("damaged encryption settings")
        salt, encrypted = settings[6:22], settings[22:54]
        h0 = hashlib.md5(_utf16(password)).digest()[:5]
        base = hashlib.md5((h0 + salt) * 16).digest()[:5]

        def key(block: int) -> bytes:
            return hashlib.md5(base + struct.pack("<I", block)).digest()
        plain = rc4(key(0), encrypted)
        return key if hashlib.md5(plain[:16]).digest() == plain[16:32] else None
    if minor == 2 and major in (2, 3, 4):
        alg, n, salt, encrypted, encrypted_hash = _crypto_api(settings[6:])
        if alg != _RC4_ID or not 5 <= n <= 16 or len(encrypted_hash) < 20:
            raise Locked("damaged encryption settings")
        h0 = hashlib.sha1(salt + _utf16(password)).digest()

        def key(block: int) -> bytes:
            k = hashlib.sha1(h0 + struct.pack("<I", block)).digest()[:n]
            return k + bytes(11) if n == 5 else k          # 40-bit keys are padded, as CryptoAPI does
        plain = rc4(key(0), encrypted + encrypted_hash[:20])
        return key if hashlib.sha1(plain[:16]).digest() == plain[16:36] else None
    raise Locked("damaged encryption settings")


def decrypt_workbook(stream: bytes, passwords, limit: int = MAX_DECRYPT) -> tuple[bytes, str]:
    """An encrypted Workbook stream decrypted (record headers and the records that are never
    encrypted as they were), and the one of passwords that opened it. Raises Locked."""
    settings = filepass(stream)
    if settings is None:
        raise Locked("damaged encryption settings")
    # Excel 5 and 95 (BIFF5) and wEncryptionType 0 only obfuscate, with XOR.
    if struct.unpack_from("<H", stream, 4)[0] != 0x0600 or settings[:2] == b"\0\0":
        raise Locked("obfuscated with XOR (an old method), which zscan does not undo")
    if len(settings) < 6 or settings[:2] != b"\1\0":
        raise Locked("damaged encryption settings")
    for password in passwords:
        key = _rc4_keys(settings, password)
        if key is None:
            continue
        if len(stream) > limit:
            raise Locked("too large", password, len(stream))
        # Every byte takes the key stream byte for its place in the stream, headers included.
        flat = b"".join(rc4(key(b), stream[at:at + _RC4_BLOCK])
                        for b, at in enumerate(range(0, len(stream), _RC4_BLOCK)))
        out, pos = bytearray(stream), 0
        while pos + 4 <= len(stream):
            rtype, size = struct.unpack_from("<HH", stream, pos)
            start, end = pos + 4 + (4 if rtype == BOUNDSHEET else 0), min(pos + 4 + size, len(stream))
            if rtype not in _PLAIN_RECORDS and start < end:
                out[start:end] = flat[start:end]
            pos += 4 + size
        return bytes(out), password
    raise Locked("needs a password")


# ---------------------------------------------------------------- what the scanner calls

_KINDS = ((b"wordprocessingml", b"ms-word", "doc"), (b"spreadsheetml", b"ms-excel", "xls"),
          (b"presentationml", b"ms-powerpoint", "ppt"))
_MAIN = re.compile(rb'contenttype="([^"]*\.main(?:\+xml)?)"')


def _package_name(package: bytes) -> str:
    """decrypted.docx, .xlsm and so on, by the content type of the package's main part."""
    try:
        zf = zips.open(package)
    except Exception:  # noqa: BLE001 - not an Office document after all; scanned all the same
        return "EncryptedPackage (decrypted)"
    try:
        types = zf.content(zf.getinfo("[Content_Types].xml"), 1 << 20)[0].lower()
    except Exception:  # noqa: BLE001
        return "decrypted.zip"
    main = _MAIN.search(types)
    kind = main.group(1) if main else types
    for open_xml, microsoft, ext in _KINDS:
        if open_xml in kind or microsoft in kind:
            return f"decrypted.{ext}" + ("b" if b".binary." in kind else "m" if b"macroenabled" in kind else "x")
    return "decrypted.zip"


class Encrypted:
    """An encrypted Office file, as the scanner sees it: what kind it is, whether it opened, and the
    warning signs and notes that go with it. kind: "package" (Office 2007+), "xls", "doc", "ppt" or
    "irm" (recognised only), or None for an OLE file that is not an encrypted document."""

    def __init__(self, data: bytes):
        self.kind: str | None = None
        self.found: list[Finding] = []
        self.notes: list[str] = []
        self.workbook: bytes | None = None      # the decrypted Workbook stream of an xls
        self._streams: dict[str, bytes] = {}
        if olefile is None:
            return
        try:
            self._inspect(data)
        except Exception:  # noqa: BLE001 - damaged OLE files are the document checks' business
            self.kind, self._streams = None, {}

    def _inspect(self, data: bytes) -> None:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            if ole.exists("EncryptedPackage"):
                if not ole.exists("EncryptionInfo"):
                    self.kind = "irm"
                    return
                self.kind = "package"
                for name in ("EncryptionInfo", "EncryptedPackage"):
                    self._streams[name] = ole.openstream(name).read()
            elif ole.exists("Workbook") or ole.exists("Book"):
                stream = ole.openstream("Workbook" if ole.exists("Workbook") else "Book").read()
                if filepass(stream) is not None:
                    self.kind = "xls"
                    self._streams["Workbook"] = stream
            elif ole.exists("WordDocument"):
                fib = ole.openstream("WordDocument").read(12)
                if len(fib) == 12 and fib[:2] == b"\xec\xa5" and struct.unpack_from("<H", fib, 10)[0] & 0x0100:
                    self.kind = "doc"                       # FibBase.fEncrypted
            elif ole.exists("PowerPoint Document") and ole.exists("Current User"):
                user = ole.openstream("Current User").read(16)
                if ole.exists("EncryptedSummary") or user[12:16] == b"\xdf\xc4\xd1\xf3":
                    self.kind = "ppt"                       # CurrentUserAtom.headerToken of encrypted files

    def members(self, budget: Budget) -> Iterator[Member]:
        """The decrypted package of an Office 2007+ document, as a member; for an xls, its decrypted
        Workbook stream (its VBA project is not encrypted), also kept as .workbook for the scanner's
        Excel 4.0 macro check. Excel's built-in password is tried first, then the message's."""
        if self.kind is None:
            return
        if self.kind in _NOT_DECRYPTED:
            self._locked(_NOT_DECRYPTED[self.kind])
            return
        cap = min(budget.limits.max_member_bytes, MAX_DECRYPT if fast() else MAX_DECRYPT_PLAIN)
        room = max(0, budget.limits.max_total_bytes - budget.used)
        spins = _Spins(min(MAX_SPINS, max(0, MAX_SPINS_TOTAL - budget.spins)))
        passwords = tuple(dict.fromkeys((VELVET, *budget.passwords)))
        content = password = None
        try:
            if self.kind == "package":
                content, password = open_package(self._streams["EncryptionInfo"],
                                                 self._streams["EncryptedPackage"], passwords, min(cap, room), spins)
            else:
                content, password = decrypt_workbook(self._streams["Workbook"], passwords, min(cap, room))
        except Locked as e:
            if e.password is None:
                self._locked(str(e))
                return
            password = e.password
            why = (f"larger than the {_size(cap)} zscan decrypts" if e.size > cap
                   else "archive size budget used up")
            self.notes.append(f"encrypted ({why}): its contents were not scanned")
        except Exception as e:  # noqa: BLE001 - a hostile file must not stop the scan
            self._locked(f"damaged encryption settings ({type(e).__name__})")
            return
        finally:
            budget.spins += spins.used
        self._opened(password)
        if content is None or not budget.take(len(content)):
            return
        if self.kind == "xls":
            self.workbook = content
            yield Member("Workbook (decrypted)", content)
        else:
            yield Member(_package_name(content), content)

    def _opened(self, password: str) -> None:
        if password != VELVET:
            self.found.append(Finding(SOURCE, UNLOCKED, 1, f'with the password "{password}"'))
        elif self.kind == "xls":
            # Office programs encrypt workbooks this way themselves when their structure is
            # protected with a password, so on an xls it is no warning sign on its own.
            self.found.append(Finding(SOURCE, VELVET_TITLE, 1, "Excel opens it without asking for a password; "
                                      "workbooks with a password-protected structure are saved this way"))
        else:
            self.found.append(Finding(SOURCE, VELVET_TITLE, 3, "the password is public and Excel opens such files "
                                      "without asking, so the encryption only keeps scanners out"))

    def _locked(self, why: str) -> None:
        self.found.append(Finding(SOURCE, LOCKED_TITLE, 1, why))
        self.notes.append(f"encrypted ({why}): its contents were not scanned")
