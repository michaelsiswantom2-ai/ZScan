"""Crypto key audit (`zscan --keys`): find RSA, DSA and elliptic-curve keys and certificates on the
machine and flag the ones that are weak today, plus the ones a future quantum computer could break.

This is a hygiene check, not malware detection, so it runs as its own command and never changes a
file's malware verdict. It reads files only; it never uses, copies or sends a key anywhere, and it
does not try to open encrypted private keys.

What it flags, per key:

- RSA shorter than 1024 bits: HIGH (512- and 768-bit moduli have been factored in public).
- RSA 1024-2047 bits, DSA keys (ssh-dss, 1024-bit, disabled in OpenSSH since 7.0) and elliptic
  curves under 224 bits: MED.
- Broken RSA keys, HIGH: a public exponent of 1 or an even one, an even modulus or one with a
  small factor, primes so close together that Fermat's method splits the modulus at once
  (CVE-2022-26320, keys made by some printer and embedded firmware), a modulus with the
  fingerprint of Infineon's flawed key generator (ROCA, CVE-2017-15361), and two keys in the same
  run that share a prime (found with a batch GCD, so a broken random number generator shows up).
- Every RSA, DSA, ECDSA, Ed25519 and Ed448 key, also strong ones, is noted as "not quantum-safe":
  Shor's algorithm on a large enough quantum computer breaks all of them. That is INFO, for
  planning a move to ML-KEM / ML-DSA (FIPS 203 / 204); nothing on the machine can fix it today.

Formats: PEM (certificates, certificate requests, PKCS#1, PKCS#8 and SubjectPublicKeyInfo keys,
OpenSSL DSA and EC private keys, unencrypted OpenSSH private keys), DER certificates and keys, and
OpenSSH public key lines (id_*.pub, authorized_keys, known_hosts).
"""
from __future__ import annotations

import base64
import binascii
import bisect
import math
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Iterator

from .analysis import Finding

MAX_SIZE = 1 << 20          # key files and CA bundles are small; skip anything bigger
MAX_FILES = 200_000
MAX_KEYS_PER_FILE = 2_000   # a CA bundle holds ~150 certificates; known_hosts can hold more
FERMAT_STEPS = 1_000
GCD_LIMIT = 50_000          # moduli kept for the shared-prime check

KEY_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".p7b", ".cert", ".ca-bundle")
KEY_NAMES = ("authorized_keys", "authorized_keys2", "known_hosts", "ssh_known_hosts")

_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n")
_END = re.compile(rb"-----END ([A-Z0-9 ]+)(?=-----)")
_SSH_LINE = re.compile(rb"(?:^|\s)(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|ssh-ed448|"
                       rb"sk-ecdsa-sha2-nistp256@openssh\.com|sk-ssh-ed25519@openssh\.com|"
                       rb"ssh-rsa-cert-v01@openssh\.com)\s+(AAAA[A-Za-z0-9+/]+=*)")

# Object identifiers (DER contents bytes).
OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_RSA_PSS = bytes.fromhex("2a864886f70d01010a")
OID_DSA = bytes.fromhex("2a8648ce380401")
OID_EC = bytes.fromhex("2a8648ce3d0201")
OID_ED25519 = bytes.fromhex("2b6570")
OID_ED448 = bytes.fromhex("2b6571")
OID_X25519 = bytes.fromhex("2b656e")
OID_X448 = bytes.fromhex("2b656f")
CURVE_BITS = {
    bytes.fromhex("2a8648ce3d030107"): ("P-256", 256), bytes.fromhex("2b81040022"): ("P-384", 384),
    bytes.fromhex("2b81040023"): ("P-521", 521), bytes.fromhex("2b8104000a"): ("secp256k1", 256),
    bytes.fromhex("2a8648ce3d030101"): ("P-192", 192), bytes.fromhex("2b81040021"): ("P-224", 224),
    bytes.fromhex("2b81040006"): ("secp112r1", 112), bytes.fromhex("2b81040008"): ("secp160r1", 160),
    bytes.fromhex("2b81040009"): ("secp160k1", 160), bytes.fromhex("2b8104001e"): ("secp160r2", 160),
    bytes.fromhex("2b8104001f"): ("secp192k1", 192), bytes.fromhex("2b81040020"): ("secp224k1", 224),
    bytes.fromhex("2b240303020801010b"): ("brainpoolP384r1", 384),
    bytes.fromhex("2b2403030208010107"): ("brainpoolP256r1", 256),
    bytes.fromhex("2b240303020801010d"): ("brainpoolP512r1", 512),
}
_NAMED = {OID_ED25519: ("Ed25519", 256), OID_ED448: ("Ed448", 456),
          OID_X25519: ("X25519", 256), OID_X448: ("X448", 448)}
SSH_CURVES = {b"nistp256": ("P-256", 256), b"nistp384": ("P-384", 384), b"nistp521": ("P-521", 521)}

# ROCA: Infineon's generator made primes p = k*M + (65537^a mod M), so the modulus modulo each of
# these small primes lies in the subgroup that 65537 generates (Nemec et al., CCS 2017).
_ROCA_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
                101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167)


def _subgroup(p: int) -> frozenset:
    seen, x = set(), 1
    while x not in seen:
        seen.add(x)
        x = x * 65537 % p
    return frozenset(seen)


_ROCA_SETS = [(p, _subgroup(p)) for p in _ROCA_PRIMES]
_SMALL_PRIMES = [p for p in range(3, 10_000, 2) if all(p % d for d in range(3, math.isqrt(p) + 1, 2))]
_PRIMORIAL = math.prod([2] + _SMALL_PRIMES)


@dataclass
class Key:
    alg: str                 # RSA, DSA, EC, Ed25519, Ed448, X25519, X448
    bits: int
    kind: str                # certificate, public key, private key, SSH public key, ...
    where: str = ""          # path, plus the certificate's position in a bundle
    n: int = 0
    e: int = 0
    curve: str = ""
    problems: list = field(default_factory=list)   # Finding

    @property
    def label(self) -> str:
        return f"{self.alg}-{self.bits}" + (f" ({self.curve})" if self.curve else "")

    def worst(self) -> int:
        return max((f.severity for f in self.problems), default=0)


# ---------------------------------------------------------------- DER


def _tlv(d: bytes, i: int):
    """(tag, start of contents, end of contents) of the DER element at i; raises ValueError."""
    if i + 2 > len(d):
        raise ValueError("short")
    tag, ln = d[i], d[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        if not 0 < k <= 4 or i + k > len(d):
            raise ValueError("length")
        ln = int.from_bytes(d[i:i + k], "big")
        i += k
    if i + ln > len(d):
        raise ValueError("overrun")
    return tag, i, i + ln


def _children(d: bytes, start: int, end: int) -> list:
    out, i = [], start
    while i < end:
        t, s, e = _tlv(d, i)
        out.append((t, s, e))
        i = e
    return out


def _int(d: bytes, el) -> int:
    t, s, e = el
    if t != 0x02:
        raise ValueError("not an INTEGER")
    return int.from_bytes(d[s:e], "big")


def _spki(d: bytes, el, kind: str) -> Key | None:
    """SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID, params }, BIT STRING }."""
    alg, bits = _children(d, el[1], el[2])[:2]
    parts = _children(d, alg[1], alg[2])
    oid = d[parts[0][1]:parts[0][2]]
    key = d[bits[1] + 1:bits[2]]          # skip the unused-bits byte
    if oid in (OID_RSA, OID_RSA_PSS):
        n, e = (_int(key, c) for c in _children(key, *_tlv(key, 0)[1:])[:2])
        return Key("RSA", n.bit_length(), kind, n=n, e=e)
    if oid == OID_DSA:
        if len(parts) > 1 and parts[1][0] == 0x30:
            p = _int(d, _children(d, parts[1][1], parts[1][2])[0])
            return Key("DSA", p.bit_length(), kind)
        return Key("DSA", 0, kind)
    if oid == OID_EC:
        if len(parts) > 1 and parts[1][0] == 0x06:
            name, size = CURVE_BITS.get(d[parts[1][1]:parts[1][2]], ("unknown curve", 0))
            return Key("EC", size, kind, curve=name)
        return Key("EC", 0, kind, curve="explicit parameters")
    if oid in _NAMED:
        return Key(_NAMED[oid][0], _NAMED[oid][1], kind)
    return None


def _certificate(d: bytes, el, kind="certificate") -> Key | None:
    tbs = _children(d, el[1], el[2])[0]
    fields = _children(d, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:     # explicit version
        fields = fields[1:]
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    return _spki(d, fields[5], kind)


def _csr(d: bytes, el) -> Key | None:
    info = _children(d, el[1], el[2])[0]
    return _spki(d, _children(d, info[1], info[2])[2], "certificate request")


def _rsa_private(d: bytes, el) -> Key:
    ver, n, e = _children(d, el[1], el[2])[:3]
    n, e = _int(d, n), _int(d, e)
    return Key("RSA", n.bit_length(), "private key", n=n, e=e)


def _pkcs8(d: bytes, el) -> Key | None:
    ver, alg, priv = _children(d, el[1], el[2])[:3]
    parts = _children(d, alg[1], alg[2])
    oid = d[parts[0][1]:parts[0][2]]
    if oid in (OID_RSA, OID_RSA_PSS):
        inner = d[priv[1]:priv[2]]
        return _rsa_private(inner, _tlv(inner, 0))
    if oid == OID_DSA and len(parts) > 1 and parts[1][0] == 0x30:
        return Key("DSA", _int(d, _children(d, parts[1][1], parts[1][2])[0]).bit_length(), "private key")
    if oid == OID_EC and len(parts) > 1 and parts[1][0] == 0x06:
        name, size = CURVE_BITS.get(d[parts[1][1]:parts[1][2]], ("unknown curve", 0))
        return Key("EC", size, "private key", curve=name)
    if oid in _NAMED:
        return Key(_NAMED[oid][0], _NAMED[oid][1], "private key")
    return None


def _dsa_private(d: bytes, el) -> Key:
    p = _int(d, _children(d, el[1], el[2])[1])
    return Key("DSA", p.bit_length(), "private key")


def _ec_private(d: bytes, el) -> Key:
    for t, s, e in _children(d, el[1], el[2]):
        if t == 0xA0:
            ot, os_, oe = _tlv(d, s)
            name, size = CURVE_BITS.get(d[os_:oe], ("unknown curve", 0))
            return Key("EC", size, "private key", curve=name)
    return Key("EC", 0, "private key")


_PEM_PARSERS = {
    b"CERTIFICATE": _certificate, b"TRUSTED CERTIFICATE": _certificate, b"X509 CERTIFICATE": _certificate,
    b"CERTIFICATE REQUEST": _csr, b"NEW CERTIFICATE REQUEST": _csr,
    b"PUBLIC KEY": lambda d, el: _spki(d, el, "public key"),
    b"RSA PUBLIC KEY": lambda d, el: Key("RSA", _int(d, _children(d, el[1], el[2])[0]).bit_length(), "public key",
                                         n=_int(d, _children(d, el[1], el[2])[0]),
                                         e=_int(d, _children(d, el[1], el[2])[1])),
    b"RSA PRIVATE KEY": _rsa_private, b"PRIVATE KEY": _pkcs8,
    b"DSA PRIVATE KEY": _dsa_private, b"EC PRIVATE KEY": _ec_private,
}


def _der_any(d: bytes) -> Key | None:
    """A bare DER file: try a certificate, then the key structures."""
    el = _tlv(d, 0)
    if el[0] != 0x30 or el[2] != len(d):
        return None
    for parse in (_certificate, lambda x, y: _spki(x, y, "public key"), _pkcs8, _rsa_private):
        try:
            k = parse(d, el)
            if k:
                return k
        except (ValueError, IndexError):
            continue
    return None


# ---------------------------------------------------------------- OpenSSH


def _ssh_fields(blob: bytes, count: int) -> list:
    out, i = [], 0
    for _ in range(count):
        if i + 4 > len(blob):
            raise ValueError("short")
        n = int.from_bytes(blob[i:i + 4], "big")
        i += 4
        if i + n > len(blob):
            raise ValueError("overrun")
        out.append(blob[i:i + n])
        i += n
    return out


def ssh_key(blob: bytes, kind="SSH public key") -> Key | None:
    name = _ssh_fields(blob, 1)[0]
    if name in (b"ssh-rsa", b"ssh-rsa-cert-v01@openssh.com"):
        f = _ssh_fields(blob, 3 if name == b"ssh-rsa" else 4)
        e, n = (int.from_bytes(x, "big") for x in f[-2:])
        return Key("RSA", n.bit_length(), kind, n=n, e=e)
    if name == b"ssh-dss":
        p = int.from_bytes(_ssh_fields(blob, 2)[1], "big")
        return Key("DSA", p.bit_length(), kind)
    if name.startswith(b"ecdsa-sha2-") or name.startswith(b"sk-ecdsa-sha2-"):
        curve = _ssh_fields(blob, 2)[1]
        cname, size = SSH_CURVES.get(curve, (curve.decode("ascii", "replace"), 0))
        return Key("EC", size, kind, curve=cname)
    if name in (b"ssh-ed25519", b"sk-ssh-ed25519@openssh.com"):
        return Key("Ed25519", 256, kind)
    if name == b"ssh-ed448":
        return Key("Ed448", 456, kind)
    return None


def _openssh_private(body: bytes) -> Key | None:
    """openssh-key-v1: the public key sits unencrypted in the header, even for encrypted files."""
    magic = b"openssh-key-v1\0"
    if not body.startswith(magic):
        return None
    cipher, kdf, kdfopts = _ssh_fields(body[len(magic):], 3)
    rest = body[len(magic):]
    off = 12 + len(cipher) + len(kdf) + len(kdfopts) + 4      # three strings, then the key count
    pub = _ssh_fields(rest[off:], 1)[0]
    return ssh_key(pub, "private key (OpenSSH)")


# ---------------------------------------------------------------- checks


def _fermat(n: int) -> int:
    """A factor of n if its two primes are close together (within FERMAT_STEPS), else 0."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(FERMAT_STEPS):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b
        a += 1
    return 0


def is_roca(n: int) -> bool:
    return n > 0 and all(n % p in s for p, s in _ROCA_SETS)


def _check(k: Key) -> None:
    f = k.problems

    def add(sev, title, detail=""):
        f.append(Finding("crypto", title, sev, detail, group="weak-key"))

    if k.alg == "RSA" and k.n:
        if k.e <= 1 or k.e % 2 == 0:
            add(4, "Broken RSA key: unusable public exponent", f"e = {k.e}")
        if k.n % 2 == 0 or math.gcd(k.n, _PRIMORIAL) > 1 and k.n.bit_length() > 20:
            add(4, "Broken RSA key: the modulus has a small factor",
                f"divisible by {math.gcd(k.n, _PRIMORIAL)}")
        elif _fermat(k.n):
            add(4, "Broken RSA key: its two primes are so close that the key splits at once "
                   "(Fermat factoring, CVE-2022-26320)")
        if is_roca(k.n):
            add(4, "RSA key made by Infineon's flawed key generator (ROCA, CVE-2017-15361): it can be factored",
                "replace it; the chip's firmware has an update")
        if k.bits < 1000:            # a sloppy generator can make 1023- or 2047-bit moduli
            add(4, f"RSA key of only {k.bits} bits: keys this short have been factored in public")
        elif k.bits < 2040:
            add(3, f"RSA key of {k.bits} bits: below the 2048-bit minimum (NIST SP 800-131A)")
    elif k.alg == "DSA":
        add(3, f"DSA key ({k.bits or 'unknown'} bits): DSA is withdrawn (FIPS 186-5) and OpenSSH refuses ssh-dss")
    elif k.alg == "EC" and 0 < k.bits < 224:
        add(3, f"Elliptic-curve key on {k.curve} ({k.bits} bits): too small a curve")
    if k.alg in ("RSA", "DSA", "EC", "Ed25519", "Ed448", "X25519", "X448"):
        add(1, "Not quantum-safe: a large quantum computer running Shor's algorithm could break this key",
            "plan a move to ML-KEM / ML-DSA (FIPS 203 / 204) or a hybrid; no fix is needed today")


def pem_blocks(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    """The label and the contents of each PEM block. Many may begin that never end."""
    ends: dict[bytes, list] = {}
    for m in _END.finditer(data):
        ends.setdefault(m.group(1), []).append(m.start())
    at = 0
    while m := _BEGIN.search(data, at):
        at, places = m.end(), ends.get(m.group(1), [])
        i = bisect.bisect_left(places, at)
        if i < len(places):
            yield m.group(1), data[at:places[i]]
            at = places[i]


def keys_in(data: bytes, path: str = "") -> list:
    """Every key and certificate found in one file's bytes."""
    found = []

    def keep(k, where):
        if k is not None and len(found) < MAX_KEYS_PER_FILE:
            k.where = where
            found.append(k)

    pems = list(pem_blocks(data))
    for i, (label, body) in enumerate(pems):
        if b"ENCRYPTED" in label or b"Proc-Type: 4,ENCRYPTED" in body:
            continue
        lines = [ln for ln in body.split(b"\n") if ln.strip() and b":" not in ln]
        try:
            der = base64.b64decode(b"".join(ln.strip() for ln in lines), validate=True)
        except (binascii.Error, ValueError):
            continue
        where = path + (f" (#{i + 1})" if len(pems) > 1 else "")
        try:
            if label == b"OPENSSH PRIVATE KEY":
                keep(_openssh_private(der), where)
            elif label in _PEM_PARSERS:
                keep(_PEM_PARSERS[label](der, _tlv(der, 0)), where)
        except (ValueError, IndexError):
            continue
    if not pems:
        if data[:1] == b"\x30" and len(data) < 65536:
            try:
                keep(_der_any(data), path)
            except (ValueError, IndexError):
                pass
        for i, m in enumerate(_SSH_LINE.finditer(data)):
            try:
                blob = base64.b64decode(m.group(2))
                keep(ssh_key(blob), f"{path} (line key #{i + 1})" if i else path)
            except (binascii.Error, ValueError, IndexError):
                continue
    for k in found:
        _check(k)
    return found


def shared_primes(keys: list) -> int:
    """Batch GCD over all RSA moduli (Bernstein's product/remainder trees); marks keys that share a
    prime with another key. Returns how many keys were marked."""
    rsa = [k for k in keys if k.alg == "RSA" and k.n > 1][:GCD_LIMIT]
    uniq = {}
    for k in rsa:
        uniq.setdefault(k.n, []).append(k)
    ns = list(uniq)
    if len(ns) < 2:
        return 0
    tree = [ns]
    while len(tree[-1]) > 1:
        lv = tree[-1]
        tree.append([lv[i] * lv[i + 1] if i + 1 < len(lv) else lv[i] for i in range(0, len(lv), 2)])
    rems = tree.pop()
    while tree:
        lv = tree.pop()
        rems = [rems[i // 2] % (lv[i] ** 2) for i in range(len(lv))]
    marked = 0
    for n, r in zip(ns, rems):
        g = math.gcd(r // n, n)
        if 1 < g < n:
            for k in uniq[n]:
                k.problems.append(Finding("crypto", "Broken RSA key: it shares a prime with another key found here, "
                                          "so both can be factored", 4, f"common factor of {g.bit_length()} bits",
                                          group="weak-key"))
                marked += 1
    return marked


# ---------------------------------------------------------------- walking


def default_paths() -> list:
    home = os.path.expanduser("~")
    if sys.platform == "win32":
        pd = os.environ.get("ProgramData", r"C:\ProgramData")
        cand = [os.path.join(home, ".ssh"), os.path.join(pd, "ssh")]
    else:
        cand = [os.path.join(home, ".ssh"), "/etc/ssh", "/etc/ssl", "/etc/pki", "/usr/local/etc/ssl"]
    return [p for p in cand if os.path.isdir(p)]


def _wanted(name: str) -> bool:
    low = name.lower()
    return (low.endswith(KEY_SUFFIXES) or low in KEY_NAMES or low.startswith("id_")
            or low.startswith("ssh_host_"))


def audit(paths: list, every_file: bool = False) -> tuple:
    """Walk paths and return (keys, files read). Files whose names look like keys are read; with
    every_file, any file up to MAX_SIZE is checked for PEM blocks."""
    from pathlib import Path
    from .scanner import pseudo_mounts, read_regular_file   # /proc/kmsg and FIFOs must not stall the walk
    skip = pseudo_mounts()
    keys, read = [], 0
    for root in paths:
        walker = [(os.path.dirname(root), [], [os.path.basename(root)])] if os.path.isfile(root) else \
            os.walk(root, onerror=lambda e: None)
        for folder, dirs, files in walker:
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))
                       and os.path.join(folder, d) not in skip]
            for name in files:
                p = os.path.join(folder, name)
                if read >= MAX_FILES or not (every_file or _wanted(name) or os.path.isfile(root)):
                    continue
                try:
                    if os.path.islink(p) and not os.path.isfile(root):
                        continue
                    if os.path.getsize(p) > MAX_SIZE:
                        continue
                    data = read_regular_file(Path(p), MAX_SIZE)
                except OSError:
                    continue
                read += 1
                if every_file and b"-----BEGIN " not in data and not _wanted(name):
                    continue
                keys += keys_in(data, p)
    shared_primes(keys)
    return keys, read
