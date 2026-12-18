"""Read archive members in memory so they can be scanned.

Nothing is written to disk and nothing is executed. Limits guard against
zip bombs and huge archives. RAR, 7-Zip and Zstandard files are unpacked by
libarchive (see libarchive.py and rar.py).
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import struct
import tarfile
import warnings
import zipfile
from dataclasses import dataclass
from typing import Iterator

ARCHIVE_TYPES = {"zip", "tar", "gzip", "bzip2", "xz", "zstd", "7z", "rar", "iso", "onenote", "cab", "chm",
                 "xar", "cpio", "pbzx", "email", "mbox", "tnef", "pdf"}
ENCRYPTED = "Password-protected archive members"     # the finding's title, which the mail check looks for
UNLOCKED = "Opened with a password given in the message"     # and the one saying a password from it worked
# Recognised, but zscan cannot open them; reported as "not fully scanned". (None at the moment.)
UNSUPPORTED_ARCHIVES: dict[str, str] = {"udf": "UDF disk image"}
LABELS = {"rar": "RAR", "7z": "7-Zip", "zstd": "Zstandard", "iso": "ISO 9660 disk image", "cab": "Windows cabinet", "chm": "Compiled HTML Help"}
# Finding group for zip-bomb signs: an archive with many bomb-like members is one trait, counted once.
ZIP_BOMB = "zip-bomb"


@dataclass
class Limits:
    max_depth: int = 3            # archive inside archive inside archive
    max_members: int = 10000      # per archive (about 1 ms each)
    max_member_bytes: int = 64 * 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024   # uncompressed, per top-level file
    # Uncompressed / compressed. Deflate tops out near 1030:1, which only long runs of one byte
    # reach. Members that fit the limits above are simply read, however well they compress (game
    # packs are full of empty terrain tiles), so extreme compression is a zip-bomb sign only when
    # the archive or a member would expand to bomb_bytes or more.
    max_ratio: int = 1000
    bomb_bytes: int = 1024 * 1024 * 1024
    # 7-Zip and RAR: bytes unpacked in all, counting the members a solid archive makes us unpack
    # just to get past them, so that reaching a small file behind a huge one stays bounded.
    max_work_bytes: int = 512 * 1024 * 1024
    # Password-protected zip data decrypted with the passwords a message gives, per top-level file
    # (the classic method runs at about 3 MB a second in Python).
    max_decrypt_bytes: int = 32 * 1024 * 1024


@dataclass
class Member:
    name: str
    data: bytes | None = None     # None when the member was not read
    note: str | None = None       # why it was not read, or other remark; none: only its name is known
    encrypted: bool = False
    bomb: int = 0                 # severity of a zip-bomb sign: 3 extreme compression, 4 a forged layout
    password: str = ""            # the password that opened an encrypted member (data is then its content)


class Budget:
    """Tracks bytes read across one top-level file and all nested archives."""

    def __init__(self, limits: Limits):
        self.limits = limits
        self.used = 0
        # Passwords that the message carrying this file gives, to try on what is password-protected,
        # the bytes decrypted with them, and the members that none of them opened.
        self.passwords: tuple[str, ...] = ()
        self.decrypted = 0
        self.misses = 0
        # Hash rounds spent trying passwords on encrypted Office documents (see officecrypt.py).
        self.spins = 0

    def take(self, n: int) -> bool:
        if self.used + n > self.limits.max_total_bytes:
            return False
        self.used += n
        return True


def iter_members(data: bytes, file_type: str, budget: Budget) -> Iterator[Member]:
    try:
        if file_type == "zip":
            yield from _zip_members(data, budget)
        elif file_type == "tar":
            yield from _tar_members(data, budget)
        elif file_type == "rar":
            from . import rar
            yield from rar.members(data, budget)
        elif file_type in ("7z", "iso", "cab"):
            yield from libarchive_members(data, file_type, budget)
        elif file_type == "onenote":
            from . import onenote
            yield from onenote.members(data, budget)
        elif file_type == "chm":
            from . import chm
            yield from chm.members(data, budget)
        elif file_type == "xar":
            from . import macpkg
            yield from macpkg.members(data, budget)
        elif file_type in ("cpio", "pbzx"):
            from . import macpkg
            yield from macpkg.cpio_members(data, "", budget)
        elif file_type in ("email", "mbox", "tnef", "msg"):
            from . import mail
            yield from mail.Mail(data, file_type).members(budget)
        elif file_type == "pdf":
            from . import pdf
            yield from pdf.Pdf(data).members(budget)
        elif file_type == "msi":
            from . import msi
            yield from msi.members(data, budget)
        elif file_type == "nsis":
            from . import nsis
            inst = nsis.find(data)
            if inst is None:
                yield Member("", note="NSIS installer: the first header is damaged, its files are not unpacked")
            else:
                yield from nsis.members(data, inst, budget)
        elif file_type == "pyinstaller":
            from . import pyinstaller
            arc = pyinstaller.find(data)
            if arc is not None:
                yield from pyinstaller.members(data, arc, budget)
        else:   # gzip, bzip2, xz, zstd: one compressed stream holding one file
            yield from _stream_member(data, file_type, budget)
    except Exception as e:  # noqa: BLE001 - corrupt or hostile archive: keep what was read so far
        yield Member("", note=f"unreadable {file_type}: {type(e).__name__}: {e}")


def _zip_members(data: bytes, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in zf.infolist() if not i.is_dir()]
    except Exception as e:  # noqa: BLE001
        yield Member("", note=f"unreadable zip: {type(e).__name__}: {e}")
        return
    if len(infos) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(infos)} members scanned")
        infos = infos[:lim.max_members]
    overlap = _zip_overlap(infos)
    if overlap:
        # Entries that share bytes are how "non-recursive" zip bombs are built;
        # no normal zip tool writes them. Don't unpack anything.
        yield Member("", bomb=4, note=f"overlapping entries ({overlap}), not unpacked")
        return
    total, ctotal = sum(i.file_size for i in infos), max(sum(i.compress_size for i in infos), 1)
    if total >= lim.bomb_bytes and total / ctotal > lim.max_ratio:
        yield Member("", bomb=3, note=f"the whole archive expands to {gib(total)} "
                                      f"({total // ctotal}:1); only what fits the limits is read")
    for info in infos:
        if info.flag_bits & 0x1:
            yield _locked_zip_member(data, info, budget)
            continue
        size, csize = info.file_size, max(info.compress_size, 1)
        if size >= lim.bomb_bytes and size / csize > lim.max_ratio:
            yield Member(info.filename, bomb=3,
                         note=f"expands to {gib(size)} ({size // csize}:1), not unpacked")
            continue
        if size > lim.max_member_bytes:
            yield Member(info.filename, note=f"larger than {lim.max_member_bytes // 2**20} MiB, skipped")
            continue
        if not budget.take(size):
            yield Member(info.filename, note="archive size budget used up, skipped")
            continue
        _accept_separator_spelling(data, info)
        try:
            # Read at most the declared size + 1 so a lying header cannot blow up memory.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # zipfile warns about overlaps; we check for them ourselves
                with zf.open(info) as fh:
                    body = fh.read(size + 1)
            if len(body) > size:
                yield Member(info.filename, bomb=4, note="member larger than its header says")
                continue
            yield Member(info.filename, body)
        except Exception as e:  # noqa: BLE001 - zlib.error, BadZipFile, lzma/bz2 errors, ...
            yield Member(info.filename, note=f"unreadable: {type(e).__name__}: {e}")


def _locked_zip_member(data: bytes, info, budget: Budget) -> Member:
    """A password-protected member, opened if one of the passwords the message gives fits."""
    lim = budget.limits
    if budget.passwords and info.file_size <= lim.max_member_bytes:
        from . import zipcrypt
        opened = zipcrypt.open_member(data, info, budget, lim.max_member_bytes)
        if opened is not None:
            if not budget.take(len(opened[0])):
                return Member(info.filename, encrypted=True, note="archive size budget used up, skipped")
            return Member(info.filename, opened[0], encrypted=True, password=opened[1])
    return Member(info.filename, encrypted=True, note="password-protected")


def gib(n: int) -> str:
    return f"{n / 2**30:.1f} GiB"


def _accept_separator_spelling(data: bytes, info) -> None:
    """Some tools (CryEngine game packs, for one) write a member's name with "\\" in its local
    header and "/" in the central directory. zipfile refuses such a member because the names
    differ. They name the same file, so read it under the header's spelling. Any other
    difference is left for zipfile to refuse."""
    off = info.header_offset
    if data[off:off + 4] != b"PK\x03\x04" or len(data) < off + 30:
        return
    (length,) = struct.unpack_from("<H", data, off + 26)
    try:
        local = data[off + 30:off + 30 + length].decode("utf-8" if info.flag_bits & 0x800 else "cp437")
    except UnicodeDecodeError:
        return
    if local != info.orig_filename and local.replace("\\", "/") == info.orig_filename.replace("\\", "/"):
        info.orig_filename = local


def _zip_overlap(infos) -> str:
    """Name two entries whose stored bytes overlap, or return ''."""
    prev_end, prev_name = 0, ""
    for info in sorted(infos, key=lambda i: i.header_offset):
        if info.header_offset < prev_end:
            return f"{prev_name} and {info.filename}"
        # local header (30 bytes) + file name + compressed data; the extra field only makes it longer
        prev_end = info.header_offset + 30 + len(info.filename.encode("utf-8", "replace")) + info.compress_size
        prev_name = info.filename
    return ""


def _tar_members(data: bytes, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except Exception as e:  # noqa: BLE001
        yield Member("", note=f"unreadable tar: {type(e).__name__}: {e}")
        return
    count = 0
    with tf:
        for info in tf:
            if not info.isfile():
                continue  # skip links, devices, dirs
            count += 1
            if count > lim.max_members:
                yield Member("", note=f"only the first {lim.max_members} members scanned")
                return
            if info.size > lim.max_member_bytes:
                yield Member(info.name, note=f"larger than {lim.max_member_bytes // 2**20} MiB, skipped")
                continue
            if not budget.take(info.size):
                yield Member(info.name, note="archive size budget used up, skipped")
                continue
            fh = tf.extractfile(info)
            yield Member(info.name, fh.read() if fh else b"")


class _LibarchiveStream:
    """A Zstandard stream, read through libarchive's "raw" format as one entry."""

    def __init__(self, data: bytes):
        from . import libarchive
        self._reader = libarchive.Reader(data, "zstd")

    def __enter__(self):
        self._reader.__enter__()
        self._entry = next(self._reader.entries(), None)
        return self

    def __exit__(self, *exc):
        self._reader.__exit__(*exc)

    def read(self, n: int) -> bytes:
        return self._entry.read(n - 1) if self._entry else b""


def _open_stream(data: bytes, file_type: str):
    buf = io.BytesIO(data)
    if file_type == "gzip":
        return gzip.GzipFile(fileobj=buf)
    if file_type == "bzip2":
        return bz2.BZ2File(buf)
    if file_type == "zstd":
        return _LibarchiveStream(data)
    return lzma.LZMAFile(buf)


def _stream_member(data: bytes, file_type: str, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    if file_type in LABELS and not _libarchive_reads(file_type):
        yield Member("", note=f"{LABELS[file_type]} file: contents not scanned (libarchive not found)")
        return
    cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
    if cap <= 0:
        yield Member("(decompressed)", note="archive size budget used up, skipped")
        return
    try:
        with _open_stream(data, file_type) as stream:
            body = stream.read(cap + 1)    # never more than the cap, however big the stream claims to be
    except Exception as e:  # noqa: BLE001 - OSError, EOFError, lzma.LZMAError, ...
        yield Member("", note=f"unreadable {file_type}: {type(e).__name__}: {e}")
        return
    if len(body) > cap:
        ratio = len(body) // max(len(data), 1)
        yield Member("(decompressed)", bomb=3 if ratio > lim.max_ratio else 0,
                     note=f"decompresses to more than {cap // 2**20} MiB, not scanned")
        return
    budget.take(len(body))
    yield Member("(decompressed)", body)


def _libarchive_reads(kind: str) -> bool:
    from . import libarchive
    return libarchive.available(kind)


def _key(name: str) -> str:
    return name.replace("\\", "/")


@dataclass
class Listing:
    """What a format's own parser found out before unpacking (for RAR: rarfile)."""
    names: list[str]                     # every member, in archive order
    sizes: dict[str, tuple[int, int]]    # name -> (size, compressed size)
    encrypted: set[str]
    split: set[str]                      # members that continue in another part of a multi-part archive
    solid: bool


def libarchive_members(data: bytes, kind: str, budget: Budget, listing: Listing | None = None) -> Iterator[Member]:
    """Members of a RAR or 7-Zip archive, unpacked in memory by libarchive."""
    from . import libarchive
    lim, label = budget.limits, LABELS[kind]
    if not libarchive.available(kind):
        yield Member("", note=f"{label} archive: contents not scanned (libarchive not found)")
        for name in listing.names if listing else []:
            yield Member(name, encrypted=name in listing.encrypted)     # names are still checked
        return
    # libarchive cannot tell whether a 7-Zip archive is solid, so count it as solid.
    solid = listing.solid if listing else True
    sizes = {_key(n): v for n, v in listing.sizes.items()} if listing else {}
    encrypted = {_key(n) for n in listing.encrypted} if listing else set()
    split = {_key(n) for n in listing.split} if listing else set()
    seen, work, count, current, error = set(), 0, 0, "", ""
    try:
        with libarchive.Reader(data, kind) as reader:
            for entry in reader.entries():
                name, key = entry.name, _key(entry.name)
                count += 1
                if count > lim.max_members:
                    yield Member("", note=f"only the first {lim.max_members} members scanned")
                    break
                seen.add(key)
                size = entry.size if entry.size is not None else sizes.get(key, (None, 0))[0]
                if size is None and listing is not None and key not in sizes:
                    continue        # a link to or copy of another member (RAR 5 "file copy")
                # Names that don't match the listing are taken as locked when any member is,
                # because libarchive hands out encrypted RAR 5 data as if it were plain.
                if entry.encrypted or key in encrypted or (encrypted and key not in sizes):
                    yield Member(name, encrypted=True, note="password-protected")
                    continue
                if key in split:
                    yield Member(name, note="continues in another part of a multi-part archive, not read")
                    continue
                if size is not None and size >= lim.bomb_bytes and size / max(len(data), 1) > lim.max_ratio:
                    yield Member(name, bomb=3, note=f"expands to {gib(size)} "
                                                    f"({size // max(len(data), 1)}:1), not unpacked")
                    continue
                if solid:
                    # Each member of a solid archive is unpacked on the way to the next one,
                    # read or skipped, so the work adds up.
                    work += size or 0
                    if work > lim.max_work_bytes:
                        yield Member(name, note="solid archive: reading on would mean unpacking more than "
                                                f"{lim.max_work_bytes // 2**20} MiB, not read")
                        break
                too_big = f"larger than {lim.max_member_bytes // 2**20} MiB, skipped"
                if size is not None and size > lim.max_member_bytes:
                    yield Member(name, note=too_big)
                    continue
                if size is not None and not budget.take(size):
                    yield Member(name, note="archive size budget used up, skipped")
                    continue
                current = name      # if unpacking it fails, say where, and still check its name
                body = entry.read(lim.max_member_bytes if size is None else size)
                current = ""
                if size is None:            # size not recorded: never read more than the limits allow
                    if len(body) > lim.max_member_bytes:
                        yield Member(name, note=too_big)
                        continue
                    if not budget.take(len(body)):
                        yield Member(name, note="archive size budget used up, skipped")
                        continue
                elif len(body) > size:
                    yield Member(name, bomb=4, note="member larger than its header says")
                    continue
                yield Member(name, body)
    except libarchive.ArchiveError as e:
        if not seen and "header is encrypted" in str(e):
            yield Member("", encrypted=True, note="password-protected, even the member names")
            return
        error = str(e)
    unread = [n for n in (listing.names if listing else []) if _key(n) not in seen]
    if error:
        where = f" at {current}" if current else ""
        yield Member("", note=f"{label} unpacking stopped{where}: {error}"
                              + (f" ({len(unread)} more member(s) not read)" if unread else ""))
        if current:
            yield Member(current)                                       # its name is still checked
    for name in unread:
        yield Member(name, encrypted=_key(name) in encrypted)           # names are still checked


# ---------------------------------------------------------------- tricks in member names

_PROGRAM = r"(?:exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|lnk|ps1|cpl|msi|jar)"
_DOCUMENT = r"(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|bmp|mp3|mp4|avi|mkv|mov|zip|rar)"
# WinRAR before 6.23 (CVE-2023-38831) ran "Invoice.pdf .cmd" when the user opened "Invoice.pdf ".
_SPACE_TRICK = re.compile(r"\.[a-z0-9]{1,5} +\." + _PROGRAM + r"$", re.I)
_DOUBLE_EXTENSION = re.compile(r"\." + _DOCUMENT + r"\." + _PROGRAM + r"$", re.I)
_STREAM = re.compile(r".:[^\\/]*\." + _PROGRAM + r"$", re.I)     # name:hidden.exe
_RLO = "\u202e"   # makes "invoice\u202efdp.exe" display as "invoiceexe.pdf"


def name_tricks(names) -> list[tuple[int, str, str]]:
    """Member names that exploits and droppers use, as (severity, title, detail). Each trick is
    reported once, with how many members use it."""
    hits: dict[str, tuple[int, list[str]]] = {}

    def add(severity, title, name):
        hits.setdefault(title, (severity, []))[1].append(name)

    for name in names:
        parts = re.split(r"[\\/]+", name)
        base = parts[-1]
        if ".." in parts or re.match(r"[A-Za-z]:|\\\\|//", name):
            # Zip slip; WinRAR's ACE bug (CVE-2018-20250) used C:\ paths to reach the Startup folder,
            # and CVE-2025-8088 hid the ..\ steps in an NTFS stream name.
            add(4, "Member name climbs out of the folder it unpacks to", name)
        elif name.startswith(("/", "\\")):
            add(3, "Member name is an absolute path", name)
        if _SPACE_TRICK.search(base):
            add(4, "Decoy name with a program behind a space (WinRAR CVE-2023-38831)", name)
        elif _DOUBLE_EXTENSION.search(base):
            add(3, "Program disguised with a document extension", name)
        if _STREAM.search(base[2:] if re.match(r"[A-Za-z]:", base) else base):
            add(3, "Program hidden in an NTFS stream of another file", name)
        if _RLO in name:
            add(3, "Name reversed by a right-to-left override character", name)
    return [(sev, title, ns[0] if len(ns) == 1 else f"{len(ns)} members, e.g. {ns[0]}")
            for title, (sev, ns) in hits.items()]
