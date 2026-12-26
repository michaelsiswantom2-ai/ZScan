"""Read archive members in memory so they can be scanned.

Nothing is written to disk and nothing is executed. Limits guard against
zip bombs and huge archives. RAR, 7-Zip and tar files have readers of their own
(see rar.py, sevenzip.py and tar.py). The first two leave some or all unpacking to
libarchive (see libarchive.py), which also reads disk images, cabinets and
Zstandard files.
"""
from __future__ import annotations

import bz2
import gzip
import io
import itertools
import lzma
from dataclasses import dataclass
from typing import Iterator

from . import zips

ARCHIVE_TYPES = {"zip", "tar", "gzip", "bzip2", "xz", "zstd", "7z", "rar", "iso", "onenote", "cab", "chm",
                 "xar", "cpio", "pbzx", "email", "mbox", "tnef", "pdf"}
ENCRYPTED = "Password-protected archive members"     # the finding's title, which the mail check looks for
UNLOCKED = "Opened with a password given in the message"     # and the one saying a password from it worked
# Recognised, but zscan cannot open them; reported as "not fully scanned". (None at the moment.)
UNSUPPORTED_ARCHIVES: dict[str, str] = {"udf": "UDF disk image"}
LABELS = {"rar": "RAR", "7z": "7-Zip", "zstd": "Zstandard", "iso": "ISO 9660 disk image", "cab": "Windows cabinet",
          "chm": "Compiled HTML Help"}
# Finding group for zip-bomb signs: an archive with many bomb-like members is one trait, counted once.
ZIP_BOMB = "zip-bomb"
LINKED = "marked as a link, its contents are not read"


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
    # 7-Zip, RAR, cabinets, disk images and cpio: bytes unpacked in all, counting the members a
    # solid archive makes us unpack just to get past them, so that reaching a small file behind a
    # huge one stays bounded.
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
    damage: str = ""              # what is wrong with a member that was read all the same
    stream: str = ""              # ":notes" when it is an NTFS stream, whose name then is "cv.pdf:notes"
    finding: object = None        # no member at all, but something about the archive (an analysis.Finding)
    link: object = None           # programs make a link of it (a links.Link). It can have data all the same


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


class Work:
    """What may still be done, in bytes."""

    def __init__(self, left: int):
        self.left, self.over = left, False

    def spend(self, n: int) -> bool:
        if n > self.left:
            self.over = True
            return False
        self.left -= n
        return True


class Stream:
    """Unpacks bytes with a decompressor of zlib, bz2 or lzma, no more than asked for, or than there is work left. Many
    streams in a file can be the same bytes, or unpack to much before they turn out to be damaged: all counts."""

    PIECE = 1 << 16             # bytes given to it at once: zlib hands back what it had no use for each time

    def __init__(self, decompressor, data: bytes, work: Work, at: int = 0):
        self.d, self.data, self.work, self.at = decompressor, data, work, at

    def read(self, n: int) -> bytes:
        """The next n bytes. There are fewer at the end of the stream, or if the work got too much."""
        parts = []
        while n > 0 and (part := self._next(min(n, 1 << 20))) and self.work.spend(len(part)):
            parts.append(part)
            n -= len(part)
        return b"".join(parts)

    def _next(self, most: int) -> bytes:
        d = self.d
        while not d.eof:
            piece = getattr(d, "unconsumed_tail", b"")
            if not piece and getattr(d, "needs_input", True):
                piece = self.data[self.at:self.at + self.PIECE]
                self.at += len(piece)
            out = d.decompress(piece, most)
            if out or not piece:
                return out
        return b""


def too_much_work(limits: Limits) -> str:
    """What to say when the work is over."""
    return f"reading on would mean unpacking more than {limits.max_work_bytes >> 20} MiB"


def iter_members(data: bytes, file_type: str, budget: Budget) -> Iterator[Member]:
    try:
        if file_type == "zip":
            yield from _zip_members(data, budget)
        elif file_type == "tar":
            from . import tar
            yield from tar.members(data, budget)
        elif file_type == "rar":
            from . import rar
            yield from rar.members(data, budget)
        elif file_type == "7z":
            from . import sevenzip
            yield from sevenzip.members(data, budget)
        elif file_type in ("iso", "cab"):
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


def _zip_members(data: bytes | zips.Zip, budget: Budget) -> Iterator[Member]:
    from . import links
    lim = budget.limits
    try:
        zf = zips.open(data)
        infos = [i for i in zf.infolist() if not i.is_dir()]
    except Exception as e:  # noqa: BLE001
        yield Member("", note=f"unreadable zip: {type(e).__name__}: {e}")
        return
    if zf.cut:
        yield Member("", note="the end of the archive is missing")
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
            yield _locked_zip_member(zf.data, info, budget)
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
        try:
            # Read at most the declared size + 1 so a lying header cannot blow up memory.
            body, damage = zf.content(info, size + 1)
            if len(body) > size:            # it holds more than its header says: read what the limits allow
                room = min(lim.max_member_bytes - size, lim.max_total_bytes - budget.used)
                body, damage = zf.content(info, size + room + 1)
                if len(body) > size + room:
                    bomb = 3 if size + room == lim.max_member_bytes else 0
                    yield Member(info.filename, bomb=bomb, note="holds more than its header says, and than is read")
                    continue
                budget.take(len(body) - size)
            link = links.made(info.filename, info.external_attr, body, info.create_system != 3)
            yield Member(info.filename, body, damage=damage, link=link)
        except Exception as e:  # noqa: BLE001 - zlib.error, BadZipFile, lzma/bz2 errors, ...
            yield Member(info.filename, note=f"unreadable: {type(e).__name__}: {e}")


def _locked_zip_member(data: bytes, info, budget: Budget) -> Member:
    """A password-protected member, opened if one of the passwords the message gives fits."""
    from . import links
    lim = budget.limits
    if budget.passwords and info.file_size <= lim.max_member_bytes:
        from . import zipcrypt
        opened = zipcrypt.open_member(data, info, budget, lim.max_member_bytes)
        if opened is not None:
            if not budget.take(len(opened[0])):
                return Member(info.filename, encrypted=True, note="archive size budget used up, skipped")
            return Member(info.filename, opened[0], encrypted=True, password=opened[1],
                          link=links.made(info.filename, info.external_attr, opened[0], info.create_system != 3))
    return Member(info.filename, encrypted=True, note="password-protected")


def gib(n: int) -> str:
    return f"{n / 2**30:.1f} GiB"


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
    from . import libarchive
    if file_type in LABELS and not libarchive.available(file_type):
        yield Member("", note=f"{LABELS[file_type]} file: contents not scanned ({libarchive.why_not()})")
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


def too_large(member: Member, size: int, archive_size: int, budget: Budget) -> Member:
    """A member of this size (0: not known) that isn't read because of it, with a note that says so."""
    lim = budget.limits
    if size >= lim.bomb_bytes and size / archive_size > lim.max_ratio:
        member.bomb, member.note = 3, f"expands to {gib(size)} ({size // archive_size}:1), not unpacked"
    elif size > lim.max_member_bytes or lim.max_total_bytes - budget.used >= lim.max_member_bytes:
        member.note = f"larger than {lim.max_member_bytes >> 20} MiB, skipped"
    else:
        member.note = "archive size budget used up, skipped"
    return member


def libarchive_members(data: bytes, kind: str, budget: Budget) -> Iterator[Member]:
    """Members of a cabinet or disk image, unpacked in memory by libarchive. Damage can stop that before the end."""
    from . import libarchive
    lim, label = budget.limits, LABELS[kind]
    if not libarchive.available(kind):
        yield Member("", note=f"{label} archive: contents not scanned ({libarchive.why_not()})")
        return
    done, work, stopped = 0, 0, ""      # members dealt with, bytes unpacked for it, and what stopped that
    try:
        with libarchive.Reader(data, kind) as reader:
            for entry in reader.entries(links=True):
                if done >= lim.max_members:
                    yield Member("", note=f"only the first {lim.max_members} members scanned")
                    return
                # In a cabinet each member is unpacked on the way to the next one, read or skipped.
                work += entry.size or 0
                if work > lim.max_work_bytes:
                    stopped = too_much_work(lim)
                    break
                done += 1
                yield _libarchive_member(entry, len(data), budget)
    except libarchive.ArchiveError as e:
        stopped = str(e)
    if not stopped:
        return
    rest = []                           # their names are still checked
    try:
        with libarchive.Reader(data, kind) as reader:
            for entry in itertools.islice(reader.entries(links=True), done, lim.max_members):
                rest.append(Member(entry.name, encrypted=entry.encrypted, link=_libarchive_link(entry)))
    except libarchive.ArchiveError:
        pass
    yield Member("", note=f"{label} unpacking stopped: {stopped}"
                          + (f" ({len(rest)} more member(s) not read)" if rest else ""))
    yield from rest


def _libarchive_link(entry):
    from . import links
    return links.Link(entry.name, entry.target, entry.hard) if entry.target else None


def _libarchive_member(entry, archive_size: int, budget: Budget) -> Member:
    from . import libarchive
    if entry.target is not None:
        return Member(entry.name, note=None if entry.target else LINKED, link=_libarchive_link(entry))
    member, size = Member(entry.name, encrypted=entry.encrypted), entry.size
    cap = min(budget.limits.max_member_bytes, budget.limits.max_total_bytes - budget.used)
    if entry.encrypted:
        member.note = "password-protected"
        return member
    if size is not None and size > cap:
        return too_large(member, size, archive_size, budget)
    try:
        body = entry.read(cap if size is None else size)
    except libarchive.ArchiveError as e:
        body = e.data
        if not body:
            member.note = f"unreadable: {e}"
            return member
        member.damage = zips.WRONG if len(body) >= (size or 0) else \
            f"{zips.PARTLY} its first {len(body):,} bytes could be read"
    if size is not None and len(body) > size:
        member.bomb, member.note, member.damage = 4, "member larger than its header says", ""
        return member
    if len(body) > cap:
        return too_large(member, 0, archive_size, budget)
    budget.take(len(body))
    member.data = body
    return member
