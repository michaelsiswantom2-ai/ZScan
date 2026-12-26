"""A small ctypes binding to libarchive, used to unpack cabinets, disk images and Zstandard files in memory, and what
is packed in RAR files, or with PPMd or Zstandard in 7-Zip files.

Windows ships libarchive as System32\\archiveint.dll (its tar.exe and File Explorer use it),
Linux distributions as libarchive.so.13 and macOS as libarchive.2.dylib, so nothing has to be
installed. ZSCAN_LIBARCHIVE can name another copy. Archives are read from memory: nothing is
written to disk and no program is started.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from typing import Iterator

_EOF, _OK, _RETRY, _WARN = 1, 0, -10, -20
_IFMT, _IFREG, _IFLNK, _IFDIR = 0o170000, 0o100000, 0o120000, 0o040000
MAX_IDLE = 1000                 # times that it may give no data, though it says that all is well

# What each kind of file needs switched on: (required, optional). Old copies of libarchive may
# lack some (RAR 5 support arrived in 3.4, in 2019).
FORMATS = {
    "rar": (["archive_read_support_format_rar"], ["archive_read_support_format_rar5"]),
    "7z": (["archive_read_support_format_7zip"], []),
    "iso": (["archive_read_support_format_iso9660"], []),
    "cab": (["archive_read_support_format_cab"], []),
    # A bare compressed stream: the "raw" format hands out the decompressed bytes as one entry.
    "zstd": (["archive_read_support_format_raw", "archive_read_support_filter_zstd"], []),
}
_OPTIONAL = {n for req, opt in FORMATS.values() for n in req + opt} | {"archive_entry_is_encrypted"}

_lib = None
_loaded = False


class ArchiveError(Exception):
    """libarchive could not go on reading the archive, or the file it was reading: data is what it had
    read of that until then."""

    def __init__(self, message: str, data: bytes = b""):
        super().__init__(message)
        self.data = data


def available(kind: str | None = None) -> bool:
    """libarchive was found and, if `kind` is given, can read that kind of file by itself."""
    lib = _load()
    if lib is None or kind is None:
        return lib is not None
    archive = lib.archive_read_new()
    try:
        return bool(archive) and _switch_on(lib, archive, kind)
    finally:
        lib.archive_read_free(archive)


def why_not() -> str:
    """Why a kind of file isn't available."""
    return "this copy of libarchive can't read it by itself" if _load() else "libarchive not found"


def _switch_on(lib, archive, kind: str) -> bool:
    """Whether libarchive can read that kind of file by itself. If it was built without Zstandard, it says so, and would
    then start a program with the name zstd to unpack it: the first one that it finds, on Windows also in the current
    folder. That may be the one that is scanned."""
    required, optional = FORMATS[kind]
    for name in optional:
        if hasattr(lib, name):
            getattr(lib, name)(archive)
    return all(hasattr(lib, name) and getattr(lib, name)(archive) == _OK for name in required)


def version() -> str:
    lib = _load()
    return lib.archive_version_string().decode("ascii", "replace") if lib else ""


def _candidates() -> Iterator[str]:
    if os.environ.get("ZSCAN_LIBARCHIVE"):
        yield os.environ["ZSCAN_LIBARCHIVE"]
    if sys.platform == "win32":
        # A full path, so that no other archiveint.dll on the search path can be loaded instead.
        yield os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "archiveint.dll")
        return
    found = ctypes.util.find_library("archive")
    if found:
        yield found
    yield from ("libarchive.so.13", "libarchive.13.dylib", "/usr/lib/libarchive.2.dylib")


def _load():
    global _lib, _loaded
    if not _loaded:
        _loaded = True
        for path in _candidates():
            try:
                lib = ctypes.CDLL(path)
                _declare(lib)
            except (OSError, AttributeError):
                continue
            _lib = lib
            break
    return _lib


def _declare(lib) -> None:
    vp, i, sz = ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t
    for name, res, args in [
        ("archive_version_string", ctypes.c_char_p, []),
        ("archive_read_new", vp, []),
        ("archive_read_free", i, [vp]),
        ("archive_read_open_memory", i, [vp, vp, sz]),
        ("archive_read_next_header", i, [vp, ctypes.POINTER(vp)]),
        ("archive_read_data_block", i, [vp, ctypes.POINTER(vp), ctypes.POINTER(sz), ctypes.POINTER(ctypes.c_int64)]),
        ("archive_error_string", ctypes.c_char_p, [vp]),
        ("archive_entry_pathname", ctypes.c_char_p, [vp]),
        ("archive_entry_pathname_w", ctypes.c_wchar_p, [vp]),
        ("archive_entry_hardlink", ctypes.c_char_p, [vp]),
        ("archive_entry_hardlink_w", ctypes.c_wchar_p, [vp]),
        ("archive_entry_symlink", ctypes.c_char_p, [vp]),
        ("archive_entry_symlink_w", ctypes.c_wchar_p, [vp]),
        ("archive_entry_size", ctypes.c_int64, [vp]),
        ("archive_entry_size_is_set", i, [vp]),
        ("archive_entry_filetype", ctypes.c_uint, [vp]),
    ]:
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = res, args
    for name in _OPTIONAL:
        if hasattr(lib, name):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = i, [vp]


class Entry:
    """A file in the archive. Its data can be read only until the next entry. Or a link, which has a target instead."""

    def __init__(self, reader: "Reader", name: str, size: int | None, encrypted: bool, target: str | None = None,
                 hard: bool = False):
        self._reader, self.name, self.size, self.encrypted = reader, name, size, encrypted
        self.target, self.hard = target, hard

    def read(self, limit: int) -> bytes:
        """The file's bytes, but never more than limit + 1 of them. An ArchiveError says that there is
        something wrong with them, or that not all of them can be read."""
        return self._reader._read(limit)

    def pieces(self) -> Iterator[bytes]:
        """The file's bytes as they come, if it isn't a sparse one."""
        return (ctypes.string_at(block, size) for block, size, *_ in self._reader._blocks() if size)


class Reader:
    """Walks the regular files of an archive held in memory."""

    def __init__(self, data: bytes, kind: str):
        self._lib = _load()
        if self._lib is None:
            raise ArchiveError("libarchive not found")
        self._data = data       # the archive reads straight from these bytes, so keep them alive
        self._kind = kind
        self._a = None

    def __enter__(self) -> "Reader":
        lib = self._lib
        self._a = lib.archive_read_new()
        if not self._a:
            raise ArchiveError("out of memory")
        wrong = "" if _switch_on(lib, self._a, self._kind) else why_not()
        if not wrong and lib.archive_read_open_memory(self._a, self._data, len(self._data)) != _OK:
            wrong = self._error()
        if wrong:
            self.__exit__()
            raise ArchiveError(wrong)
        return self

    def __exit__(self, *exc) -> None:
        if self._a:
            self._lib.archive_read_free(self._a)
            self._a = None

    def entries(self, links: bool = False) -> Iterator[Entry]:
        lib, entry = self._lib, ctypes.c_void_p()
        encrypted = getattr(lib, "archive_entry_is_encrypted", None)
        while True:
            r = lib.archive_read_next_header(self._a, ctypes.byref(entry))
            if r == _EOF:
                return
            if r == _RETRY:
                continue
            if r < _WARN:
                raise ArchiveError(self._error())
            kind, name = lib.archive_entry_filetype(entry) & _IFMT, self._text("pathname", entry)
            hard = self._text("hardlink", entry)                    # to a file that has been listed already
            size = lib.archive_entry_size(entry) if lib.archive_entry_size_is_set(entry) else None
            if hard or kind == _IFLNK:
                if links:
                    yield Entry(self, name, 0, False, hard or self._text("symlink", entry), bool(hard))
            elif kind == _IFREG or size and kind != _IFDIR:
                # What has contents is a file, even if it is marked as a device. Folders on disks have a size, too.
                yield Entry(self, name, size, bool(encrypted and encrypted(entry) > 0))

    def _text(self, what: str, entry) -> str:
        text = getattr(self._lib, f"archive_entry_{what}_w")(entry)
        if text is None:
            text = (getattr(self._lib, f"archive_entry_{what}")(entry) or b"").decode("utf-8", "replace")
        return text

    def _blocks(self) -> Iterator[tuple[int, int, int, str]]:
        """The file's data as they come: where in memory, how many bytes, where in the file, and what is wrong with
        them. They are only there until the next ones come."""
        block, size, offset = ctypes.c_void_p(), ctypes.c_size_t(), ctypes.c_int64()
        where = [ctypes.byref(field) for field in (block, size, offset)]
        idle = 0
        while (r := self._lib.archive_read_data_block(self._a, *where)) != _EOF:
            idle = 0 if size.value else idle + 1
            if r not in (_OK, _WARN) or idle > MAX_IDLE:
                raise ArchiveError(self._error() if idle <= MAX_IDLE else "no more data comes")
            yield block.value, size.value, offset.value, self._error() if r == _WARN else ""

    def _read(self, limit: int) -> bytes:
        parts, total, wrong = [], 0, ""
        try:
            for block, size, offset, warning in self._blocks():
                wrong = warning or wrong        # such as a wrong checksum: the data comes all the same
                gap = min(max(offset - total, 0), limit + 1 - total)            # zeros that aren't stored
                n = min(size, limit + 1 - total - gap)
                parts += [bytes(gap), ctypes.string_at(block, n) if n else b""]
                total += gap + n
                if total > limit:
                    break
        except ArchiveError as e:
            wrong = str(e)
        if wrong:
            raise ArchiveError(wrong, b"".join(parts))
        return b"".join(parts)

    def _error(self) -> str:
        msg = self._lib.archive_error_string(self._a) if self._a else None
        return msg.decode("utf-8", "replace") if msg else "unknown libarchive error"
