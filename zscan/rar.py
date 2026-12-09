"""RAR archives, read in memory.

rarfile (pure Python) lists the members first: names, sizes, password flags, solid or split. That
works even where unpacking fails, and libarchive (which unpacks them) misses RAR 5 passwords.
Neither writes anything to disk or starts a program: rarfile could run unrar for the compressed
comments of old archives, and ZScan turns that off.
"""
from __future__ import annotations

import io
from typing import Iterator

from .archives import Budget, Listing, Member, gib, libarchive_members

_rarfile = None


def _load_rarfile():
    """rarfile, set up never to start a program. ZScan only lists with it: its tool-based
    extraction (and the temporary files that come with it) is never called."""
    global _rarfile
    if _rarfile is None:
        import rarfile

        def no_tools(*_args, **_kw):
            raise rarfile.RarCannotExec("ZScan never runs external tools")

        rarfile.custom_popen = no_tools
        # Comments in RAR 2 and 3 archives may be compressed; rarfile unpacks those with unrar.
        rarfile.rar3_decompress = lambda *_args, **_kw: b""
        _rarfile = rarfile
    return _rarfile


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    try:
        rarfile = _load_rarfile()
    except ImportError:
        yield Member("", note="RAR member list not read (needs the rarfile package)")
        yield from libarchive_members(data, "rar", budget)
        return
    lim = budget.limits
    try:
        rf = rarfile.RarFile(io.BytesIO(data))
        infos = [i for i in rf.infolist() if i.is_file() and not getattr(i, "file_redir", None)]
        locked, solid = rf.needs_password(), rf.is_solid()
    except rarfile.NeedFirstVolume:
        yield Member("", note="a later part of a multi-part RAR archive: scan the first part")
        return
    except Exception as e:  # noqa: BLE001 - damaged or unusual headers: let libarchive try on its own
        yield Member("", note=f"RAR member list not read: {type(e).__name__}: {e}")
        yield from libarchive_members(data, "rar", budget)
        return
    if locked and not infos:
        yield Member("", encrypted=True, note="password-protected, even the member names")
        return
    total = sum(i.file_size for i in infos)
    if total >= lim.bomb_bytes and total / max(len(data), 1) > lim.max_ratio:
        yield Member("", bomb=3, note=f"the whole archive expands to {gib(total)} "
                                      f"({total // max(len(data), 1)}:1); only what fits the limits is read")
    listing = Listing(
        names=[i.filename for i in infos],
        sizes={i.filename: (i.file_size, i.compress_size) for i in infos},
        encrypted={i.filename for i in infos if i.needs_password()},
        split={i.filename for i in infos
               if i.flags & (rarfile.RAR_FILE_SPLIT_BEFORE | rarfile.RAR_FILE_SPLIT_AFTER)},
        solid=solid,
    )
    yield from libarchive_members(data, "rar", budget, listing)
