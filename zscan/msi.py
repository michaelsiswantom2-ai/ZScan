"""Windows Installer packages (.msi, .msp, .mst): the files and scripts they carry.

An MSI file is an OLE compound file holding a database. The database tables are streams whose
names start with "!" once decoded; everything else is data the tables point to: the cabinets with
the files to install (unpacked as CAB archives), and the Binary and Icon streams, where custom
actions keep the DLLs, programs and VBScript or JScript they run during installation. Malware
uses MSI packages both ways, so every stream that isn't a table is scanned. Nothing is run and the
tables aren't interpreted. Stream names are stored in a compact encoding (two name characters
per UTF-16 code unit), which is decoded for display, as in Wine's msi/table.c.
"""
from __future__ import annotations

import io
from typing import Iterator

from .archives import Budget, Member

try:
    import olefile
except ImportError:  # pragma: no cover - olefile is a dependency, but the scan must not need it
    olefile = None

# Root storage class ids: installer package, patch, transform.
CLSIDS = {"000C1084-0000-0000-C000-000000000046", "000C1086-0000-0000-C000-000000000046",
          "000C1082-0000-0000-C000-000000000046"}
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def decode_name(name: str) -> str:
    out = []
    for ch in name:
        c = ord(ch)
        if 0x3800 <= c < 0x4800:
            c -= 0x3800
            out += [_ALPHABET[c & 0x3F], _ALPHABET[(c >> 6) & 0x3F]]
        elif 0x4800 <= c < 0x4840:
            out.append(_ALPHABET[c - 0x4800])
        elif c == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


def is_msi(data: bytes) -> bool:
    if olefile is None:
        return False
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            return (ole.root.clsid or "").upper() in CLSIDS
    except Exception:  # noqa: BLE001 - damaged OLE file: the document checks report it
        return False


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as e:  # noqa: BLE001
        yield Member("", note=f"installer package unreadable ({type(e).__name__})")
        return
    with ole:
        streams = [p for p in ole.listdir(streams=True, storages=False)]
        count = 0
        for path in streams:
            shown = "/".join(decode_name(p) for p in path)
            if shown.startswith(("!", "\x05")) or shown == "[5]SummaryInformation":
                continue        # database tables and property sets: no files
            count += 1
            if count > lim.max_members:
                yield Member("", note=f"only the first {lim.max_members} streams scanned")
                return
            try:
                size = ole.get_size(path)
            except Exception:  # noqa: BLE001
                size = 0
            if size > lim.max_member_bytes:
                yield Member(shown, note=f"larger than {lim.max_member_bytes // 2**20} MiB, skipped")
                continue
            if not budget.take(size):
                yield Member(shown, note="archive size budget used up, skipped")
                return
            try:
                body = ole.openstream(path).read()
            except Exception as e:  # noqa: BLE001
                yield Member(shown, note=f"unreadable stream ({type(e).__name__})")
                continue
            yield Member(shown, data=body)
