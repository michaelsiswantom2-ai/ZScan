"""Windows Installer packages (.msi, .msp, .mst): the files and scripts they carry.

An MSI file is an OLE compound file holding a database. The database tables are streams whose
names start with "!" once decoded; everything else is data the tables point to: the cabinets with
the files to install (unpacked as CAB archives), and the Binary and Icon streams, where custom
actions keep the DLLs, programs and VBScript or JScript they run during installation. Malware
uses MSI packages both ways, so every stream that isn't a table is scanned. Of the tables, only
CustomAction is read: inline JScript and VBScript actions are scanned as scripts, and an action
that starts an interpreter with a risky command line is HIGH. Nothing is run. Stream names are stored in a compact encoding (two name characters
per UTF-16 code unit), which is decoded for display, as in Wine's msi/table.c.
"""
from __future__ import annotations

import io
import struct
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
        for name, script in action_scripts(custom_actions(data)):
            yield Member(name, data=script)


# ---------------------------------------------------------------- custom actions

STRING, NULLABLE = 0x0800, 0x1000
# CustomAction Type, low 6 bits (the source/target kind; higher bits are scheduling options).
SCRIPT_KINDS = {37: "JScript", 38: "VBScript"}           # the script is the Target text itself
COMMAND_KINDS = {2: "a program stored in the package", 18: "an installed file",
                 34: "a program in a folder", 50: "a program named by a property"}


class Database:
    """Just enough of the MSI database format to read a table's rows (Wine's msi/table.c)."""

    def __init__(self, ole):
        self.ole = ole
        self.streams = {decode_name(p[0]): p for p in ole.listdir(streams=True, storages=False) if len(p) == 1}
        pool = self._read("!_StringPool")
        text = self._read("!_StringData")
        if len(pool) < 4:
            raise ValueError("no string pool")
        self.ref = 3 if pool[3] & 0x80 else 2           # string references are 3 bytes in big pools
        self.strings = [""]
        pos, i = 0, 4
        while i + 4 <= len(pool):
            n, refs = struct.unpack_from("<HH", pool, i)
            i += 4
            if n == 0 and refs and i + 4 <= len(pool):   # a long string: the length follows
                lo, hi = struct.unpack_from("<HH", pool, i)
                n, i = lo | hi << 16, i + 4
            self.strings.append(text[pos:pos + n].decode("utf-8", "replace"))
            pos += n

    def _read(self, name: str) -> bytes:
        p = self.streams.get(name)
        return self.ole.openstream(p).read() if p else b""

    def string(self, i: int) -> str:
        return self.strings[i] if 0 <= i < len(self.strings) else ""

    def _rows(self, name: str, types: list) -> list:
        widths = [self.ref if t & STRING else (2 if (t & 0xFF) <= 2 else 4) for t in types]
        raw = self._read("!" + name)
        if not widths or not raw or len(raw) % sum(widths):
            return []
        n = len(raw) // sum(widths)
        cols, at = [], 0
        for t, w in zip(types, widths):          # stored column by column
            col = []
            for r in range(n):
                v = int.from_bytes(raw[at + r * w:at + (r + 1) * w], "little")
                if t & STRING:
                    col.append(self.string(v))
                else:
                    col.append(None if v == 0 else v - (0x8000 if w == 2 else 0x80000000))
            cols.append(col)
            at += n * w
        return [list(row) for row in zip(*cols)]

    def table(self, name: str) -> list:
        """The rows of a table, as lists in column order."""
        col_types = [STRING, 2, STRING, 2]     # _Columns: Table, Number, Name, Type
        cols = [r for r in self._rows("_Columns", col_types) if r[0] == name]
        types = [r[3] & 0xFFFF for r in sorted(cols, key=lambda r: r[1] or 0)]
        return self._rows(name, types)


def custom_actions(data: bytes) -> list:
    """(name, type, source, target) of each custom action; [] if the tables can't be read."""
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            return [tuple(r[:4]) for r in Database(ole).table("CustomAction") if len(r) >= 4 and r[0]]
    except Exception:  # noqa: BLE001 - damaged tables: the streams are still scanned
        return []


def action_findings(actions: list) -> list:
    from .analysis import Finding
    from .lnk import RISKY_ARGS, _INTERP
    out = []
    for name, typ, source, target in actions:
        kind = (typ or 0) & 0x3F
        target = target or ""
        if kind in SCRIPT_KINDS and target.strip():
            out.append(Finding("msi", f"Installer runs an inline {SCRIPT_KINDS[kind]} custom action", 2,
                               f"{name}: the script is scanned as {name}.{'js' if kind == 37 else 'vbs'}"))
        elif kind in COMMAND_KINDS and target.strip():
            first = target.strip().strip('"').split('"')[0].split(" ")[0]
            interp = _INTERP.search(first) or _INTERP.search((source or "").strip('"'))
            if interp and RISKY_ARGS.search(target):
                out.append(Finding("msi", f"Installer custom action runs {interp.group(1).lower()} with a risky "
                                   "command line", 4, f"{name}: {target[:200]}"))
    return out


def action_scripts(actions: list) -> list:
    """(member name, script bytes) for inline script custom actions."""
    return [(f"CustomAction/{name}.{'js' if (typ or 0) & 0x3F == 37 else 'vbs'}", (target or "").encode("utf-8"))
            for name, typ, _source, target in actions
            if (typ or 0) & 0x3F in SCRIPT_KINDS and (target or "").strip()]
