"""--quarantine: move files found malicious out of the way, so they can be put back if wrong.

A quarantined file is stored in ZScan's cache folder (quarantine/), its bytes XOR-scrambled so it
can't be opened or run by accident and other scanners don't keep finding it there, next to a JSON
note of where it came from and why it was moved. `--restore ID` puts it back exactly as it was
(checked by SHA-256); `--quarantine-delete ID` removes it for good.

Only files with a malicious verdict are moved, never suspicious ones, and never files in the
operating system's own folders, where a wrongly moved file could stop the computer from starting:
those are listed for the person to decide. The file is moved only if it still has the content
that was scanned, and the original is removed only after the scrambled copy is safely written.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .config import cache_dir

KEY = b"zscan quarantine: do not run \x00\xa5\x5a\xff"
SUFFIX_DATA, SUFFIX_NOTE = ".zq", ".json"


def folder() -> Path:
    return cache_dir() / "quarantine"


def scramble(data: bytes) -> bytes:
    """XOR with a repeating key: the same call scrambles and unscrambles."""
    key = (KEY * (len(data) // len(KEY) + 1))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(key, "little")).to_bytes(len(data), "little")


def system_folders() -> list:
    if sys.platform == "win32":
        roots = [os.environ.get("SystemRoot", r"C:\Windows"), os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        return [os.path.normcase(os.path.abspath(r)) for r in roots if r]
    return ["/bin", "/boot", "/etc", "/lib", "/lib32", "/lib64", "/sbin", "/usr", "/opt", "/snap", "/var/lib"]


def is_system_file(path: str) -> bool:
    p = os.path.normcase(os.path.realpath(path))
    return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in system_folders())


@dataclass
class Result:
    path: str
    moved: bool
    detail: str          # the quarantine id, or why the file was left where it is


def quarantine(path: str, sha256: str, findings: list, where: Path | None = None) -> Result:
    """Move one scanned file into quarantine. `sha256` is what the scan saw."""
    where = where or folder()
    if is_system_file(path):
        return Result(path, False, "in a system folder: left in place (move it yourself if you are sure)")
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        return Result(path, False, f"cannot read it again: {e.strerror or e}")
    if hashlib.sha256(data).hexdigest() != sha256:
        return Result(path, False, "it changed since it was scanned: left in place")
    try:
        mode = os.stat(path).st_mode & 0o7777
    except OSError:
        mode = 0o644
    qid = time.strftime("%Y%m%d-%H%M%S") + "-" + sha256[:12]
    note = {"id": qid, "original_path": os.path.abspath(path), "sha256": sha256, "size": len(data),
            "mode": mode, "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            # Titles only: details quote the file's own strings, which would make the note look malicious.
            "findings": [f"[{f.severity}] {f.title}" for f in findings][:20]}
    try:
        where.mkdir(parents=True, exist_ok=True)
        _write(where / (qid + SUFFIX_DATA), scramble(data))
        _write(where / (qid + SUFFIX_NOTE), json.dumps(note, indent=2).encode())
    except OSError as e:
        _remove_quietly(where, qid)
        return Result(path, False, f"cannot write to the quarantine folder: {e.strerror or e}")
    try:
        os.remove(path)
    except OSError as e:
        _remove_quietly(where, qid)
        return Result(path, False, f"cannot remove it: {e.strerror or e}")
    return Result(path, True, qid)


def _write(p: Path, data: bytes) -> None:
    tmp = p.with_name(p.name + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


def _remove_quietly(where: Path, qid: str) -> None:
    for suffix in (SUFFIX_DATA, SUFFIX_NOTE):
        for p in (where / (qid + suffix), where / (qid + suffix + ".tmp")):
            try:
                p.unlink()
            except OSError:
                pass


def entries(where: Path | None = None) -> list:
    where = where or folder()
    out = []
    for p in sorted(where.glob("*" + SUFFIX_NOTE)) if where.is_dir() else []:
        try:
            note = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (where / (note.get("id", "") + SUFFIX_DATA)).is_file():
            out.append(note)
    return out


class QuarantineError(Exception):
    pass


def _find(qid: str, where: Path) -> dict:
    matches = [n for n in entries(where) if n["id"] == qid or n["id"].endswith(qid) and len(qid) >= 8]
    if not matches:
        raise QuarantineError(f"no quarantined file with id {qid} (see --quarantine-list)")
    if len(matches) > 1:
        raise QuarantineError(f"{qid} matches {len(matches)} quarantined files: give the whole id")
    return matches[0]


def restore(qid: str, to: str | None = None, where: Path | None = None) -> str:
    """Put a quarantined file back where it was (or at `to`). Returns the path written."""
    where = where or folder()
    note = _find(qid, where)
    target = Path(to or note["original_path"])
    if target.exists():
        raise QuarantineError(f"{target} already exists: not overwritten")
    data = scramble((where / (note["id"] + SUFFIX_DATA)).read_bytes())
    if hashlib.sha256(data).hexdigest() != note["sha256"]:
        raise QuarantineError("the quarantined copy is damaged (SHA-256 differs): not restored")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "xb") as fh:
        fh.write(data)
    try:
        os.chmod(target, note.get("mode", 0o644))
    except OSError:
        pass
    _remove_quietly(where, note["id"])
    return str(target)


def delete(qid: str, where: Path | None = None) -> str:
    where = where or folder()
    note = _find(qid, where)
    _remove_quietly(where, note["id"])
    return note["original_path"]
