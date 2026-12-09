"""--skip-unchanged: remember files that scanned clean, and don't read them again while they stay
the same and nothing about the scan has changed.

A repeat scan of a whole drive mostly re-reads the same hundreds of thousands of unchanged files.
This keeps, per file, what its metadata looked like when it last scanned clean, in an SQLite
file in the cache folder. A file counts as unchanged when its size, modification time and, on
Linux and macOS, its change time (ctime, which no program can set back) are all the same, and
the scan "fingerprint" is the same too: the zscan version, every rule file, the downloaded
community rules and hash lists, and the options that change what a scan finds. New rules mean a
full rescan. Entries older than MAX_AGE_DAYS are not trusted either.

On Windows the change time is not available to Python, so a program that writes a file and then
puts its modification time back, keeping the size, would not be noticed; run a full scan now and
then. Only fully scanned, clean files are remembered: anything flagged, unreadable or not fully
scanned is read every time.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

from . import __version__
from .config import cache_dir

MAX_AGE_DAYS = 30
UNCHANGED = "unchanged since an earlier clean scan"


def db_path() -> Path:
    return cache_dir() / "seen.sqlite"


def stat_key(st: os.stat_result) -> str:
    ctime = "" if os.name == "nt" else str(st.st_ctime_ns)   # Windows' st_ctime is the creation time
    return f"{st.st_size}:{st.st_mtime_ns}:{ctime}:{st.st_ino}"


def _file_sig(path) -> str:
    try:
        st = os.stat(path)
        return f"{path}:{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return f"{path}:missing"


def fingerprint(engine, hash_lists, options: dict) -> str:
    """Everything that, if it changed, could change what a scan finds."""
    h = hashlib.sha256()
    h.update(__version__.encode())
    for f in sorted(getattr(engine, "rule_files", []) or []):
        try:
            h.update(hashlib.sha256(Path(f).read_bytes()).digest())
        except OSError:
            h.update(f.encode())
    h.update(json.dumps(getattr(engine, "community_info", {}), sort_keys=True, default=str).encode())
    h.update(str(engine.community is not None).encode())
    for p in sorted(str(p) for p in hash_lists):
        h.update(_file_sig(p).encode())
    h.update(json.dumps(options, sort_keys=True, default=str).encode())
    return h.hexdigest()


class SeenFiles:
    def __init__(self, fp: str, path: Path | None = None):
        self.fp = fp
        path = path or db_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS seen (path TEXT PRIMARY KEY, key TEXT, fp TEXT, "
                        "sha256 TEXT, at REAL)")
        self.oldest = time.time() - MAX_AGE_DAYS * 86400
        self.pending = 0
        self.hits = 0

    def check(self, path) -> tuple:
        """(unchanged, key): whether the file can be left alone, and its metadata key to record."""
        try:
            key = stat_key(os.stat(path))
        except OSError:
            return False, None
        row = self.db.execute("SELECT key, fp, at FROM seen WHERE path = ?", (str(path),)).fetchone()
        if row and row[0] == key and row[1] == self.fp and row[2] >= self.oldest:
            self.hits += 1
            return True, key
        return False, key

    def record(self, path: str, key: str | None, rep) -> None:
        """Remember a file that scanned clean and complete; forget it otherwise."""
        clean = (key is not None and rep.verdict == "clean" and not rep.partly_scanned
                 and not rep.skipped and not rep.error)
        if clean:
            self.db.execute("INSERT OR REPLACE INTO seen VALUES (?, ?, ?, ?, ?)",
                            (path, key, self.fp, rep.hashes.get("sha256", ""), time.time()))
        else:
            self.db.execute("DELETE FROM seen WHERE path = ?", (path,))
        self.pending += 1
        if self.pending >= 2000:
            self.flush()

    def flush(self) -> None:
        self.db.commit()
        self.pending = 0

    def close(self) -> None:
        self.flush()
        self.db.close()
