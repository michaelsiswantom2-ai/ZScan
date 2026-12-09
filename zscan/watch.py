"""Watch folders and scan files as they arrive or change (zscan --watch).

Polling, not operating-system file events: it needs no extra package, works the same on Windows,
Linux and macOS, and also sees files that arrive over network shares. It is meant for folders
where new files land (Downloads, a mail client's attachment folder, a shared inbox), not for a
whole drive: every round walks the watched folders.

A file is scanned once it has stopped changing for one round, so a download still in progress
is scanned when it is complete, not halfway.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Iterable

Key = tuple      # (size, mtime_ns): a file counts as changed when either moves


class Watcher:
    def __init__(self, folders: Iterable[Path], walk: Callable[[Path], Iterable[Path]],
                 scan_existing: bool = False):
        self.folders = list(folders)
        self.walk = walk
        self.seen: dict = {}        # path -> key at its last scan (or when first seen, if not scanned)
        self.pending: dict = {}     # path -> key last round, waiting for it to stay the same
        if not scan_existing:
            self.seen = self._snapshot()

    def _snapshot(self) -> dict:
        snap = {}
        for folder in self.folders:
            for p in self.walk(folder):
                try:
                    st = os.stat(p)
                except OSError:
                    continue            # gone again already
                snap[str(p)] = (st.st_size, st.st_mtime_ns)
        return snap

    def poll(self) -> list:
        """One round: the files that are new or changed and have stayed the same since last round."""
        now = self._snapshot()
        ready, pending = [], {}
        for path, key in now.items():
            if self.seen.get(path) == key:
                continue
            if self.pending.get(path) == key:
                ready.append(Path(path))
                self.seen[path] = key
            else:
                pending[path] = key     # new or still changing: look again next round
        for path in list(self.seen):
            if path not in now:
                del self.seen[path]     # deleted; if it comes back it is scanned again
        self.pending = pending
        return sorted(ready)
