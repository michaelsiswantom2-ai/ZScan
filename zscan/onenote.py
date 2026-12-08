"""Files embedded in OneNote notebooks (.one).

In early 2023, once Office macros from the internet were blocked, OneNote notebooks with an
embedded HTA, batch file, script or program behind a "click to view" picture became a major
malware wrapper. Each embedded file sits in a FileDataStoreObject: a fixed GUID, a 64-bit
length, 12 bytes we skip, the file itself and a closing GUID ([MS-ONESTORE] 2.6.13). This reads
just those, in memory; it does not parse the rest of the notebook.
"""
from __future__ import annotations

import struct
import uuid
from typing import Iterator

from .archives import Budget, Member

MAGIC = uuid.UUID("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3").bytes_le       # .one section file
FILE_DATA = uuid.UUID("BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC").bytes_le   # FileDataStoreObject header
FILE_DATA_END = uuid.UUID("71FBA722-0F79-4A0B-BB13-899256426B24").bytes_le
HEADER = 16 + 8 + 4 + 8      # GUID, cbLength, unused, reserved


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    pos, n = 0, 0
    while True:
        at = data.find(FILE_DATA, pos)
        if at < 0:
            return
        pos = at + 16
        if at + HEADER > len(data):
            yield Member("", note="embedded file cut off")
            return
        (length,) = struct.unpack_from("<Q", data, at + 16)
        start = at + HEADER
        n += 1
        name = f"embedded-file-{n}"
        if n > lim.max_members:
            yield Member("", note=f"only the first {lim.max_members} embedded files scanned")
            return
        if start + length > len(data):
            yield Member(name, note="embedded file runs past the end of the notebook")
            continue
        if length > lim.max_member_bytes:
            yield Member(name, note=f"larger than {lim.max_member_bytes // 2**20} MiB, skipped")
            continue
        if not budget.take(length):
            yield Member(name, note="archive size budget used up, skipped")
            continue
        yield Member(name, data[start:start + length])
        pos = start + length
