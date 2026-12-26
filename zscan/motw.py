"""Where a flagged file came from: Windows' "Mark of the Web".

When a browser, mail program or chat app on Windows saves a file from the internet, it adds a
small hidden stream to it, `file:Zone.Identifier`, naming the security zone (3 is the internet)
and often the page and the exact address it was downloaded from. For a file ZScan flags, that
says where it came from, which is what one needs to know next: which site, which mail. Read only;
nothing is changed, and only on Windows (elsewhere a name with a colon would be another file).
"""
from __future__ import annotations

import re
import sys

ZONES = {0: "this computer", 1: "local intranet", 2: "trusted sites", 3: "internet", 4: "restricted sites"}
MAX_STREAM = 64 << 10


def parse(text: str) -> dict | None:
    """The fields of a Zone.Identifier stream: zone, and the referrer and host URLs if given."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "zoneid" and re.fullmatch(r"-?[0-9]{1,9}", value):
            out["zone"] = ZONES.get(int(value), f"zone {value}")
        elif key == "hosturl" and value:
            out["downloaded_from"] = value[:500]
        elif key == "referrerurl" and value:
            out["page"] = value[:500]
    return out or None


def read(path: str) -> dict | None:
    if sys.platform != "win32":
        return None
    try:
        with open(path + ":Zone.Identifier", "rb") as fh:
            raw = fh.read(MAX_STREAM)
    except OSError:
        return None
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    return parse(text)
