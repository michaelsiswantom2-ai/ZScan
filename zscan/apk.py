"""Android apps (.apk): what an app asks to be allowed to do, and the tricks that hide it.

An APK is a zip file. Its members (the code in classes.dex, native libraries, assets) are scanned
like any other files; this reads the app's manifest, AndroidManifest.xml, which Android stores
in a binary XML format, and says what the app will be able to do once installed:

- Android banking trojans and spyware rely on the same few abilities: an accessibility service
  (it sees the screen and taps for the user, so it can grant itself everything else), drawing
  over other apps (fake login screens), reading text messages and notifications (one-time
  codes), device administrator rights (no uninstalling), and having no app icon. One of these
  alone is normal for some apps (password managers, automation tools); the combination is what
  trojans look like, and an app that hides its icon while asking for them is worse.
- Tricks that break analysis tools while Android still installs the app: a manifest stored with
  an invalid compression method or a wrong header, and two zip entries with the same name.

Nothing is run; the manifest is only parsed.
"""
from __future__ import annotations

import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Iterator

from . import zips
from .analysis import PACKING, Finding

MAX_MANIFEST = 4 << 20
MAX_ELEMENTS = 50_000
MAX_ATTRIBUTES = 200_000        # of all elements
MAX_STRING = 1000               # characters read of one: more than any name has that matters here

# Android attributes by resource id. Android itself goes by the id, not by the attribute's name
# string, so malware can put a misleading or empty name there; the id is what counts.
_ATTR_IDS = {0x01010003: "name", 0x01010006: "permission", 0x0101000b: "sharedUserId",
             0x0101000e: "enabled", 0x0101000f: "debuggable", 0x01010010: "exported",
             0x0101001c: "priority", 0x01010024: "value", 0x01010025: "resource"}

P = "android.permission."
ABILITIES = {
    "accessibility": "watch and control the screen (accessibility service)",
    "device_admin": "become a device administrator (lock or wipe the phone, block its own removal)",
    "notifications": "read every notification, one-time codes included",
    "sms_read": "read incoming text messages",
    "sms_send": "send text messages",
    "default_sms": "become the default text-message app",
    "overlay": "draw over other apps (how fake login screens are shown)",
    "install": "install other apps",
    "calls": "make, answer or redirect phone calls",
    "call_log": "read the call log",
    "keyboard": "act as a keyboard (it sees everything typed)",
    "vpn": "route the phone's internet traffic through itself (VPN)",
    "keyguard": "switch off the lock screen",
    "all_apps": "see every app installed",
    "usage": "see which app is open",
    "contacts": "read contacts",
    "mic": "record audio",
    "camera": "use the camera",
    "location": "track the location",
    "all_files": "read and change all files",
    "phone_state": "read the phone's number and identity",
    "accounts": "list the accounts on the phone",
    "boot": "start by itself when the phone starts",
    "hidden": "has no app icon",
}
_PERMISSIONS = {
    "RECEIVE_SMS": "sms_read", "READ_SMS": "sms_read", "RECEIVE_MMS": "sms_read", "RECEIVE_WAP_PUSH": "sms_read",
    "SEND_SMS": "sms_send", "SYSTEM_ALERT_WINDOW": "overlay", "REQUEST_INSTALL_PACKAGES": "install",
    "CALL_PHONE": "calls", "PROCESS_OUTGOING_CALLS": "calls", "ANSWER_PHONE_CALLS": "calls",
    "READ_CALL_LOG": "call_log", "DISABLE_KEYGUARD": "keyguard", "QUERY_ALL_PACKAGES": "all_apps",
    "PACKAGE_USAGE_STATS": "usage", "GET_TASKS": "usage", "READ_CONTACTS": "contacts", "RECORD_AUDIO": "mic",
    "CAMERA": "camera", "ACCESS_FINE_LOCATION": "location", "ACCESS_BACKGROUND_LOCATION": "location",
    "MANAGE_EXTERNAL_STORAGE": "all_files", "READ_PHONE_STATE": "phone_state", "READ_PHONE_NUMBERS": "phone_state",
    "GET_ACCOUNTS": "accounts", "RECEIVE_BOOT_COMPLETED": "boot",
}
# Bound services and receivers: (permission that binds them, action they answer) -> ability.
_BOUND = {
    "accessibility": (P + "BIND_ACCESSIBILITY_SERVICE", "android.accessibilityservice.AccessibilityService"),
    "notifications": (P + "BIND_NOTIFICATION_LISTENER_SERVICE",
                      "android.service.notification.NotificationListenerService"),
    "keyboard": (P + "BIND_INPUT_METHOD", "android.view.InputMethod"),
    "vpn": (P + "BIND_VPN_SERVICE", "android.net.VpnService"),
    "device_admin": (P + "BIND_DEVICE_ADMIN", "android.app.action.DEVICE_ADMIN_ENABLED"),
}
_BOOT = {"android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
         "android.intent.action.QUICKBOOT_POWERON", "com.htc.intent.action.QUICKBOOT_POWERON"}
_SMS_RECEIVED = "android.provider.Telephony.SMS_RECEIVED"
_COMPONENTS = ("activity", "activity-alias", "service", "receiver")
_ICON = {"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"}
# What trojans pair with an accessibility service, and what spyware wants while hiding its icon.
_TROJAN = ("device_admin", "notifications", "sms_read", "default_sms", "overlay", "install", "calls",
           "keyboard", "keyguard")
_SPY = ("accessibility", "device_admin", "notifications", "sms_read", "call_log")
# Native libraries of commercial app protectors ("packers"): used by ordinary apps too, but they
# hide the real code from every scanner.
_PROTECTORS = re.compile(r"lib(jiagu(_a64|_x86|_x64)?|secexe|secmain|SecShell(-x86)?|DexHelper(-x86)?|"
                         r"shell[ax]-[\d.]+|legu|mobisec|nqshield|baiduprotect)\.so$", re.I)


@dataclass
class Node:
    tag: str
    attrs: dict = field(default_factory=dict)
    children: list = field(default_factory=list)

    def walk(self) -> Iterator[Node]:
        """This element and all in it, in the order of the document."""
        todo = [self]
        while todo:
            node = todo.pop()
            yield node
            todo += reversed(node.children)


@dataclass
class Filter:
    """An intent filter: what a part of the app answers to."""
    component: Node
    node: Node
    actions: set = field(default_factory=set)
    categories: set = field(default_factory=set)


@dataclass
class App:
    package: str = ""
    split: str = ""                 # a split APK: one part of an app installed from several files
    abilities: set = field(default_factory=set)
    sms_priority: int = 0           # highest priority asked for when text messages arrive
    debuggable: bool = False
    shared_uid: str = ""
    notes: list = field(default_factory=list)       # what could not be read


# ------------------------------------------------------------------------------ binary XML

def parse_axml(data: bytes) -> tuple:
    """(root Node or None, oddities): Android's binary XML. Lenient like Android itself: a wrong
    file header or a short string pool does not stop it, but is noted."""
    odd = []
    if len(data) < 8:
        return None, ["manifest too short"]
    ftype, fhdr, fsize = struct.unpack_from("<HHI", data, 0)
    if ftype != 0x0003 or fhdr != 8:
        odd.append(f"unusual file header (type {ftype:#06x}, header size {fhdr})")
    if fsize != len(data):
        odd.append(f"file size field says {fsize} bytes, the file has {len(data)}")
    strings, ids = None, []
    root, stack, count, room = None, [], 0, MAX_ATTRIBUTES
    pos = 8
    while pos + 8 <= len(data):
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or not 8 <= chdr <= csize or pos + csize > len(data):
            odd.append(f"broken chunk at offset {pos}")
            break
        try:
            if ctype == 0x0001:
                strings = _Strings(data, pos, chdr, csize)
                odd += strings.odd
            elif ctype == 0x0180:
                ids = list(struct.unpack_from(f"<{(csize - chdr) // 4}I", data, pos + chdr))
            elif ctype == 0x0102 and chdr + 20 <= csize:
                count += 1
                if count > MAX_ELEMENTS:
                    odd.append(f"more than {MAX_ELEMENTS} elements; the rest not read")
                    break
                node, read = _element(data, pos, chdr, csize, strings, ids, room)
                room -= read
                if not room:
                    odd.append(f"more than {MAX_ATTRIBUTES} attributes; the rest not read")
                    break
                if stack:
                    stack[-1].children.append(node)
                elif root is None:
                    root = node
                stack.append(node)
            elif ctype == 0x0103 and stack:
                stack.pop()
        except (struct.error, IndexError, ValueError):
            odd.append(f"broken chunk at offset {pos}")
            break
        pos += csize
    return root, odd


class _Strings:
    """A manifest's string pool. Thousands of entries can name the same long text, or each begin at another place in it.
    So a string is only read when it is asked for, and all together no more than a pool in which each has its own place."""

    def __init__(self, data: bytes, pos: int, hdr: int, size: int):
        self.data, self.places, self.end = data, pos + hdr, pos + size
        self.count, self.left, self.odd = 0, size, []
        self.known: dict[int, str] = {}         # by place
        if hdr < 28:
            self.odd.append("string pool header too short")
            return
        self.count, _styles, flags, start, _ = struct.unpack_from("<5I", data, pos + 8)
        self.first, self.read = pos + start, _utf8_at if flags & 0x100 else _utf16_at
        room = (size - hdr) // 4
        if self.count > room:
            self.odd.append(f"string pool claims {self.count} strings, room for {room}")
            self.count = room

    def get(self, i: int) -> str:
        if not 0 <= i < self.count:
            return ""
        at = self.first + struct.unpack_from("<I", self.data, self.places + 4 * i)[0]
        text = self.known.get(at)
        if text is None:
            try:
                text = self.read(self.data, at, self.end) if self.left > 0 else ""
            except (struct.error, IndexError, ValueError):
                text = ""
            self.left -= len(text)
            self.known[at] = text
        return text


def _utf16_at(data: bytes, off: int, end: int) -> str:
    n = struct.unpack_from("<H", data, off)[0]
    off += 2
    if n & 0x8000:
        n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, off)[0]
        off += 2
    if off + 2 * n > end:
        raise ValueError("string runs past the pool")
    return data[off:off + 2 * min(n, MAX_STRING)].decode("utf-16-le", "replace")


def _utf8_at(data: bytes, off: int, end: int) -> str:
    def length(o):
        b = data[o]
        return (((b & 0x7F) << 8) | data[o + 1], o + 2) if b & 0x80 else (b, o + 1)
    _, off = length(off)            # length in UTF-16 units, not needed
    n, off = length(off)
    if off + n > end:
        raise ValueError("string runs past the pool")
    return data[off:off + min(n, MAX_STRING)].decode("utf-8", "replace")


def _element(data: bytes, pos: int, hdr: int, size: int, strings: _Strings | None, ids: list, room: int
             ) -> tuple[Node, int]:
    """An element with its attributes, and how many of these were read. `room` is how many may be."""
    def s(i):
        return strings.get(i) if strings is not None else ""
    _ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", data, pos + hdr)
    node = Node(s(name))
    asize = asize or 20
    first = pos + hdr + astart
    acount = min(acount, room, max((pos + size - first - 20) // asize + 1, 0))
    for k in range(acount):
        a = first + k * asize
        _ans, aname, raw, _vsize, _res0, vtype, vdata = struct.unpack_from("<IIIHBBI", data, a)
        key = _ATTR_IDS.get(ids[aname]) if aname < len(ids) else None
        key = key or s(aname)
        if vtype == 0x03:
            value = s(vdata)
        elif vtype == 0x12:
            value = vdata != 0
        elif vtype in (0x10, 0x11):
            value = vdata - (1 << 32) if vdata >= 1 << 31 else vdata
        elif vtype == 0x01:
            value = f"@{vdata:#010x}"
        else:
            value = s(raw) if raw != 0xFFFFFFFF else vdata
        if key:
            node.attrs[key] = value
    return node, acount


# ------------------------------------------------------------------------------ the app

def is_apk(names) -> bool:
    names = set(names)
    return "AndroidManifest.xml" in names and bool({"classes.dex", "resources.arsc"} & names)


def _filters(manifest: Node) -> list[Filter]:
    """The intent filters of the app's parts. One in a part that is inside another part belongs to the inner one."""
    out = []
    todo: list[tuple[Node, Node | None, Filter | None]] = [(manifest, None, None)]      # with what each is in
    while todo:
        node, component, answers = todo.pop()
        if node.tag in _COMPONENTS:
            component, answers = node, None
        elif node.tag == "intent-filter" and component is not None:
            answers = Filter(component, node)
            out.append(answers)
        elif node.tag == "action" and answers is not None:
            answers.actions.add(str(node.attrs.get("name", "")))
        elif node.tag == "category" and answers is not None:
            answers.categories.add(str(node.attrs.get("name", "")))
        todo += [(child, component, answers) for child in reversed(node.children)]
    return out


def read_app(manifest: Node | None) -> App:
    app = App()
    if manifest is None:
        app.notes.append("the app's manifest could not be read")
        return app
    app.package = str(manifest.attrs.get("package", ""))
    app.split = str(manifest.attrs.get("split", ""))
    app.shared_uid = str(manifest.attrs.get("sharedUserId", ""))
    application = None
    for n in manifest.walk():
        if n.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = str(n.attrs.get("name", ""))
            if name.startswith(P) and name[len(P):] in _PERMISSIONS:
                app.abilities.add(_PERMISSIONS[name[len(P):]])
        elif n.tag in _COMPONENTS:
            perm = str(n.attrs.get("permission", ""))
            app.abilities.update(ability for ability, (bind, _) in _BOUND.items() if perm == bind)
        elif n.tag == "application" and application is None:
            application = n
    launcher = False
    for f in _filters(manifest):
        if f.component.tag.startswith("activity") and "android.intent.action.MAIN" in f.actions and f.categories & _ICON:
            launcher = True
        if f.actions & _BOOT:
            app.abilities.add("boot")
        if _SMS_RECEIVED in f.actions:
            try:
                app.sms_priority = max(app.sms_priority, int(f.node.attrs.get("priority", 0)))
            except (TypeError, ValueError):
                pass
        if "android.provider.Telephony.SMS_DELIVER" in f.actions:
            app.abilities.add("default_sms")
        app.abilities.update(ability for ability, (_, action) in _BOUND.items() if action in f.actions)
    if not launcher and not app.split:      # a split part leaves the icon to the base APK
        app.abilities.add("hidden")
    app.debuggable = application is not None and application.attrs.get("debuggable") is True
    return app


def check(data: bytes | zips.Zip) -> tuple:
    """(findings, what could not be checked) for an APK; ([], []) for any other zip."""
    try:
        z = zips.open(data)
    except Exception:  # noqa: BLE001 - the archive check reports broken zips
        return [], []
    infos = z.infolist()
    names = [i.filename for i in infos]
    if not is_apk(names):
        return [], []
    out = []
    raw, tricks = _manifest_bytes(z, [i for i in infos if i.filename == "AndroidManifest.xml"])
    if raw.lstrip()[:1] == b"<":
        return [], []               # a text manifest: an Android project's files, not an app
    root, odd = parse_axml(raw) if raw else (None, [])
    app = read_app(root)
    tricks += odd
    out += app_findings(app)
    for name in ("AndroidManifest.xml", "classes.dex", "resources.arsc"):
        if names.count(name) > 1:
            out.append(Finding("apk", "Two zip entries with the same name", 3,
                               f"{name}: tools and Android may read different copies (the 'Master Key' trick)"))
    if tricks:
        out.append(Finding("apk", "App manifest built to break analysis tools", 3, "; ".join(tricks[:4])))
    protectors = sorted({n.rsplit("/", 1)[-1] for n in names if _PROTECTORS.search(n.rsplit("/", 1)[-1])})
    if protectors:
        out.append(Finding("apk", "App protected by a packer that hides its code", 2,
                           ", ".join(protectors[:5]), group=PACKING))
    carried = [n for n in names if re.match(r"(assets|res/raw)/", n) and re.search(r"\.(apk|dex|jar)$", n, re.I)]
    if carried:
        sev = 3 if "install" in app.abilities else 2
        out.append(Finding("apk", "Carries other Android code inside" + (" and may install apps" if sev == 3 else ""),
                           sev, ", ".join(carried[:5])))
    return out, app.notes


def app_findings(app: App) -> list:
    out = []
    have = [a for a in ABILITIES if a in app.abilities]
    sensitive = [ABILITIES[a] for a in have if a != "boot"]
    out.append(Finding("apk", "Android app" + (f" {app.package}" if app.package else "")
                       + (f" (split {app.split})" if app.split else ""), 1,
                       ("asks to: " + "; ".join(sensitive)) if sensitive else "asks for no sensitive abilities"))
    control = [a for a in ("accessibility", "device_admin", "notifications", "keyboard", "default_sms") if a in have]
    trojan = [a for a in _TROJAN if a in have]
    hidden = "hidden" in have
    if "accessibility" in have and hidden and len(trojan) >= 2:
        out.append(Finding("apk", "Hides its icon and has the abilities Android banking trojans use", 4,
                           "; ".join(ABILITIES[a] for a in ["accessibility"] + trojan), group="android"))
    elif "accessibility" in have and len(trojan) >= 2:
        out.append(Finding("apk", "Has the abilities Android banking trojans use", 3,
                           "; ".join(ABILITIES[a] for a in ["accessibility"] + trojan), group="android"))
    elif hidden and any(a in have for a in _SPY):
        out.append(Finding("apk", "Hides its icon while asking for powerful abilities", 3,
                           "; ".join(ABILITIES[a] for a in _SPY if a in have), group="android"))
    elif control:
        out.append(Finding("apk", "Asks for powerful control of the phone", 2,
                           "; ".join(ABILITIES[a] for a in control), group="android"))
    if app.sms_priority >= 999 and "sms_read" in have:
        out.append(Finding("apk", "Wants to see text messages before the messaging app does", 3,
                           f"priority {app.sms_priority} for incoming text messages", group="android"))
    if app.shared_uid == "android.uid.system":
        out.append(Finding("apk", "Asks to run as the Android system", 2,
                           "sharedUserId android.uid.system: only apps signed with the phone maker's key can"))
    if app.debuggable:
        out.append(Finding("apk", "Debug build of an app", 1, "android:debuggable is on"))
    return out


def _manifest_bytes(z: zips.Zip, infos: list) -> tuple:
    """The manifest's bytes, and the zip tricks used on it. Android reads a manifest whose zip
    entry names an unknown compression method as stored, and ignores a wrong size or checksum
    (SoumniBot, 2024), so those are read straight from the file."""
    tricks = []
    if not infos:
        return b"", tricks
    info = infos[0]                     # Android takes the first entry with the name
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        tricks.append(f"the manifest's zip entry names an unknown compression method ({info.compress_type})")
    else:
        try:
            raw, wrong = z.content(info, MAX_MANIFEST)
            if wrong:
                tricks.append(f"the manifest's zip entry does not check out ({wrong})")
            return raw, tricks
        except Exception as e:  # noqa: BLE001 - marked as encrypted, for one, which Android ignores
            tricks.append(f"the manifest's zip entry does not check out ({e})")
    raw = _raw_entry(z.data, info)
    if info.compress_type == zipfile.ZIP_DEFLATED or raw[:4] not in (b"\x03\x00\x08\x00", b""):
        try:
            d = zlib.decompressobj(-15)
            out = d.decompress(raw, MAX_MANIFEST)
            if out:
                return out, tricks
        except zlib.error:
            pass
    return raw[:MAX_MANIFEST], tricks


def _raw_entry(data: bytes, info: zipfile.ZipInfo) -> bytes:
    at = info.header_offset
    if data[at:at + 4] != b"PK\x03\x04":
        return b""
    name_len, extra_len = struct.unpack_from("<HH", data, at + 26)
    start = at + 30 + name_len + extra_len
    size = info.compress_size if 0 < info.compress_size <= MAX_MANIFEST else MAX_MANIFEST
    return data[start:start + size]
