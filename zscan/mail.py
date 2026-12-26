"""Saved email: .eml and .emlx messages, mbox mailboxes, Outlook .msg files and winmail.dat (TNEF).

Phishing mail is how most malware arrives. ZScan opens a saved message like an archive: each
attachment and each body (plain text, HTML, RTF) is a member scanned on its own, so
`invoice.eml!Invoice.zip!Invoice.pdf.lnk` gets the checks the file would get on disk. Forwarded
messages, Outlook's embedded messages and winmail.dat are opened in turn, and their attachments
are named after the message that carries them (`invoice.eml!Fwd.eml/Invoice.zip`). Nothing is
fetched: links and remote pictures are only read as text.

Warning signs of the message itself, counted once at the strongest: an attachment that runs code
when opened, such as a script, shortcut, HTA or Help file (HIGH); a program or installer, a disk
image, a OneNote notebook, or a shortcut, connection or settings file (MED); a web page (LOW). Files
of the first two kinds inside an attached archive count the same, however deep. A password-protected
archive sent with its password in the message is MED: the password is there to keep mail filters
from looking inside.
"""
from __future__ import annotations

import email
import email.policy
import io
import re
import struct
from dataclasses import dataclass
from email.message import Message
from functools import lru_cache
from typing import Iterator

from . import xmltags
from .analysis import Finding
from .archives import ENCRYPTED, UNLOCKED, Budget, Member
from .names import PROGRAMS, RUNS_CODE
from .oleobjects import packaged
from .search import quoted

TYPES = ("email", "mbox", "tnef")      # file types of their own; an Outlook .msg file stays "ole"
ATTACHMENT = "mail-attachment"          # group: what a message carries counts once
SEP = "!"                               # as in the scanner's outer.zip!inner/file
MAX_NESTING = 8                         # messages inside messages
MAX_TEXT = 256 << 10                    # characters of each body kept for the password check
MAX_PASSWORDS = 8                       # passwords taken from one message, to open its attachments with
PASSWORD_GIVEN = "mail-password"        # finding group: an attachment locked with the password the message gives
MAX_MESSAGES = 50_000
HEAD = 64 << 10                         # bytes looked at to recognise a message's header
RTF_LIMIT = 4 << 20                     # an RTF body is unpacked up to this size

# What an attachment is, by its extension (and, in classify(), by what the bytes are). See also names.py.
DISK_IMAGES = {"iso", "img", "vhd", "vhdx"}
NOTEBOOKS = {"one", "onepkg"}
SHORTCUTS = {"url", "website", "library-ms", "searchconnector-ms", "settingcontent-ms", "appref-ms",
             "application", "rdp", "reg", "inf", "iqy", "slk", "theme", "themepack", "desktopthemepackfile"}
WEB_PAGES = {"htm", "html", "shtml", "xhtml", "svg", "svgz", "mht", "mhtml"}
PROGRAM_TYPES = {"pe", "dos", "elf", "macho", "macho-fat", "xar"}

# A password given in the message ("Password: 1234", "the password for the zip is 1234",
# "Kennwort lautet 1234", "密码是1234"), in the languages phishing mail is commonly written in.
_PASSWORD = re.compile(
    r"(?<![A-Za-z])(?:pass(?:word|wort|wd|code)?|pwd|pw|kennwort|mot de passe|contrase[ñn]a|senha|parola|"
    r"wachtwoord|has[łl]o|пароль|密码|密碼|パスワード|비밀번호|รหัสผ่าน|[sş]ifre|kata sandi|mật khẩu)"
    r"(?:[ \t]+\w+){0,4}?[ \t]*"
    r"(?:[:：=]|(?<=\s)(?:is|ist|est|es|è|é|lautet|adalah|là)(?=\s)|คือ|は|是)"
    r"[ \t]*[\"'“«]?([^\s\"'”»<]{3,40})", re.I)


def passwords(texts) -> tuple[str, ...]:
    """The passwords that texts give ("Password: 1234"), each as written and without the full stop
    or comma after it, at most MAX_PASSWORDS."""
    out: list[str] = []
    for text in texts:
        for m in _PASSWORD.finditer(text):
            for word in (m.group(1), m.group(1).rstrip(".,;:!?)]}")):
                if len(word) >= 3 and word not in out:
                    out.append(word)
                    if len(out) >= MAX_PASSWORDS:
                        return tuple(out)
    return tuple(out)


def classify(name: str, file_type: str = "") -> tuple[int, str]:
    """(severity, what it is) for a file sent by mail, or (0, "") for an ordinary one."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .").lower()   # Windows drops trailing dots
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if ext in RUNS_CODE or file_type in ("lnk", "chm"):
        return 4, "runs code when opened"
    if ext in PROGRAMS or file_type in PROGRAM_TYPES:
        return 3, "is a program or installer"
    if ext in DISK_IMAGES or file_type in ("iso", "udf"):
        return 3, "is a disk image"
    if ext in NOTEBOOKS or file_type == "onenote":
        return 3, "is a OneNote notebook"
    if ext in SHORTCUTS:
        return 3, "is a shortcut, connection or settings file"
    if ext in WEB_PAGES:
        return 2, "is a web page"
    return 0, ""


# ---------------------------------------------------------------- recognising saved mail

_FIELD = re.compile(rb"([A-Za-z][A-Za-z0-9_-]{0,75}):")
_EMLX = re.compile(rb"(\d{1,12})[ \t]*\r?\n")        # Apple Mail .emlx: the message's length first
KNOWN = {b"from", b"to", b"cc", b"bcc", b"subject", b"date", b"message-id", b"received", b"return-path",
         b"mime-version", b"content-type", b"content-transfer-encoding", b"delivered-to", b"reply-to", b"sender",
         b"x-mailer", b"user-agent", b"in-reply-to", b"references", b"dkim-signature", b"authentication-results",
         b"arc-seal", b"x-received", b"x-mozilla-status", b"thread-topic", b"thread-index", b"x-ms-has-attach",
         b"x-originating-ip", b"list-unsubscribe", b"importance", b"x-priority", b"received-spf"}
ANCHORS = {b"received", b"message-id", b"mime-version", b"return-path", b"delivered-to", b"x-mozilla-status",
           b"dkim-signature", b"x-received", b"thread-index"}
MAIL_FIELDS = {b"from", b"to", b"cc", b"subject", b"date", b"sender", b"reply-to", b"content-type"}
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MSG_CLSID = bytes.fromhex("0b0d020000000000c000000000000046")      # {00020D0B-0000-0000-C000-000000000046}
_PROPS = "__properties_version1.0".encode("utf-16-le")
_SUBSTG = "__substg1.0_".encode("utf-16-le")
TNEF_MAGIC = b"\x78\x9f\x3e\x22"


def kind(data: bytes, file_type: str) -> str:
    """"email", "mbox" or "msg" if the data is saved mail, else ""."""
    if file_type == "ole":
        return "msg" if is_msg(data) else ""
    if file_type not in ("text", "data") or len(data) < 20:
        return ""
    if data.startswith(b"From "):
        nl = data.find(b"\n", 0, 1000)
        return "mbox" if nl > 0 and _header_block(data, nl + 1) else ""
    m = _EMLX.match(data)
    return "email" if _header_block(data, m.end() if m else 0) else ""


def _header_block(data: bytes, start: int) -> bool:
    """A message's header fields, up to the blank line before its body, with names that mail uses
    (written the way mail writes them, so that a YAML file with from:, to: and date: keys is not one).
    Of 199,751 files on a Linux machine, none is taken for mail."""
    if not _FIELD.match(data, start):
        return False            # most files fail here
    names, capitals = set(), 0
    lines = data[start:start + HEAD].split(b"\n")
    cut = len(data) - start > HEAD
    for i, line in enumerate(lines):
        line = line.rstrip(b"\r")
        if not line:
            break
        if line[:1] in (b" ", b"\t"):
            continue            # a field folded onto the next line
        m = _FIELD.match(line)
        if not m:
            if cut and i == len(lines) - 1:
                break           # cut off where we stopped looking
            return False
        names.add(m.group(1).lower())
        capitals += m.group(1)[:1].isupper()
    if names & ANCHORS and len(names & KNOWN) >= 2:
        return True
    # Every message has a From field; pandoc's translation files have Cc, Subject and To keys.
    return b"from" in names and len(names & MAIL_FIELDS) >= 3 and capitals > 0


def is_msg(data: bytes) -> bool:
    """An Outlook item (.msg): an OLE file whose root holds a message's property streams."""
    if data[:8] != OLE or len(data) < 1536:
        return False
    if _root_clsid(data) != MSG_CLSID and not (_PROPS in data and _SUBSTG in data):
        return False
    try:
        import olefile
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            names = {e[0] for e in ole.listdir(streams=True, storages=True) if len(e) == 1}
    except Exception:  # noqa: BLE001 - olefile missing, or a damaged file
        return False
    return "__properties_version1.0" in names and any(n.startswith("__substg1.0_") for n in names)


def _root_clsid(data: bytes) -> bytes:
    try:
        shift, = struct.unpack_from("<H", data, 0x1E)
        first, = struct.unpack_from("<I", data, 0x30)
        at = (first + 1) * (1 << shift) + 0x50
        return data[at:at + 16] if shift in (9, 12) else b""
    except struct.error:
        return b""


def is_tnef(data: bytes) -> bool:
    return data[:4] == TNEF_MAGIC


# ---------------------------------------------------------------- opening it

@dataclass
class _Part:
    name: str
    data: bytes | None = None
    note: str | None = None
    role: str = "attachment"        # "attachment", "body", or "other" (a note about the message)


class Mail:
    """A saved message or mailbox: its parts as members, then the message's own warning signs."""

    def __init__(self, data: bytes, kind: str):
        self.data, self.kind = data, kind
        self.subject = self.sender = ""
        self.messages = 0
        self.opened = False
        self.max_bytes = 64 << 20
        self.attachments: list[str] = []      # member names of attachments (not bodies)
        self.texts: list[str] = []            # body text, for the password check
        self.first_text = 0                   # where the current message's text starts (in a mailbox)

    def members(self, budget: Budget) -> Iterator[Member]:
        lim = budget.limits
        self.max_bytes = lim.max_member_bytes
        source = {"email": self._eml, "mbox": self._mbox, "msg": self._msg, "tnef": self._tnef}[self.kind]
        self.opened = True
        seen: dict[str, int] = {}
        count = 0
        outer = budget.passwords                # given by a message this one is attached to
        try:
            for part in source():
                if part.data is not None:
                    count += 1
                    if count > lim.max_members:
                        yield Member("", note=f"only the first {lim.max_members} parts scanned")
                        return
                name = _unique(part.name, seen) if part.name else ""
                if name and part.role == "attachment":
                    self.attachments.append(name)
                if part.data is None:
                    yield Member(name, note=part.note)
                elif len(part.data) > lim.max_member_bytes or not budget.take(len(part.data)):
                    yield Member(name, note="too large or archive size budget used up, skipped")
                else:
                    # A password the message gives is tried on what its attachments lock away.
                    given = passwords(self.texts[self.first_text:])
                    budget.passwords = tuple(dict.fromkeys(given + outer))[:2 * MAX_PASSWORDS]
                    yield Member(name, data=part.data)
        except Exception as e:  # noqa: BLE001 - a damaged message must not end the scan
            yield Member("", note=f"unreadable from here on ({type(e).__name__}: {e})")
        finally:
            budget.passwords = outer

    # .eml, .emlx and mbox

    def _eml(self) -> Iterator[_Part]:
        data = self.data
        m = _EMLX.match(data)
        if m:                                  # .emlx: the message, then Apple Mail's own notes
            data = data[m.end():m.end() + int(m.group(1))]
        msg = _parse(data)
        self.subject, self.sender = _header(msg, "subject"), _header(msg, "from")
        self.messages = 1
        yield from self._parts(msg, "", 0)

    def _mbox(self) -> Iterator[_Part]:
        # Each message follows a blank line and a "From " line; the blank line is the mailbox's own.
        cuts = [m.span() for m in _MBOX_SPLIT.finditer(self.data)]
        starts = [0] + [end for _, end in cuts]
        ends = [start + 1 for start, _ in cuts] + [len(self.data)]
        for i, (start, end) in enumerate(zip(starts, ends)):
            if i >= MAX_MESSAGES:
                yield _Part("", note=f"only the first {MAX_MESSAGES} messages scanned", role="other")
                return
            text = self.data[start:end]
            if i == len(starts) - 1 and text.endswith(b"\n\n"):
                text = text[:-2 if text.endswith(b"\r\n\r\n") else -1]
            msg = _parse(text)
            self.messages += 1
            self.first_text = len(self.texts)
            yield from self._parts(msg, f"message-{i + 1}/", 1)

    def _parts(self, msg: Message, prefix: str, depth: int) -> Iterator[_Part]:
        forwarded = unnamed = 0
        leaves = list(_leaves(msg))
        # The text first: a password it gives may be needed for an attachment that comes before it.
        bodies: dict[int, bytes] = {}
        for part in leaves:
            if _is_body(part):
                data = bodies[id(part)] = _payload(part)
                if data:
                    self._keep_text(_decode(data, part.get_content_charset()),
                                    html_body=BODY_TYPES.get(part.get_content_type()) == "html")
        for part in leaves:
            ctype = part.get_content_type()
            name = _clean(_filename(part))
            if ctype in ("message/rfc822", "message/global"):
                inner = _inner_message(part)
                if inner is None:
                    continue
                forwarded += 1
                label = name or _message_label(_header(inner, "subject"), forwarded, ".eml")
                if depth >= MAX_NESTING:
                    yield _Part(prefix + label, note="messages nested too deep, not opened", role="other")
                    continue
                self.messages += 1
                yield from self._parts(inner, f"{prefix}{label}/", depth + 1)
                continue
            if id(part) in bodies:
                data = bodies[id(part)]
                if data:
                    yield _Part(f"{prefix}body.{BODY_TYPES.get(ctype, 'txt')}", data, role="body")
                continue
            data = _payload(part)
            if not data and not name:
                continue
            unnamed += not name
            label = name or f"part-{unnamed}{EXTENSIONS.get(ctype, '.bin')}"
            yield from self._attachment(prefix + label, data, depth)

    def _attachment(self, name: str, data: bytes, depth: int) -> Iterator[_Part]:
        """An attachment; one that is itself a container of mail parts is opened in place."""
        if depth < MAX_NESTING and is_tnef(data):
            yield from self._tnef_parts(data, name + "/", depth + 1)
        elif depth < MAX_NESTING and data[:8] == OLE and is_msg(data):
            self.messages += 1
            yield from self._msg_parts(data, name + "/", depth + 1)
        else:
            yield _Part(name, data)

    def _keep_text(self, text: str, html_body: bool = False) -> None:
        if html_body:
            text = xmltags.unescape(re.sub(r"<[^<>]*>", " ", text[:MAX_TEXT * 4]))
        if text.strip():
            self.texts.append(text[:MAX_TEXT])

    # Outlook .msg

    def _msg(self) -> Iterator[_Part]:
        self.messages = 1
        yield from self._msg_parts(self.data, "", 0, top=True)

    def _msg_parts(self, data: bytes, prefix: str, depth: int, top: bool = False) -> Iterator[_Part]:
        import olefile
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            yield from self._msg_storage(ole, [], prefix, depth, top)

    def _msg_storage(self, ole, base: list, prefix: str, depth: int, top: bool) -> Iterator[_Part]:
        if top:
            self.subject = _msg_text(ole, base, "0037")
            name = _msg_text(ole, base, "0C1A")
            address = _msg_text(ole, base, "5D01") or _msg_text(ole, base, "0C1F")
            self.sender = (f"{name} <{address}>" if name and name != address and "@" in address
                           else name or address)
        plain = _msg_text(ole, base, "1000", self.max_bytes)
        if plain:
            self._keep_text(plain)
            yield _Part(prefix + "body.txt", plain.encode("utf-8"), role="body")
        page = _msg_binary(ole, base, "1013", self.max_bytes) or _msg_text(ole, base, "1013", self.max_bytes).encode()
        if page:
            self._keep_text(_decode(page, None), html_body=True)
            yield _Part(prefix + "body.html", page, role="body")
        packed = _msg_binary(ole, base, "1009", self.max_bytes)
        rtf = decompress_rtf(packed) if packed else None
        if rtf:
            yield _Part(prefix + "body.rtf", rtf, role="body")
        for n, a in enumerate(_msg_attachments(ole, base), 1):
            display = _msg_text(ole, a, "3001")
            label = _clean(_msg_text(ole, a, "3707") or _msg_text(ole, a, "3704") or display) or f"attachment-{n}"
            stream = _msg_stream(ole, a + ["__substg1.0_37010102"])
            inner = a + ["__substg1.0_3701000D"]
            if stream is not None:
                if ole.get_size(stream) > self.max_bytes:
                    yield _Part(prefix + label, note="too large, skipped")
                else:
                    yield from self._attachment(prefix + label, ole.openstream(stream).read(), depth)
            elif ole.exists(inner + ["__properties_version1.0"]):
                # An Outlook item attached to this one ("attach as item"), named after its subject.
                label = _message_label(display or _msg_text(ole, inner, "0037"), n, ".msg")
                if depth >= MAX_NESTING:
                    yield _Part(prefix + label, note="messages nested too deep, not opened", role="other")
                    continue
                self.messages += 1
                yield from self._msg_storage(ole, inner, f"{prefix}{label}/", depth + 1, False)
            elif ole.exists(inner):
                native = _ole10_native(ole, inner)      # a file dragged into the message: its own name
                if native is None:
                    yield _Part(prefix + label, note="an embedded object of another kind, not scanned")
                else:
                    yield from self._attachment(prefix + (_clean(native[0]) or label), native[1], depth)
            else:
                yield _Part(prefix + label, note="not attached: a link to a file stored elsewhere")

    # winmail.dat

    def _tnef(self) -> Iterator[_Part]:
        self.messages = 1
        yield from self._tnef_parts(self.data, "", 0, top=True)

    def _tnef_parts(self, data: bytes, prefix: str, depth: int, top: bool = False) -> Iterator[_Part]:
        attachments, props, plain, cut = [], {}, b"", False
        pos = 6
        while pos + 9 <= len(data):
            _level, attr, length = struct.unpack_from("<BII", data, pos)
            value = data[pos + 9:pos + 9 + length]
            if len(value) < length:
                cut = True
                break
            pos += 9 + length + 2               # and a checksum, not checked
            if attr == ATT_ATTACH_REND_DATA:
                attachments.append({"title": "", "data": None, "props": {}})
            elif attr == ATT_ATTACH_TITLE and attachments:
                attachments[-1]["title"] = value.split(b"\0", 1)[0].decode("cp1252", "replace")
            elif attr == ATT_ATTACH_DATA and attachments:
                attachments[-1]["data"] = value
            elif attr == ATT_ATTACHMENT and attachments:
                attachments[-1]["props"] = mapi_properties(value)
            elif attr == ATT_MAPI_PROPS:
                props = mapi_properties(value)
            elif attr == ATT_BODY:
                plain = value.split(b"\0", 1)[0]
            elif attr == ATT_SUBJECT and top:
                self.subject = value.split(b"\0", 1)[0].decode("cp1252", "replace")
        if top and isinstance(props.get(0x0037), str):
            self.subject = props[0x0037]
        text = props.get(0x1000) if isinstance(props.get(0x1000), str) else _decode(plain, "cp1252")
        if text:
            self._keep_text(text)
            yield _Part(prefix + "body.txt", text.encode("utf-8"), role="body")
        page = props.get(0x1013)
        if page:
            page = page.encode("utf-8") if isinstance(page, str) else page
            self._keep_text(_decode(page, None), html_body=True)
            yield _Part(prefix + "body.html", page, role="body")
        rtf = decompress_rtf(props[0x1009]) if isinstance(props.get(0x1009), bytes) else None
        if rtf:
            yield _Part(prefix + "body.rtf", rtf, role="body")
        for n, a in enumerate(attachments, 1):
            names = [a["props"].get(0x3707), a["title"], a["props"].get(0x3001)]
            label = _clean(next((s for s in names if isinstance(s, str) and s), "")) or f"attachment-{n}"
            obj = a["props"].get(0x3701)
            if isinstance(obj, MapiObject) and obj[:16] == IID_IMESSAGE and is_tnef(obj[16:]):
                # An Outlook item attached to this one, as a winmail.dat of its own.
                label = _message_label(label, n, ".msg")
                if depth >= MAX_NESTING:
                    yield _Part(prefix + label, note="messages nested too deep, not opened", role="other")
                    continue
                self.messages += 1
                yield from self._tnef_parts(obj[16:], f"{prefix}{label}/", depth + 1)
            elif a["data"] is not None:
                yield from self._attachment(prefix + label, a["data"], depth)
            elif isinstance(obj, MapiObject):           # an interface id, then the object
                yield from self._attachment(prefix + label, obj[16:], depth)
            elif isinstance(obj, bytes):
                yield from self._attachment(prefix + label, obj, depth)
            else:
                yield _Part(prefix + label, note="its content is missing")
        if cut:
            yield _Part(prefix.rstrip("/"), note="Outlook attachment bundle is cut off; the rest is not scanned",
                        role="other")

    # warning signs

    def findings(self, path: str, children: list) -> list[Finding]:
        """The message's own warning signs, from what it carries (children: the member reports)."""
        if not self.opened:
            return []
        kinds = risky_attachments(path, self.attachments, children)
        kids = {c.path[len(path) + 1:]: c for c in children if c.path.startswith(path + SEP)}
        encrypted = [name for name in self.attachments
                     if (c := kids.get(name)) is not None and c.size and any(f.title == ENCRYPTED for f in c.findings)]
        unlocked = [name for name in self.attachments if (c := kids.get(name)) is not None
                    and any(f.title == UNLOCKED for n in c.iter_tree() for f in n.findings)]
        n = len(self.attachments)
        if self.kind == "mbox":
            out = [Finding("mail", "Mailbox", 1, f"{self.messages} messages, {n} attachment(s)")]
        else:
            who = f"from {_short(self.sender)}; " if self.sender else ""
            about = f"subject {_short(self.subject)}; " if self.subject else ""
            title = "Outlook attachment bundle (winmail.dat)" if self.kind == "tnef" else "Email message"
            out = [Finding("mail", title, 1, f"{who}{about}{n} attachment(s)")]
        out += attachment_findings("mail", "Email attachment", kinds, ATTACHMENT)
        if unlocked:
            # The password is there to keep the attachment from scanners, not from the reader.
            out.append(Finding("mail", "Attachment locked with a password the message gives", 3,
                               f"{', '.join(unlocked[:3])}: opened with it and scanned", group=PASSWORD_GIVEN))
        elif encrypted and any(_PASSWORD.search(t) for t in self.texts):
            out.append(Finding("mail", "Archive attached with its password in the message", 3,
                               ", ".join(encrypted[:3]), group=PASSWORD_GIVEN))
        return out


def risky_attachments(path: str, names: list[str], children: list,
                      by_name: bool = True) -> dict[str, tuple[int, list[str]]]:
    """The risky kinds of file that a message or document carries: {what: (severity, names)}.
    names: the member names of its attachments; children: the member reports. by_name=False judges
    them by what they are only, not by their names. The files inside an attached archive count too,
    at any depth ("a.zip > b.js")."""
    kids = {c.path[len(path) + 1:]: c for c in children if c.path.startswith(path + SEP)}
    kinds: dict[str, tuple[int, list[str]]] = {}
    for name in names:
        c = kids.get(name)
        if c is not None and c.size == 0:
            continue                            # an empty file does nothing, whatever its name
        severity, what = classify(name if by_name else "", c.file_type if c is not None else "")
        if severity:
            kinds.setdefault(what, (severity, []))[1].append(name)
        if c is None:
            continue
        for g in c.iter_tree():                 # the files in an attached archive, at any depth
            if g is c or g.size == 0:
                continue
            inner = g.path[len(c.path) + 1:]
            severity, what = classify(inner.rsplit(SEP, 1)[-1], g.file_type)
            if severity >= 3:
                kinds.setdefault(what, (severity, []))[1].append(f"{name} > {inner.replace(SEP, ' > ')}")
    return kinds


def attachment_findings(source: str, noun: str, kinds: dict, group: str) -> list[Finding]:
    """One finding per risky kind ("Email attachment runs code when opened"), naming up to 3 files."""
    out = []
    for what, (severity, names) in sorted(kinds.items(), key=lambda kv: -kv[1][0]):
        shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        out.append(Finding(source, f"{noun} {what}", severity, shown, group=group))
    return out


# ---------------------------------------------------------------- MIME helpers

_MBOX_SPLIT = re.compile(rb"\n\r?\n(?=From [^\r\n]*\r?\n)")
BODY_TYPES = {"text/plain": "txt", "text/html": "html", "text/rtf": "rtf", "application/rtf": "rtf",
              "text/calendar": "ics"}
EXTENSIONS = {"image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "application/pdf": ".pdf",
              "application/zip": ".zip", "text/calendar": ".ics", "application/ms-tnef": ".dat",
              "text/html": ".html", "text/plain": ".txt"}


LONG_FIELD = 200                        # characters
_IN_FIELD = re.compile(r"[;\"]")
_PARAMETER = re.compile(r"(boundary|charset|name|filename)(?:\*(\d{1,9})?(\*?))?")


class _Policy(email.policy.EmailPolicy):
    """Python takes a time that grows with the square of a header field's length to read it, hours for a megabyte.
    So the long ones are cut to what matters in them first, and each is read only once."""

    def header_source_parse(self, sourcelines: list[str]) -> tuple[str, str]:
        name, value = super().header_source_parse(sourcelines)
        if len(value) > LONG_FIELD:
            value = _shorter(value) if name.lower().startswith("content-") else value[:10 * LONG_FIELD]
        return name, value

    @lru_cache(maxsize=256)
    def header_fetch_parse(self, name: str, value: str) -> str:
        return super().header_fetch_parse(name, value)


def _shorter(value: str) -> str:
    """A Content-Type, Content-Disposition or Content-Transfer-Encoding field with only the parameters used here, and
    of a very long one its beginning and end. A parameter can be in pieces ("name*0=a; name*1=b")."""
    parts, begin, at = [], 0, 0
    while m := _IN_FIELD.search(value, at):
        at = m.end()
        if m.group(0) == '"':
            at = quoted(value, at)[1]
        else:
            parts.append(value[begin:m.start()])
            begin = at
    parts.append(value[begin:])
    whole: dict[str, str] = {}          # programs take the first of several with the same name
    pieces: dict[str, dict] = {}
    for part in parts[1:]:
        name, _, text = part.partition("=")
        m = _PARAMETER.fullmatch(name.strip().lower())
        text = text.strip()
        if m and m.group(2):
            pieces.setdefault(m.group(1), {}).setdefault(int(m.group(2)), (m.group(3), _ends(text, 200)))
        elif m:
            whole.setdefault(m.group(0), _ends(text, 2000))
    for name, numbered in pieces.items():
        texts = sorted(numbered.items())
        if len(texts) > 40:
            texts = list(enumerate(text for _, text in texts[:10] + texts[-10:]))
        whole.update((f"{name}*{i}{star}", text) for i, (star, text) in texts)
    kind = re.split(r"[(\s]", parts[0].strip(), maxsplit=1)[0][:LONG_FIELD]
    return "; ".join([kind, *(f"{name}={text}" for name, text in whole.items())])


def _ends(text: str, most: int) -> str:
    return text if len(text) <= most else text[:most // 2] + text[-most // 2:]


_POLICY = _Policy()


def _parse(data: bytes) -> Message:
    return email.message_from_bytes(data, policy=_POLICY)


def _leaves(msg: Message, depth: int = 0) -> Iterator[Message]:
    """The parts of a message, without going into attached messages."""
    if msg.get_content_maintype() == "multipart" and depth < 64:
        payload = msg.get_payload()
        if isinstance(payload, list):
            for sub in payload:
                if isinstance(sub, Message):
                    yield from _leaves(sub, depth + 1)
            return
    yield msg


def _is_body(part: Message) -> bool:
    """Whether a part is the message's text (rather than an attachment or an attached message)."""
    ctype = part.get_content_type()
    return (ctype not in ("message/rfc822", "message/global") and not _clean(_filename(part))
            and part.get_content_disposition() != "attachment"
            and (ctype in BODY_TYPES or part.get_content_maintype() in ("text", "multipart")))


def _payload(part: Message) -> bytes:
    """A part's content, decoded from base64 or quoted-printable."""
    try:
        data = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001 - content the parser cannot decode
        data = None
    if isinstance(data, bytes):
        return data
    raw = part.get_payload()
    return raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else b""


def _inner_message(part: Message) -> Message | None:
    payload = part.get_payload()
    if isinstance(payload, list) and payload and isinstance(payload[0], Message):
        return payload[0]
    raw = _payload(part)                      # attached messages sent base64-encoded, against the rules
    return _parse(raw) if raw else None


def _filename(part: Message) -> str:
    try:
        return part.get_filename() or ""
    except Exception:  # noqa: BLE001 - a malformed parameter
        return ""


def _header(msg: Message, name: str) -> str:
    try:
        return str(msg.get(name, "") or "")
    except Exception:  # noqa: BLE001 - a header the parser cannot make sense of
        return next((value for field, value in msg.raw_items() if field.lower() == name), "")


def _decode(data: bytes, charset: str | None) -> str:
    try:
        return data.decode(charset or "utf-8", "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def _printable(text: str) -> str:
    """Text that can be printed and written as UTF-8: broken characters (lone surrogates) become "?"."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _clean(name: str) -> str:
    """A name safe to show: no control characters, and "!" (the member separator) replaced."""
    name = re.sub(r"[\x00-\x1f\x7f]", "", _printable(name or "")).replace(SEP, "_").strip()
    return name[:200]


def _message_label(subject: str, n: int, ext: str) -> str:
    """The name an attached message is shown under: its subject, like mail programs name it."""
    label = _clean(re.sub(r"[/\\]", "_", subject))[:80].strip() or f"attached-message-{n}"
    return label if label.lower().endswith((".msg", ".eml")) else label + ext


def _short(text: str) -> str:
    text = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", _printable(text))).strip()
    return text if len(text) <= 100 else text[:97] + "..."


def _unique(name: str, seen: dict) -> str:
    key = name.lower()
    seen[key] = seen.get(key, 0) + 1
    if seen[key] == 1:
        return name
    folder, _, base = name.rpartition("/")
    stem, dot, ext = base.rpartition(".")
    base = f"{stem} ({seen[key]}).{ext}" if dot and stem else f"{base} ({seen[key]})"
    return f"{folder}/{base}" if folder else base


# ---------------------------------------------------------------- Outlook .msg helpers

def _msg_stream(ole, path: list):
    import olefile
    return path if ole.exists(path) and ole.get_type(path) == olefile.STGTY_STREAM else None


def _msg_attachments(ole, base: list) -> list[list[str]]:
    """The attachment storages of the message stored at base."""
    n = len(base)
    found = {tuple(e[:n + 1]) for e in ole.listdir(streams=True, storages=True)
             if len(e) > n and e[:n] == base and e[n].lower().startswith("__attach_version1.0_#")}
    return [list(p) for p in sorted(found)]


def _msg_text(ole, base: list, prop: str, limit: int = 4 << 20) -> str:
    for suffix, encoding in (("001F", "utf-16-le"), ("001E", "cp1252")):
        p = _msg_stream(ole, base + [f"__substg1.0_{prop}{suffix}"])
        if p is not None and ole.get_size(p) <= limit:
            return ole.openstream(p).read().decode(encoding, "replace").split("\0", 1)[0]
    return ""


def _msg_binary(ole, base: list, prop: str, limit: int) -> bytes | None:
    p = _msg_stream(ole, base + [f"__substg1.0_{prop}0102"])
    if p is None or ole.get_size(p) > limit:
        return None
    return ole.openstream(p).read()


def _ole10_native(ole, base: list) -> tuple[str, bytes] | None:
    """The name and bytes of the file in an OLE Package object (an "\\x01Ole10Native" stream)."""
    p = _msg_stream(ole, base + ["\x01Ole10Native"])
    if p is None or ole.get_size(p) > 64 << 20:
        return None
    found = packaged(ole.openstream(p).read())
    return None if found is None else (found.label, found.data)


# ---------------------------------------------------------------- winmail.dat (TNEF) helpers

ATT_SUBJECT, ATT_BODY, ATT_MAPI_PROPS = 0x00018004, 0x0002800C, 0x00069003
ATT_ATTACH_REND_DATA, ATT_ATTACH_TITLE, ATT_ATTACH_DATA, ATT_ATTACHMENT = 0x00069002, 0x00018010, 0x0006800F, 0x00069005
IID_IMESSAGE = bytes.fromhex("0703020000000000c000000000000046")    # {00020307-0000-0000-C000-000000000046}
_FIXED = {0x0002: 4, 0x0003: 4, 0x0004: 4, 0x0005: 8, 0x0006: 8, 0x0007: 8, 0x000A: 4, 0x000B: 4, 0x0014: 8,
          0x0040: 8, 0x0048: 16}
_VARIABLE = {0x000D, 0x001E, 0x001F, 0x0102}


class MapiObject(bytes):
    """A PT_OBJECT property value: the id of the interface it is read through (16 bytes), then the object."""


def mapi_properties(raw: bytes) -> dict:
    """Strings, binary values and objects of a TNEF property list, by property id. Fixed-size values
    are skipped; an unknown type ends the list (its size can't be known)."""
    out: dict = {}
    try:
        count, = struct.unpack_from("<I", raw, 0)
        pos = 4
        for _ in range(min(count, 100_000)):
            ptype, pid = struct.unpack_from("<HH", raw, pos)
            pos += 4
            if pid >= 0x8000:                    # a named property: its name comes first
                kind_, = struct.unpack_from("<I", raw, pos + 16)
                pos += 20
                if kind_ == 0:
                    pos += 4
                else:
                    n, = struct.unpack_from("<I", raw, pos)
                    pos += 4 + n + (-n % 4)
            base, multi = ptype & 0x0FFF, bool(ptype & 0x1000)
            if base in _FIXED:
                n = 1
                if multi:
                    n, = struct.unpack_from("<I", raw, pos)
                    pos += 4
                pos += _FIXED[base] * n
                continue
            if base not in _VARIABLE:
                break
            n, = struct.unpack_from("<I", raw, pos)
            pos += 4
            values = []
            for _ in range(min(n, 10_000)):
                size, = struct.unpack_from("<I", raw, pos)
                values.append(raw[pos + 4:pos + 4 + size])
                pos += 4 + size + (-size % 4)
            if pos > len(raw):
                break
            if base == 0x001F:
                values = [v.decode("utf-16-le", "replace").split("\0", 1)[0] for v in values]
            elif base == 0x001E:
                values = [v.decode("cp1252", "replace").split("\0", 1)[0] for v in values]
            elif base == 0x000D:
                values = [MapiObject(v) for v in values]
            if values:
                out.setdefault(pid, values if multi else values[0])
    except struct.error:
        pass
    return out


# ---------------------------------------------------------------- compressed RTF bodies

_RTF_PREBUF = (b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript "
               b"\\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par "
               b"\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx")


def decompress_rtf(raw: bytes, limit: int = RTF_LIMIT) -> bytes | None:
    """An Outlook RTF body ([MS-OXRTFCP]: "LZFu" compressed, or "MELA" stored), or None."""
    if len(raw) < 16:
        return None
    comp_size, raw_size, comp_type, _crc = struct.unpack_from("<IIII", raw)
    if comp_type == 0x414C454D:                  # "MELA": not compressed
        return raw[16:16 + min(raw_size, limit)]
    if comp_type != 0x75465A4C:                  # "LZFu"
        return None
    window = bytearray(4096)
    window[:len(_RTF_PREBUF)] = _RTF_PREBUF
    at = len(_RTF_PREBUF)
    src, out, i = raw[16:4 + comp_size], bytearray(), 0
    cap = min(raw_size, limit)
    while i < len(src) and len(out) < cap:
        control = src[i]
        i += 1
        if control == 0 and i + 8 <= len(src):  # eight plain bytes: copy them in one go
            chunk = src[i:i + 8]
            i += 8
            out += chunk
            end = at + 8
            if end <= 4096:
                window[at:end] = chunk
            else:
                window[at:] = chunk[:4096 - at]
                window[:end - 4096] = chunk[4096 - at:]
            at = end & 0xFFF
            continue
        for bit in range(8):
            if i >= len(src):
                break
            if control >> bit & 1:
                if i + 1 >= len(src):
                    return bytes(out[:cap])
                ref = src[i] << 8 | src[i + 1]
                i += 2
                offset, length = ref >> 4, (ref & 0xF) + 2
                if offset == at:
                    return bytes(out[:cap])      # the end marker
                for k in range(length):
                    c = window[(offset + k) & 0xFFF]
                    out.append(c)
                    window[at] = c
                    at = (at + 1) & 0xFFF
            else:
                c = src[i]
                i += 1
                out.append(c)
                window[at] = c
                at = (at + 1) & 0xFFF
    return bytes(out[:cap])
