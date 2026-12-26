"""File names that say something else than what the file is.

People judge a file by its name, and Windows leaves out the endings it knows. So malware is named

- with a second ending: Invoice.pdf.exe shows as Invoice.pdf (MITRE ATT&CK T1036.007);
- with blanks or underscores that push the real ending out of sight. Windows' own prompts let the
  braille blank do that, in zero-day attacks (CVE-2024-43461: Books_A0UJKO.pdf, 26 blanks, .hta);
- with the mark that turns the reading direction: invoice[RLO]fdp.exe shows as invoiceexe.pdf (T1036.002);
- like a picture or a text, when another part of the malware fetches and starts it (T1036.008).

In an archive a name also says where the file goes, which can be out of the folder it should unpack to.

Names in archives can be 64 KB long, so nothing here may take more than one pass over a name.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from .analysis import Finding

# What opening a file does, by the ending of its name: it runs code, or it is a program or an installer.
RUNS_CODE = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "wsc", "sct", "hta", "ps1", "psm1", "bat", "cmd",
             "lnk", "scr", "pif", "cpl", "com", "chm", "msc", "xll", "command", "tool", "desktop"}
PROGRAMS = {"exe", "dll", "msi", "msix", "msixbundle", "appx", "appxbundle", "jar", "apk", "dmg", "pkg", "mpkg"}
RUNS = (RUNS_CODE | PROGRAMS) - {"dll"}
_NATIVE = {"exe", "scr", "com", "pif", "cpl"}           # Windows runs these only with machine code inside
_ELSEWHERE = {"command", "tool", "desktop"}             # these run on a Mac or on Linux
_SCRIPTS = {"js", "vbs", "wsf", "ps1", "psm1", "bat", "cmd", "command", "tool"}
# Windows never shows these endings: Invoice.pdf.lnk is Invoice.pdf with a small arrow in its icon.
_SHORTCUTS = {"lnk", "url", "website", "library-ms", "searchconnector-ms", "appref-ms", "scf"}

_ARCHIVES = {"zip", "rar", "7z"}
_VIEWED = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "pps", "ppsx", "rtf",
           "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "mp3", "wav", "wmv", "mp4", "avi", "mkv", "mov"}
_DOCUMENTS = _VIEWED | _ARCHIVES | {"txt"}              # the endings that programs are disguised with
# Never a program: these too. (An archive's ending is not here: self-extracting ones are programs.)
_NO_SCRIPT = _VIEWED | {"dot", "dotx", "odt", "ods", "odp", "epub", "jfif", "heic", "ogg", "flac", "m4a", "wma", "m4v",
                        "mpg", "mpeg", "webm"}
_NO_PROGRAM = _NO_SCRIPT | {"txt", "log", "csv", "md", "xml", "json", "html", "htm", "css", "svg", "ini"}
_KINDS = {"pe": "Windows program", "elf": "Linux program", "macho": "Mac program", "macho-fat": "Mac program",
          "script": "script"}

# cmd.exe and mshta pass over what makes no sense to them and run the rest. So such a file can be another kind of file
# as well, which keeps scanners busy: the .cmd files of the ModiLoader malware are cabinets that unpack themselves
# (December 2024, https://asec.ahnlab.com/en/85834/).
_RUN_IN_ANYTHING = {"bat", "cmd", "hta"}

# What a double click opens with WinRAR once that is installed, and the parts of split archives (.r00, .001).
_WINRARS = {"rar", "zip", "zipx", "7z", "arj", "cab", "iso", "jar", "lzh", "lha", "tar", "gz", "tgz", "z", "taz",
            "bz2", "tbz", "tbz2", "xz", "txz", "lz", "tlz", "zst", "tzst", "uu", "uue", "xxe"}
_PART = re.compile(r"(?:[r-z]\d|\d\d)\d")

_RLO = "\u202e"
# Characters that show as a blank or as nothing: white space, the soft hyphen, the braille blank, the
# Hangul fillers, and Unicode's invisible joiners, marks and variation selectors.
_BLANKS = "".join(map(chr, (*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x1680, 0x17B4,
                            0x17B5, *range(0x180B, 0x1810), *range(0x2000, 0x2010), *range(0x2028, 0x2030),
                            *range(0x205F, 0x2070), 0x2800, 0x3000, 0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0)))
_FILL = "_-.~"          # these are used like blanks after the ending of a document
MANY = 5                # blanks in front of the last ending; carelessly named files have one or two

_DRIVE = re.compile(r"[A-Za-z]:")
_UP = re.compile(r"(?:^|[\\/:])\s*\.\.\s*(?:[\\/]|$)")     # a step out of the folder; ":" starts a stream's name
# Software named in dotted words, whose .png.exe or .pdf.jar is no disguise: GRASS GIS (r.out.png.exe),
# Java packages (org.example.pdf.jar) and .NET (Contoso.Reports.Pdf.exe).
_DOTTED = re.compile(r"[a-z]\d?\.(?:in|out)\.|(?:com|org|net|io|edu|javax?)\.")
_DOTTED_NET = re.compile(r"(?:[A-Z]\w*\.){2,}[A-Z][a-z]+\.\w+$")

PUSHED = "Real file ending pushed out of sight"
DISGUISED = "Program disguised with a document extension"
LINK = "Shortcut disguised with a document extension"
REVERSED = "Name reversed by a right-to-left override character"
IN_STREAM = "Program hidden in an NTFS stream of another file"
STREAM_ESCAPES = "Hidden stream climbs out of the folder it unpacks to (WinRAR CVE-2025-8088)"


class Name(NamedTuple):
    """A name taken apart from the back: "a.pdf  .exe" is "a.pdf", "pdf", two blanks and "exe"."""
    body: str
    document: str       # the ending that body has, if it is one of a document, picture or archive
    fill: str
    ending: str

    @property
    def pushed(self) -> bool:
        """The last ending is out of sight, or in an odd place."""
        return len(self.fill) >= MANY or bool(self.document and self.fill.strip(_FILL))


def split(name: str) -> Name:
    stem, dot, ending = name.rpartition(".")
    if not dot:
        return Name(name, "", "", "")
    body = stem.rstrip(_BLANKS)
    document = _document(body)
    if not document and (document := _document(shorter := body.rstrip(_BLANKS + _FILL))):
        body = shorter
    return Name(body, document, stem[len(body):], ending.lower())


def ending(name: str) -> str:
    """The ending that counts on Windows, which drops dots and spaces behind it."""
    return split(name.rstrip(" .")).ending


def _document(body: str) -> str:
    last = body.rpartition(".")[2].lower() if "." in body else ""
    return last if last in _DOCUMENTS else ""


def short(name: str) -> str:
    """A name as a report shows it. The end stays: that is where the tricks are."""
    n = split(name)
    if len(n.fill) >= MANY:
        name = f"{n.body}[{len(n.fill)} {'fill characters' if n.fill.strip(_BLANKS) else 'blanks'}].{n.ending}"
    return name if len(name) <= 200 else f"{name[:80]}...{name[-110:]}"


# ---------------------------------------------------------------- in archives

def tricks(names, streams=()) -> list[tuple[int, str, str]]:
    """What exploits and droppers do with the names in an archive, a mail or a document, as (severity,
    title, detail). Each trick is reported once, with how many members use it. The NTFS streams that an
    archive has besides its files are given as (name with that of the file, ":name", it is a program)."""
    names = list(names)
    few = len(names) <= 8           # what is made for a person to open, unlike a software package
    hits: dict[str, list] = {}      # title -> severity, how many, the first one

    def add(severity: int, title: str, name: str) -> None:
        hit = hits.setdefault(title, [severity, 0, name])
        hit[0] = max(hit[0], severity)
        hit[1] += 1

    for name in names:
        folder, _, base = name.replace("\\", "/").rpartition("/")
        if _DRIVE.match(name) or name.startswith(("\\\\", "//")) or _UP.search(name):
            # Zip slip; WinRAR's ACE bug (CVE-2018-20250) used C:\ paths to reach the Startup folder,
            # and CVE-2025-8088 hid the ..\ steps in an NTFS stream name.
            add(4, "Member name climbs out of the folder it unpacks to", name)
        elif name.startswith(("/", "\\")):
            add(3, "Member name is an absolute path", name)
        base = base.rstrip(" .")                # Windows drops dots and spaces at the end
        n = split(base)
        if _RLO in name:
            add(4 if n.ending in RUNS else 3, REVERSED, name)
        if n.ending not in RUNS and not (n.document and n.ending in _SHORTCUTS):
            continue
        if n.ending not in _ELSEWHERE and base.find(":", 3 if _DRIVE.match(base) else 1) > 0:
            add(3, IN_STREAM, name)
        few_spaces = 0 < len(n.fill) < MANY and not n.fill.strip(" ")
        if few_spaces and n.ending in RUNS and (n.document or n.body + n.fill == folder.rstrip("/").rpartition("/")[2]):
            # WinRAR before 6.23 ran "Invoice.pdf /Invoice.pdf .cmd" when the user opened "Invoice.pdf ".
            add(4, "Decoy name with a program behind a space (WinRAR CVE-2023-38831)", name)
        elif n.pushed:
            add(4, PUSHED, name)
        elif n.document and not _DOTTED.match(base) and (few or not folder or not _ordinary(n)):
            add(3, LINK if n.ending in _SHORTCUTS else DISGUISED, name)
    for name, stream, program in streams:
        if "\\" in stream or "/" in stream:         # no stream can have these in its name
            add(5, STREAM_ESCAPES, name)
        elif program or split(stream).ending in RUNS - _ELSEWHERE:
            add(3, IN_STREAM, name)
    return [(sev, title, short(name) if count == 1 else f"{count} members, e.g. {short(name)}")
            for title, (sev, count, name) in hits.items()]


def _ordinary(n: Name) -> bool:
    """Some names look like tricks and aren't. Scripts in software are named after what they make or
    test (build.zip.bat, test.pdf.js), and Windows makes Invoice.pdf.lnk itself, for its list of
    recent files, as browsers make report.pdf.url."""
    return n.ending == "js" or n.ending in _SHORTCUTS or n.ending in _SCRIPTS and n.document in _ARCHIVES


# ---------------------------------------------------------------- on disk

def on_disk(name: str, file_type: str, data: bytes) -> list:
    """The same tricks in the name of a file on disk. Software has odd names there too, so the file must
    also be of the kind that its last ending says. Shortcuts are judged by what they start (see lnk.py)."""
    n = split(name)
    runs = n.ending in RUNS and (n.ending not in _NATIVE or file_type in ("pe", "dos"))
    out = []
    if _RLO in name:
        out.append(Finding("name", REVERSED, 4 if runs else 3, short(name)))
    if not runs:
        return out
    if n.pushed:
        out.append(Finding("name", PUSHED, 4, short(name)))
    elif n.document and not _DOTTED.match(name) and not _DOTTED_NET.match(name) \
            and (not _ordinary(n) or n.ending == "js" and (b"WScript" in data or b"ActiveXObject" in data)):
        out.append(Finding("name", DISGUISED, 3, short(name), heuristic=True))
    return out


def for_winrar(name: str) -> bool:
    return ending(name) in _WINRARS or bool(_PART.fullmatch(ending(name)))


def runs_in_anything(name: str) -> bool:
    """The name is that of a script that works whatever else is in the file."""
    return ending(name) in _RUN_IN_ANYTHING


def posing(name: str, file_type: str) -> list:
    """A program with the name of a document, a picture, sound or a text, or a script that is also something else."""
    last = split(name).ending
    if file_type not in ("text", "script", "data") and runs_in_anything(name):
        return [Finding("name", "Script that is another kind of file as well", 3,
                        f"{_KINDS.get(file_type, file_type)} named .{last}", heuristic=True)]
    if file_type in _KINDS and last in (_NO_SCRIPT if file_type == "script" else _NO_PROGRAM):
        return [Finding("name", "Program with the name of a document or picture", 3,
                        f"{_KINDS[file_type]} named .{last}", heuristic=True)]
    return []
