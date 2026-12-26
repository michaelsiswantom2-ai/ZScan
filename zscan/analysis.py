"""Static analysis: hashing, entropy, file type, suspicious strings, PE heuristics.

Nothing here executes the scanned file. Files are only read as bytes.
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field

try:
    import pefile  # optional

    from . import petables
except ImportError:  # pragma: no cover
    pefile = None

from . import media


# Sources of ZScan's own general warning signs (as opposed to malware rules, hash lists or the
# ML check). On a validly signed program they are reported but not counted.
HEURISTIC_SOURCES = {"pe", "entropy", "strings", "elf", "macho"}


@dataclass
class Finding:
    source: str        # "yara", "entropy", "pe", "strings", "signature", ...
    title: str
    severity: int      # 1 = info, 2 = low, 3 = medium, 4 = high, 5 = critical
    detail: str = ""
    group: str = ""    # findings that describe the same trait; only the strongest one counts
    heuristic: bool = False   # a general warning sign; set for HEURISTIC_SOURCES and heuristic YARA rules
    not_counted: str = ""     # why this finding does not count toward the score, if it doesn't

    def __post_init__(self):
        if self.source in HEURISTIC_SOURCES:
            self.heuristic = True


@dataclass
class FileReport:
    path: str
    size: int = 0
    file_type: str = "unknown"
    hashes: dict = field(default_factory=dict)
    entropy: float = 0.0
    findings: list = field(default_factory=list)
    error: str | None = None
    skipped: str | None = None
    children: list = field(default_factory=list)   # reports for archive members
    unscanned: list = field(default_factory=list)  # what could not be checked, in plain words
    ml: dict | None = None                         # ML check result: {"model": ..., "score": ...}
    signature: dict | None = None                  # Windows signature check: {"status", "kind", "signer", "reason"}
    script_kind: str = ""                          # for unpacked text: "HTA", "batch file" ... if it is one
    origin: dict | None = None                     # Windows Mark of the Web of a flagged file: zone, URLs

    def iter_tree(self):
        """This report, then every nested archive member, depth first."""
        yield self
        for c in self.children:
            yield from c.iter_tree()

    @property
    def partly_scanned(self) -> bool:
        """True if this file or anything inside it could not be fully checked."""
        return any(n.unscanned for n in self.iter_tree())

    @property
    def score(self) -> int:
        return score_of(f for f in self.findings if not f.not_counted)

    @property
    def verdict(self) -> str:
        return self._verdict([f for f in self.findings if not f.not_counted])

    @property
    def verdict_if_all_counted(self) -> str:
        """The verdict had nothing been left uncounted (for example because of a valid signature)."""
        return self._verdict(self.findings)

    def _verdict(self, findings: list) -> str:
        if self.error:
            return "error"
        if self.skipped:
            return "skipped"
        if any(f.severity >= 5 for f in findings) or score_of(findings) >= 70:
            return "malicious"
        if score_of(findings) >= 15:
            return "suspicious"
        return "clean"


def limited(findings: list[Finding], most: int = 10) -> list[Finding]:
    """Without what adds nothing but length: of those in a group only one counts, and thousands can say the same."""
    seen: Counter = Counter()
    out = []
    for f in findings:
        seen[f.group, f.severity] += 1
        if seen[f.group, f.severity] <= most if f.group else f not in out:
            out.append(f)
    return out


def score_of(findings) -> int:
    weights = {1: 0, 2: 5, 3: 15, 4: 35, 5: 100}
    total, strongest = 0, {}
    for f in findings:
        w = weights.get(f.severity, 0)
        if f.group:
            strongest[f.group] = max(strongest.get(f.group, 0), w)
        else:
            total += w
    return min(100, total + sum(strongest.values()))


# ---------------------------------------------------------------- basics

def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


ENTROPY_EXACT = 1 << 20     # bytes measured exactly; bigger inputs are measured on a sample
ENTROPY_PIECES = 4096       # pieces in the sample...
ENTROPY_PIECE = 256         # ...of this many bytes each (1 MiB in all)
_GOLDEN = 0.6180339887498949


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, from 0 (one byte value repeated) to 8 (every value equally often).

    Counting every byte costs about 30 ms per MiB in Python, so inputs over 1 MiB are measured on
    4,096 pieces of 256 bytes. The pieces are placed by the golden ratio rather than evenly: evenly
    spaced ones all land on the same spot of every 4 KiB page of a file built from pages, and
    measured 7.2 where the truth was 0.8. On 822 real files of 1 to 64 MiB (programs, libraries,
    data, media) the estimate was within 0.03 of the exact value, mostly within 0.002.
    """
    n = len(data)
    if not n:
        return 0.0
    if n > ENTROPY_EXACT:
        span = n - ENTROPY_PIECE
        starts = (int((i * _GOLDEN) % 1.0 * span) for i in range(ENTROPY_PIECES))
        data = b"".join(data[at:at + ENTROPY_PIECE] for at in starts)
        n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


class SectionEntropy:
    """The entropy of parts of a program. A table of sections can name the same large part thousands of times, or parts
    that overlap. So each is measured once, and no others once they add up to more than twice the file."""

    def __init__(self, data: bytes):
        self.data, self.left, self.over = data, 2 * len(data), False
        self.known: dict[tuple[int, int], float] = {}

    def __call__(self, start: int, size: int) -> float:
        """0 for what isn't measured."""
        size = max(0, min(size, len(self.data) - start))
        if (start, size) not in self.known:
            if size > self.left:
                self.over = True
                return 0.0
            self.left -= size
            self.known[start, size] = shannon_entropy(self.data[start:start + size])
        return self.known[start, size]

    def findings(self, source: str) -> list[Finding]:
        return [Finding(source, "Sections that share the same data", 2, "in ordinary programs each has its own; not all "
                        "of them were checked for packed code", group=PACKING)] if self.over else []


MAGIC = [
    (b"\x7fELF", "elf"),
    (b"PK\x03\x04", "zip"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"{\\rtf", "rtf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"\xe4R\\{\x8c\xd8\xa7M\xae\xb1Sx\xd0)\x96\xd3", "onenote"),
    (b"#!", "script"),
    (b"\xcf\xfa\xed\xfe", "macho"),       # 64-bit
    (b"\xce\xfa\xed\xfe", "macho"),       # 32-bit
    (b"\xfe\xed\xfa\xcf", "macho"),       # big-endian (PowerPC)
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"MSCF\0\0\0\0", "cab"),
    (b"ITSF\x03\0\0\0", "chm"),
    (b"ITSF\x02\0\0\0", "chm"),
    (b"xar!\0\x1c", "xar"),               # Mac installer packages (.pkg), .xip
    (b"pbzx", "pbzx"),                     # Apple's chunked xz, around a cpio archive
    (b"\x78\x9f\x3e\x22", "tnef"),          # winmail.dat: Outlook's attachments, wrapped
]
_BZIP2_LEVELS = {bytes([c]) for c in b"123456789"}
# What one file can hide inside another: programs (with the extension a copy taken out gets) and archives.
PROGRAM_EXT = {"pe": ".exe", "elf": ".elf", "macho": ".macho", "macho-fat": ".macho"}
PROGRAM_WORDS = {"pe": "a Windows program", "elf": "a Linux program", "macho": "a Mac program",
                 "macho-fat": "a Mac program"}
HIDDEN_ARCHIVES = {"zip", "rar", "7z", "gzip", "bzip2", "xz", "zstd", "cab", "iso", "tar"}


def detect_type(data: bytes) -> str:
    from . import tar
    if data[:2] == b"MZ":
        if _has_pe_signature(data):
            return "pe"
        if not _looks_like_text(data) and not tar.starts(data):
            # Windows only runs an MZ file as a program if "PE\0\0" follows. The rest are DOS
            # and 16-bit programs (NE, LE, LX: .fon bitmap fonts, Win16 stubs in SysWOW64),
            # Windows update deltas and cut-off files. Calling them broken PE files was noise.
            return "dos"
    for magic, name in MAGIC:
        if data.startswith(magic):
            if name == "script" and data.startswith(b"#!AMR") and not _looks_like_text(data):
                return "amr"        # voice recordings from older phones: binary, after a "#!AMR" line
            return name
    if data[:4] == b"0707" or data[:2] in (b"\xc7\x71", b"\x71\xc7"):
        from . import cpio
        if cpio.starts(data) and not tar.starts(data):      # it can also be the name of a file in a tar archive
            return "cpio"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") and 0 < int.from_bytes(data[4:8], "big") <= 30:
        return "macho-fat"     # a universal Mac binary; Java class files start the same, then a version >= 45
    if data[:3] == b"BZh" and data[3:4] in _BZIP2_LEVELS and data[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "bzip2"
    # Disk images: ISO 9660 names its volume descriptors "CD001" from sector 16 (byte 0x8001) on;
    # UDF-only images carry "NSR02"/"NSR03" there instead.
    descriptors = [data[off:off + 5] for off in (0x8001, 0x8801, 0x9001, 0x9801)]
    if b"CD001" in descriptors:
        return "iso"
    if b"BEA01" in descriptors and any(d in (b"NSR02", b"NSR03") for d in descriptors):
        return "udf"
    if _looks_like_text(data):
        return "text"           # also with the mark of a tar archive in the right place
    if data[257:262] == b"ustar" or tar.starts(data):
        return "tar"
    # Pictures, sound, video and fonts. After the text check: a script that starts like a GIF or a
    # Flash file is still a script.
    return media.detect(data) or "data"


_SCRIPT_MARKERS = [(b"<hta:application", "HTA"), (b"<script", "HTML/HTA with script"),
                   (b"@echo off", "batch file"), (b"wscript.", "Windows script"),
                   (b"createobject(", "Windows script"), (b"powershell", "PowerShell command"),
                   (b"invoke-expression", "PowerShell")]


def script_kind(data: bytes) -> str:
    """What kind of script a text file is, if it is one a user could start with a double click."""
    head = data[:65536].lower()
    for marker, kind in _SCRIPT_MARKERS:
        if marker in head:
            return kind
    return ""


def _has_pe_signature(data: bytes) -> bool:
    """The MZ header's e_lfanew field (at 0x3C) points at "PE\0\0", as the Windows loader requires."""
    if len(data) < 0x40:
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    return data[offset:offset + 4] == b"PE\0\0"


def _looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    return bool(sample) and all(32 <= b < 127 or b in (9, 10, 13) for b in sample)


# ---------------------------------------------------------------- strings

# (regex, title, severity, words). Patterns are matched against the lower-cased file
# (Python's case-insensitive regex is several times slower on big binaries),
# so write them in lower case. CASE_SENSITIVE ones run on the original bytes.
# A pattern only runs on a file that contains one of its words: every match has one of them in it,
# and looking for a plain word is many times faster than a pattern search through a big file.
SUSPICIOUS_PATTERNS = [
    (rb"powershell(?:\.exe)?\s+.{0,40}-e(?:nc|ncodedcommand)?\s", "PowerShell encoded command", 4,
     (b"powershell",)),
    # Lone mentions are common in docs, editors' syntax files and installers, so these
    # are weak; the classic download-and-run cradle is what carries the weight.
    (rb"\biex\s*\(|\binvoke-expression\b", "PowerShell Invoke-Expression", 2, (b"iex", b"invoke-expression")),
    (rb"net\.webclient\)?\s*\.\s*download(?:string|file|data)\s*\(", "PowerShell download cradle", 3,
     (b"net.webclient",)),
    (rb"\.download(?:string|file)\s*\(", "Script download call", 2, (b".download",)),
    (rb"vssadmin(?:\.exe)?\s+delete\s+shadows", "Shadow copy deletion (ransomware trait)", 4, (b"vssadmin",)),
    (rb"bcdedit(?:\.exe)?\s+/set\s+.{0,20}recoveryenabled\s+no", "Disables Windows recovery", 4, (b"bcdedit",)),
    (rb"wevtutil(?:\.exe)?\s+cl\s", "Event log clearing", 3, (b"wevtutil",)),
    (rb"software\\microsoft\\windows\\currentversion\\run", "Registry Run-key persistence", 3,
     (rb"software\microsoft\windows\currentversion\run",)),
    (rb"schtasks(?:\.exe)?\s+/create", "Scheduled task creation", 2, (b"schtasks",)),
    (rb"extrac32(?:\.exe)?\s[^\n]{0,60}%~?(?:f|dpnx)?0", "Batch file that unpacks a cabinet from itself", 4,
     (b"extrac32",)),
    # Install instructions ("curl https://... | bash") are everywhere in READMEs, so the plain
    # form is weak; the same thing aimed at a bare IP address is how droppers look.
    (rb"(?:curl|wget)\s[^\n|]{1,200}\|\s*(?:ba)?sh\b", "Pipe-to-shell download", 2, (b"curl", b"wget")),
    (rb"(?:curl|wget)\s[^\n|]{0,100}https?://\d{1,3}(?:\.\d{1,3}){3}[^\n|]{0,100}\|\s*(?:ba)?sh\b",
     "Pipe-to-shell download from a raw IP address", 3, (b"curl", b"wget")),
    (rb"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+", "Bash reverse shell", 4, (b"/dev/tcp/",)),
    # "nc" is in too many words to look for first. The pattern starts with it, with the check
    # that it starts a word (\b) after it, so that the regex engine can jump from one "nc" to the next.
    (rb"nc(?<![a-z0-9_]nc)(?:at)?\s+-[ec]\s", "Netcat command execution", 3, ()),
    (rb"mimikatz|sekurlsa::", "Credential dumping tool reference", 4, (b"mimikatz", b"sekurlsa::")),
    (rb"stratum\+(?:tcp|ssl)://", "Crypto-miner pool URL", 3, (b"stratum+",)),
    (rb"your files (?:have been|are) encrypted", "Ransom note wording", 4, (b"your files ",)),
    (rb"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/", "URL with raw IP address", 2, (b"http",)),
    # Ad-block filter lists, browser caches and chat apps mention .onion sites all the time.
    (rb"\b[a-z2-7]{16,56}\.onion\b", "Tor .onion address", 2, (b".onion",)),
    # Mac password stealers (Atomic, Banshee, Cuckoo, Poseidon...) put up a fake system dialog
    # asking for the password, check it with dscl, then use it to open the keychain and read the
    # key that protects the browsers' saved passwords and cookies.
    (rb"display dialog[^\n]{0,400}with hidden answer", "AppleScript dialog that asks for a password", 3,
     (b"display dialog",)),
    (rb"dscl\s+(?:\.|/local/default|/search)\s+-authonly\b", "Checks a Mac account password (dscl -authonly)", 3,
     (b"-authonly",)),
    (rb"find-generic-password\s[^\n]{0,80}\b(?:chrome|chromium|brave|opera|vivaldi|edge|arc)\b",
     "Reads a browser's key from the Mac keychain", 3, (b"find-generic-password",)),
    (rb"spctl\s+--(?:master|global)-disable", "Turns off Gatekeeper, the Mac's app check", 3, (b"spctl",)),
    # Also in instructions for opening unsigned open-source apps, so weak. (Build scripts clear all
    # attributes with "xattr -c" before signing; that is left alone.)
    (rb"xattr\s+(?:-[a-z]+\s+){0,9}-d\s+com\.apple\.quarantine", "Removes the Mac's download quarantine mark", 2,
     (b"com.apple.quarantine",)),
    (rb"/library/application support/com\.apple\.tcc/tcc\.db", "Reads or edits the Mac privacy database (TCC.db)", 2,
     (b"com.apple.tcc/tcc.db",)),
]
CASE_SENSITIVE_PATTERNS = [
    (rb"(?:[A-Za-z0-9+/]{4}){60,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", "Large base64 blob", 2, ()),
]
_COMPILED = [(re.compile(r), t, s, words) for r, t, s, words in SUSPICIOUS_PATTERNS]
_COMPILED_CS = [(re.compile(r), t, s, words) for r, t, s, words in CASE_SENSITIVE_PATTERNS]
_BASE64_LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64_MARKS = bytes(0x62 if c in _BASE64_LETTERS else 0 for c in range(256))   # letter -> "b", else 0
_BASE64_RUN = b"b" * 240        # a base64 blob is 60 groups of 4 letters or more
_TRIES = 1000                   # ".onion"s looked at one by one before the pattern scans the rest


def _looks_like_base64(blob: bytes) -> bool:
    """Real base64 mixes upper and lower case letters and digits. Letter runs ("JJJJKKKK..."
    lookup tables) and word lists strung together match the pattern too, but are not."""
    chars = set(blob)
    return (len(chars) >= 20 and any(65 <= c <= 90 for c in chars)
            and any(97 <= c <= 122 for c in chars) and any(48 <= c <= 57 for c in chars))


def _base64_blob(rx, data: bytes):
    """The first of the first 21 matches of the base64 pattern that looks like real base64.

    A match needs 240 base64 letters in a row, and a run that long can only match from its start.
    So the runs are found first, by marking every letter and searching the marks (the pattern's
    own scan tries every position of a big file), and the pattern is tried at the start of each.
    """
    marks = data.translate(_BASE64_MARKS)
    at, tried = marks.find(_BASE64_RUN), 0
    while at >= 0 and tried <= 20:
        m = rx.match(data, at)
        if m is not None:
            if _looks_like_base64(m.group()):
                return m
            tried += 1
        end = marks.find(b"\0", at)
        if end < 0:
            return None
        at = marks.find(_BASE64_RUN, end)
    return None


def _onion(rx, corpus: bytes):
    """The first .onion address. The pattern starts with letters, which no fast search can jump to,
    so it runs only on the 56 letters before each ".onion" (the longest address), unless a file
    mentions it very often."""
    at, seen = corpus.find(b".onion"), 0
    while at >= 0:
        if seen == _TRIES:
            return rx.search(corpus, max(0, at - 56))
        m = rx.search(corpus, max(0, at - 56), at + 7)     # +7: \b looks at the letter after "onion"
        if m is not None:
            return m
        seen += 1
        at = corpus.find(b".onion", at + 1)
    return None


def _first_match(rx, corpus: bytes, title: str):
    if title == "Large base64 blob":
        return _base64_blob(rx, corpus)
    if title == "Tor .onion address":
        return _onion(rx, corpus)
    return rx.search(corpus)


def string_findings(data: bytes) -> list[Finding]:
    out = []
    lowered = data.lower()
    for corpus, patterns in ((lowered, _COMPILED), (data, _COMPILED_CS)):
        for rx, title, sev, words in patterns:
            if words and not any(w in corpus for w in words):
                continue
            m = _first_match(rx, corpus, title)
            if m:
                snippet = data[m.start():m.start() + 80].decode("latin-1", "replace")
                out.append(Finding("strings", title, sev, f"e.g. {snippet!r}"))
    return out


# ---------------------------------------------------------------- PE

# Imports that are individually common but together suggest injection,
# keylogging, or anti-analysis. Grouped by behaviour.
SUSPICIOUS_IMPORTS = {
    "process injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                          "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext"},
    "keylogging": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                   "GetKeyState"},
    "anti-debugging": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                       "NtQueryInformationProcess", "OutputDebugStringA"},
    "dynamic API resolution": {"LoadLibraryA", "LoadLibraryW", "GetProcAddress"},
    "privilege manipulation": {"AdjustTokenPrivileges", "OpenProcessToken",
                               "LookupPrivilegeValueA", "LookupPrivilegeValueW"},
}
PACKER_SECTIONS = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".petite", ".nsp0",
                   ".nsp1", "MPRESS1", "MPRESS2", ".themida", ".vmp0", ".vmp1"}


# Packers and protectors (UPX, Themida, VMProtect...) are common in ordinary commercial software,
# and one packed file shows several signs of it at once: packer section names, high-entropy and
# writable+executable sections, a stripped import table. They all describe a single trait, so they
# share this group and count once, at their strongest: a packed file is suspicious, never
# malicious on that alone.
PACKING = "packing"
# The import-table check and the bundled YARA rule Process_Injection_API_Strings see the same
# API names (they sit in the import table as plain text), so they share a group too.
INJECTION = "injection"


def certificate_table(data: bytes) -> tuple[int, int] | None:
    """File offset and size of a PE file's Authenticode signature (its certificate table),
    or None if it has none. Reads only the headers."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe = int.from_bytes(data[0x3C:0x40], "little")
    opt = pe + 24
    if data[pe:pe + 4] != b"PE\0\0" or len(data) < opt + 2:
        return None
    magic = int.from_bytes(data[opt:opt + 2], "little")
    directories = {0x10B: opt + 96, 0x20B: opt + 112}.get(magic)
    if directories is None:
        return None
    entry = directories + 4 * 8      # IMAGE_DIRECTORY_ENTRY_SECURITY
    if len(data) < entry + 8 or int.from_bytes(data[directories - 4:directories], "little") <= 4:
        return None                  # NumberOfRvaAndSizes says there is no such entry
    offset = int.from_bytes(data[entry:entry + 4], "little")
    size = int.from_bytes(data[entry + 4:entry + 8], "little")
    if not offset or not size or offset + size > len(data):
        return None
    return offset, size


# What programs carry after their last section: self-extracting archives, whose members ZScan
# unpacks, NSIS installers, which it unpacks too, and installers in formats it can't unpack yet.
APPENDED_ARCHIVES = [(b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"PK\x03\x04", "zip")]
NSIS = "NSIS installer"
APPENDED_INSTALLERS = [(b"\xef\xbe\xad\xdeNullsoftInst", NSIS),
                       (b"Inno Setup Setup Data (", "Inno Setup installer")]
_APPENDED_LOOK = 1 << 20        # how far into the appended data to look for one of them
PACKED_APPENDED_BYTES = 1 << 20  # unrecognised appended data this big and this dense is noted
PACKED_ENTROPY = 7.9


@dataclass
class Appended:
    """Data appended to a program after its last section, leaving out its signature."""
    start: int                 # where the archive or installer data starts, or the appended data
    end: int
    kind: str = ""             # "7z", "rar", "zip", an installer's name, "packed" or "" (nothing to say)
    signed: bool = False       # it comes before the signature, so the signature covers it


def appended_data(data: bytes) -> Appended | None:
    """The archive or installer appended to a program, or other densely packed appended data."""
    if pefile is None or data[:2] != b"MZ":
        return None
    try:
        start = pefile.PE(data=data, fast_load=True).get_overlay_data_start_offset()
    except Exception:  # noqa: BLE001 - hostile headers: the full PE check reports them
        return None
    if start is None:
        return None
    cert = certificate_table(data)
    if cert and cert[0] >= start:
        # Before the signature, then anything added after signing (which it doesn't cover).
        regions = [(start, cert[0], True), (cert[0] + cert[1], len(data), False)]
    else:
        regions = [(start, len(data), False)]
    for a, b, signed in regions:
        if b - a < 64:
            continue
        head = data[a:min(b, a + _APPENDED_LOOK)]
        hits = [(head.find(sig), kind) for sig, kind in APPENDED_ARCHIVES + APPENDED_INSTALLERS]
        hits = sorted((at, kind) for at, kind in hits if at >= 0)
        for at, kind in hits:
            if kind == "zip" and not zipfile.is_zipfile(io.BytesIO(data[a + at:b])):
                continue        # those four bytes by chance, or a zip that isn't one
            return Appended(a + at, b, kind, signed)
        if b - a >= PACKED_APPENDED_BYTES and shannon_entropy(data[a:a + (256 << 10)]) > PACKED_ENTROPY:
            return Appended(a, b, "packed", signed)
    return None


def pe_findings(data: bytes) -> list[Finding]:
    if pefile is None:
        return [Finding("pe", "pefile not installed; PE checks skipped", 1)]
    try:
        return _pe_findings(data)
    except Exception as e:  # noqa: BLE001 - hostile files can trip odd errors inside pefile
        return [Finding("pe", "PE analysis failed", 2, f"{type(e).__name__}: {e}")]


def _pe_findings(data: bytes) -> list[Finding]:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as e:
        return [Finding("pe", "Malformed PE header", 3, str(e))]
    # A full load would also parse relocations, resources and the exception table (one entry per
    # function: a million in a big DLL) and count every byte of the file, which took 43% of the scan
    # time of real Windows DLLs and changed nothing found. The two tables used here: petables.py.

    out: list[Finding] = []

    # Sections: entropy, W+X, packer names
    entropy = SectionEntropy(data)
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        chars = s.Characteristics
        writable = bool(chars & 0x80000000)
        executable = bool(chars & 0x20000000)
        if name in PACKER_SECTIONS:
            out.append(Finding("pe", f"Packer section name '{name}'", 3, group=PACKING))
        # Only code counts: compressed icons in .rsrc, packed data and the compressed debug
        # sections of MinGW and Go programs ("/19", "/32") are high-entropy in normal programs.
        if (s.SizeOfRawData > 1024 and (executable or chars & 0x20)
                and (ent := entropy(s.get_PointerToRawData_adj(), s.SizeOfRawData)) > 7.2):
            out.append(Finding("pe", f"High-entropy code section '{name}'", 3,
                               f"entropy {ent:.2f} (packed or encrypted code?)", group=PACKING))
        if writable and executable:
            if name == "INIT" and chars & 0x02000000 and pe.OPTIONAL_HEADER.Subsystem == 1:
                # Drivers built with older tools mark the section of their start-up code (which
                # Windows discards once the driver has started) writable too: not a packing sign.
                out.append(Finding("pe", "Driver's start-up section is writable and executable", 1,
                                   "the INIT section, as drivers built with older tools have it"))
            else:
                out.append(Finding("pe", f"Section '{name}' is writable and executable", 3, group=PACKING))
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000 and executable:
            out.append(Finding("pe", f"Empty-on-disk executable section '{name}'", 2,
                               "typical of unpack-at-runtime stubs", group=PACKING))

    out = limited(out) + entropy.findings("pe")

    # Entry point outside any section, or in the last section
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = next((s for s in pe.sections if s.contains_rva(ep)), None)
    if ep and ep_section is None:
        out.append(Finding("pe", "Entry point outside all sections", 4))
    elif ep_section is not None and pe.sections and ep_section is pe.sections[-1] \
            and len(pe.sections) > 1:
        out.append(Finding("pe", "Entry point in last section", 2,
                           "common in packed or infected binaries", group=PACKING))

    # Imports
    imported = petables.imported(pe, data)
    if not imported:
        out.append(Finding("pe", "No import table", 2, "may resolve APIs at runtime", group=PACKING))
    for behaviour, names in SUSPICIOUS_IMPORTS.items():
        hit = sorted(imported & names)
        if len(hit) < 2:
            continue
        if behaviour == "dynamic API resolution":
            # Normal programs import these alongside many others; only flag a
            # tiny import table that is basically just a loader.
            if len(imported) > 10:
                continue
            sev = 2
        elif behaviour == "process injection":
            # Debuggers, game overlays, anti-cheat and accessibility tools import these too.
            sev = 3 if len(hit) >= 3 else 2
        else:
            sev = 2
        out.append(Finding("pe", f"Imports suggest {behaviour}", sev, ", ".join(hit),
                           group=INJECTION if behaviour == "process injection" else ""))

    # Office add-ins: a DLL that Excel loads and calls when the file is opened, so mailing one is a
    # way to run code with one double-click (and, before 2023, past the macro warnings).
    exported = petables.exported(pe, data) if pe.FILE_HEADER.Characteristics & 0x2000 else set()
    if exported & {"xlAutoOpen", "xlAutoClose", "xlAddInManagerInfo", "xlAddInManagerInfo12"}:
        out.append(Finding("pe", "Excel add-in (XLL): Excel runs its code when the file is opened", 3,
                           "exports " + ", ".join(sorted(e for e in exported if e.startswith("xl"))[:6])))

    # Timestamp sanity
    ts = pe.FILE_HEADER.TimeDateStamp
    if ts == 0 or ts > 0x7FFFFFFF:
        out.append(Finding("pe", "Zeroed or invalid compile timestamp", 1))

    # Overlay (data appended after the last section). A signed program's Authenticode signature
    # sits there too, but that is not appended data.
    overlay = pe.get_overlay_data_start_offset()
    if overlay is not None:
        extra = len(data) - overlay
        cert = certificate_table(data)
        if cert and cert[0] >= overlay:
            extra -= cert[1]
        if extra > 1024:
            out.append(Finding("pe", "Appended overlay data", 1, f"{extra} bytes after last section"))

    # No pe.close(): for a program read from bytes it only runs a full garbage collection, which
    # took tens of milliseconds per file.
    return out
