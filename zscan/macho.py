"""Mac programs (Mach-O): a small, dependency-free reader plus warning signs.

Reads thin and universal ("fat") files, 32- and 64-bit. Written for hostile input like elf.py:
every read is bounds-checked and nothing raises on a malformed file. The file is only read.

What it looks at:
- The code signature: whether the code still matches it (the hash of every page), whether it is
  ad-hoc or made with a developer's certificate, the team ID and the entitlements (permissions the
  program claims). The certificate chain is not checked, so a signature never makes a program
  count as safe; a program changed after it was signed is a warning sign.
- The libraries a program loads: one added after the program was signed (how cracked and
  trojanised copies of apps are made), and libraries or search paths in temporary, shared or
  hidden folders.
- Memory that is writable and executable, packed or encrypted code, an entry point outside the
  code, a program that does without the system's loader.
- Imported functions that together suggest injecting code into other programs, running code
  straight from memory, or a reverse shell.
"""
from __future__ import annotations

import hashlib
import plistlib
import re
import struct
from dataclasses import dataclass, field

from .analysis import INJECTION, PACKING, Finding, SectionEntropy, limited

FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
THIN = {b"\xce\xfa\xed\xfe": ("<", 32), b"\xcf\xfa\xed\xfe": ("<", 64),
        b"\xfe\xed\xfa\xce": (">", 32), b"\xfe\xed\xfa\xcf": (">", 64)}
MAX_ARCHES = 30          # Java class files start with CAFEBABE too, then a version of 45 or more
MAX_COMMANDS = 4096
MAX_SYMBOLS = 200_000
MAX_SECTIONS = 20_000               # of all segments
MAX_ENTITLEMENTS = 1 << 20
ENTROPY_SAMPLE = 4 * 1024 * 1024    # bytes of a code section to measure

MH_OBJECT, MH_EXECUTE, MH_DYLIB, MH_DYLINKER, MH_BUNDLE, MH_KEXT_BUNDLE = 1, 2, 6, 7, 8, 0xB
KINDS = {MH_EXECUTE: "program", MH_DYLIB: "library", MH_BUNDLE: "plug-in", MH_KEXT_BUNDLE: "kernel extension",
         MH_DYLINKER: "program loader"}
MH_ALLOW_STACK_EXECUTION = 0x20000

LC_REQ_DYLD = 0x80000000
LC_SEGMENT, LC_SYMTAB, LC_THREAD, LC_UNIXTHREAD, LC_DYSYMTAB = 0x1, 0x2, 0x4, 0x5, 0xB
LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0xC, 0xE, 0x19, 0x1D
LC_LAZY_LOAD_DYLIB, LC_ENCRYPTION_INFO, LC_DYLD_ENVIRONMENT, LC_ENCRYPTION_INFO_64 = 0x20, 0x21, 0x27, 0x2C
LC_BUILD_VERSION = 0x32
LC_LOAD_WEAK_DYLIB, LC_RPATH, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_MAIN = (
    0x18 | LC_REQ_DYLD, 0x1C | LC_REQ_DYLD, 0x1F | LC_REQ_DYLD, 0x23 | LC_REQ_DYLD, 0x28 | LC_REQ_DYLD)
DYLIB_LOADS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB}
VERSION_MIN = {0x24: "macOS", 0x25: "iOS", 0x2F: "tvOS", 0x30: "watchOS"}
PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "macOS", 7: "iOS",
             8: "tvOS", 9: "watchOS", 10: "DriverKit", 11: "visionOS", 12: "visionOS"}
CPUS = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
        18: "ppc", 0x01000012: "ppc64"}
VM_PROT_WRITE, VM_PROT_EXECUTE = 2, 4
S_ATTR_INSTRUCTIONS = 0x80000400        # a section of machine code (pure or some instructions)
LOADERS = {"/usr/lib/dyld", "/System/DriverKit/usr/lib/dyld"}
# Where the pc sits in a thread state: {(cputype, flavor): (offset in bytes, size)}
THREAD_PC = {(0x01000007, 4): (128, 8), (7, 1): (40, 4), (0x0100000C, 6): (256, 8), (12, 1): (60, 4)}

# The code signature: a "superblob" of blobs, all big-endian.
CS_SUPERBLOB, CS_CODEDIRECTORY, CS_ENTITLEMENTS, CS_WRAPPER = 0xFADE0CC0, 0xFADE0C02, 0xFADE7171, 0xFADE0B01
SLOT_CODEDIRECTORY, SLOT_ENTITLEMENTS, SLOT_ALTERNATES, SLOT_CMS = 0, 5, range(0x1000, 0x1005), 0x10000
SLOTS = {SLOT_CODEDIRECTORY, SLOT_ENTITLEMENTS, *SLOT_ALTERNATES, SLOT_CMS}      # those read here
MAX_CMS = 1 << 20           # bytes looked through for names; real ones have about 20 KB
CS_ADHOC, CS_RUNTIME, CS_LINKER_SIGNED = 0x2, 0x10000, 0x20000
HASHES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}

# Findings that describe one program changed after it was built count once.
TAMPERED = "mac-tamper"

# Entitlements that only Apple's own programs get; macOS refuses them to anyone else's unless its
# security protections are turned off.
APPLE_ONLY = ("com.apple.private.", "com.apple.rootless.", "com.apple.system-task-ports",
              "task_for_pid-allow", "platform-application")
NOTABLE_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": "runs in the app sandbox",
    "com.apple.security.cs.disable-library-validation": "may load libraries signed by others",
    "com.apple.security.cs.allow-dyld-environment-variables": "accepts DYLD_ environment variables",
    "com.apple.security.cs.disable-executable-page-protection": "turns off code page protection",
    "com.apple.security.get-task-allow": "lets debuggers attach",
    "com.apple.security.cs.debugger": "can debug other programs",
    "com.apple.security.automation.apple-events": "may control other apps",
    "com.apple.developer.endpoint-security.client": "watches the whole system (Endpoint Security)",
}

# Library folders anyone can write to, or that are meant to stay out of sight.
_TEMP_DIR = re.compile(r"^(?:/private)?/(?:tmp|var/tmp|var/folders)/|^/users/shared/", re.I)
_HIDDEN = re.compile(r"/\.(?!\.?/)[^/]")       # a folder or file name starting with "." (not . or ..)
_HOME = re.compile(r"^/users/[^/]+/", re.I)    # a developer's own build; not a sign of anything


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    initprot: int
    sections: list = field(default_factory=list)   # (name, offset, size, flags)


@dataclass
class Signature:
    flags: int = 0
    identifier: str = ""
    team: str = ""
    signer: str = ""              # common name of the certificate, as the signature claims it
    has_certificate: bool = False
    entitlements: dict | None = None
    pages: int = 0                # code pages the signature covers
    bad_pages: int = 0            # ... whose hash no longer matches
    entitlements_changed: bool = False
    uncovered: int = 0            # bytes of the program between the signed part and the signature
    problem: str = ""             # why the signature could not be checked
    cd: bytes = b""               # the code directory used for the checks
    hashing: tuple = ()           # its hash layout: (offset, special slots, code slots, limit, size, type, page shift)
    offset: int = 0               # where the signature starts in the file

    @property
    def adhoc(self) -> bool:
        return bool(self.flags & CS_ADHOC)


@dataclass
class MachO:
    arch: str
    bits: int
    filetype: int
    flags: int
    size: int
    commands: list = field(default_factory=list)    # load command ids, in order
    segments: list = field(default_factory=list)
    dylibs: list = field(default_factory=list)      # (command id, path, position in commands)
    rpaths: list = field(default_factory=list)
    dyld_env: list = field(default_factory=list)
    loader: str = ""
    entry: tuple | None = None                      # ("main", file offset) or ("thread", address)
    imports: set = field(default_factory=set)       # undefined external symbols, without the "_"
    signature: Signature | None = None
    signature_at: int = -1                          # position of LC_CODE_SIGNATURE in commands
    encrypted: bool = False
    platform: str = ""
    damaged: str = ""                               # what made the reader stop early
    signed: tuple | None = None                     # LC_CODE_SIGNATURE: where it is, and its size
    symtab: tuple | None = None                     # LC_SYMTAB: symoff, nsyms, stroff, strsize
    undefined: tuple | None = None                  # LC_DYSYMTAB: first undefined symbol, how many

    @property
    def is_go(self) -> bool:
        return any(sect[0] in ("__go_buildinfo", "__gopclntab") for s in self.segments for sect in s.sections)


def is_fat(data: bytes) -> bool:
    """A universal binary, as opposed to a Java class file, which starts with the same bytes."""
    if data[:4] not in FAT_MAGICS or len(data) < 8:
        return False
    count = int.from_bytes(data[4:8], "big")
    return 0 < count <= MAX_ARCHES


def is_macho(data: bytes) -> bool:
    return data[:4] in THIN or is_fat(data)


def slices(data: bytes) -> tuple[list, str]:
    """(offset, size) of each Mach-O in the file, and what was odd about the universal header."""
    if data[:4] in THIN:
        return [(0, len(data))], ""
    if not is_fat(data):
        return [], ""
    wide = data[:4] == FAT_MAGICS[1]
    count = int.from_bytes(data[4:8], "big")
    fmt, step = (">iiQQII", 32) if wide else (">iiIII", 20)
    out, odd = [], ""
    for i in range(count):
        at = 8 + i * step
        if at + step > len(data):
            return out, "the list of its parts is cut off"
        offset, size = struct.unpack_from(fmt, data, at)[2:4]
        if offset + size > len(data) or offset < 8 + count * step:
            odd = odd or "a part lies outside the file"
            continue
        if any(offset < o + s and o < offset + size for o, s in out):
            odd = odd or "two parts overlap"
            continue
        out.append((offset, size))
    return out, odd


def _cstr(data: bytes, start: int, limit: int, maxlen: int = 1024) -> str:
    if start < 0 or start >= limit:
        return ""
    stop = min(limit, start + maxlen)
    end = data.find(b"\0", start, stop)
    return data[start:end if end >= 0 else stop].decode("utf-8", "replace")


def parse(data: bytes) -> MachO | None:
    """One thin Mach-O, or None if its header is not there."""
    if data[:4] not in THIN:
        return None
    e, bits = THIN[data[:4]]
    hdr_len = 32 if bits == 64 else 28
    if len(data) < hdr_len:
        return None
    cputype, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(e + "iiIIII", data, 4)
    arch = CPUS.get(cputype, f"cpu {cputype:#x}")
    if arch == "arm64" and subtype & 0xFFFFFF == 2:
        arch = "arm64e"
    m = MachO(arch=arch, bits=bits, filetype=filetype, flags=flags, size=len(data))
    end = min(len(data), hdr_len + sizeofcmds)
    if hdr_len + sizeofcmds > len(data):
        m.damaged = "the load commands run past the end of the file"
    at = hdr_len
    try:
        for i in range(min(ncmds, MAX_COMMANDS)):
            if at + 8 > end:
                m.damaged = m.damaged or "fewer load commands than the header says"
                break
            cmd, size = struct.unpack_from(e + "II", data, at)
            if size < 8 or at + size > end:
                m.damaged = m.damaged or "a load command has an impossible size"
                break
            _command(m, data, e, cmd, at, size, len(m.commands), cputype)
            m.commands.append(cmd)
            at += size
        _symbols(m, data, e)
        if m.signed is not None:
            m.signature = _signature(data, *m.signed)
            if not m.signature.problem:
                _check_pages(m.signature, data)
    except (struct.error, IndexError, ValueError, OverflowError):
        m.damaged = m.damaged or "a load command could not be read"
    return m


def _command(m: MachO, data: bytes, e: str, cmd: int, at: int, size: int, pos: int, cputype: int) -> None:
    body_end = at + size
    if cmd in (LC_SEGMENT, LC_SEGMENT_64):
        wide = cmd == LC_SEGMENT_64
        fmt = e + ("16sQQQQiiII" if wide else "16sIIIIiiII")
        name, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _fl = struct.unpack_from(fmt, data, at + 8)
        seg = Segment(name.rstrip(b"\0").decode("latin-1"), vmaddr, vmsize, fileoff, filesize, initprot)
        sect_at, sect_len = at + 8 + struct.calcsize(fmt), (80 if wide else 68)
        room = MAX_SECTIONS - sum(len(s.sections) for s in m.segments)
        for j in range(min(nsects, (body_end - sect_at) // sect_len, room)):
            s = sect_at + j * sect_len
            sname = data[s:s + 16].rstrip(b"\0").decode("latin-1")
            if wide:
                ssize, soff = struct.unpack_from(e + "QI", data, s + 40)
                (sflags,) = struct.unpack_from(e + "I", data, s + 64)
            else:
                ssize, soff = struct.unpack_from(e + "II", data, s + 36)
                (sflags,) = struct.unpack_from(e + "I", data, s + 56)
            seg.sections.append((sname, soff, ssize, sflags))
        m.segments.append(seg)
    elif cmd in DYLIB_LOADS:
        (off,) = struct.unpack_from(e + "I", data, at + 8)
        m.dylibs.append((cmd, _cstr(data, at + off, body_end), pos))
    elif cmd == LC_RPATH:
        (off,) = struct.unpack_from(e + "I", data, at + 8)
        m.rpaths.append(_cstr(data, at + off, body_end))
    elif cmd == LC_DYLD_ENVIRONMENT:
        (off,) = struct.unpack_from(e + "I", data, at + 8)
        m.dyld_env.append(_cstr(data, at + off, body_end))
    elif cmd == LC_LOAD_DYLINKER:
        (off,) = struct.unpack_from(e + "I", data, at + 8)
        m.loader = _cstr(data, at + off, body_end)
    elif cmd == LC_MAIN:
        (entryoff,) = struct.unpack_from(e + "Q", data, at + 8)
        m.entry = ("main", entryoff)
    elif cmd in (LC_UNIXTHREAD, LC_THREAD) and m.entry is None:
        flavor, _count = struct.unpack_from(e + "II", data, at + 8)
        where = THREAD_PC.get((cputype, flavor))
        if where and at + 16 + where[0] + where[1] <= body_end:
            (pc,) = struct.unpack_from(e + ("Q" if where[1] == 8 else "I"), data, at + 16 + where[0])
            m.entry = ("thread", pc)
    elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
        _off, _size, cryptid = struct.unpack_from(e + "III", data, at + 8)
        m.encrypted = m.encrypted or cryptid != 0
    elif cmd == LC_BUILD_VERSION:
        (platform,) = struct.unpack_from(e + "I", data, at + 8)
        m.platform = PLATFORMS.get(platform, m.platform)
    elif cmd in VERSION_MIN:
        m.platform = m.platform or VERSION_MIN[cmd]
    elif cmd == LC_SYMTAB:
        m.symtab = struct.unpack_from(e + "IIII", data, at + 8)
    elif cmd == LC_DYSYMTAB:
        m.undefined = struct.unpack_from(e + "II", data, at + 8 + 16)    # iundefsym, nundefsym
    elif cmd == LC_CODE_SIGNATURE:
        m.signed = struct.unpack_from(e + "II", data, at + 8)       # the last one counts
        m.signature_at = pos


def _symbols(m: MachO, data: bytes, e: str) -> None:
    """The functions and data the program takes from libraries: its undefined external symbols."""
    if m.symtab is None:
        return
    symoff, nsyms, stroff, strsize = m.symtab
    entry = 16 if m.bits == 64 else 12
    first, count = 0, min(nsyms, MAX_SYMBOLS)
    if m.undefined is not None and sum(m.undefined) <= nsyms:
        first, count = m.undefined[0], min(m.undefined[1], MAX_SYMBOLS)
    str_end = min(len(data), stroff + strsize)
    if symoff + (first + count) * entry > len(data):
        return
    for i in range(first, first + count):
        strx, ntype = struct.unpack_from(e + "IB", data, symoff + i * entry)
        if ntype & 0xE0 == 0 and ntype & 0x0E == 0 and ntype & 1 and strx:   # N_UNDF | N_EXT, not a debug entry
            name = _cstr(data, stroff + strx, str_end, 256)
            m.imports.add(name[1:] if name.startswith("_") else name)


# ---------------------------------------------------------------- code signature

def _signature(data: bytes, offset: int, size: int) -> Signature:
    sig = Signature(offset=offset)
    if size < 12 or offset + size > len(data):
        sig.problem = "the signature lies outside the file"
        return sig
    blob = memoryview(data)[offset:offset + size]
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CS_SUPERBLOB or length > size or 12 + count * 8 > length:
        sig.problem = "the signature is damaged"
        return sig
    places = {}
    for kind, off in struct.iter_unpack(">II", blob[12:12 + count * 8]):
        if kind in SLOTS and 12 + count * 8 <= off and off + 8 <= length:
            blen = int.from_bytes(blob[off + 4:off + 8], "big")
            if 8 <= blen <= length - off:
                places[kind] = off, blen
    slots = {kind: bytes(blob[off:off + blen]) for kind, (off, blen) in places.items()}
    # The strongest of the code directories (a SHA-1 one is often kept for old systems).
    best = None
    for kind in (SLOT_CODEDIRECTORY, *SLOT_ALTERNATES):
        cd = slots.get(kind)
        if cd and len(cd) >= 44 and int.from_bytes(cd[:4], "big") == CS_CODEDIRECTORY:
            strength = HASHES.get(cd[37], ("", 0))[1]
            if best is None or strength > best[0]:
                best = (strength, cd)
    if best is None:
        sig.problem = "the signature has no code directory"
        return sig
    cd = sig.cd = best[1]
    version, flags, hash_off, ident_off, n_special, n_code, limit = struct.unpack_from(">IIIIIII", cd, 8)
    hash_size, hash_type, page_shift = cd[36], cd[37], cd[39]
    sig.flags = flags
    sig.identifier = _cstr(cd, ident_off, len(cd), 256)
    if version >= 0x20200 and len(cd) >= 52:
        (team_off,) = struct.unpack_from(">I", cd, 48)
        sig.team = _cstr(cd, team_off, len(cd), 64) if team_off else ""
    if version >= 0x20300 and len(cd) >= 64:
        (limit64,) = struct.unpack_from(">Q", cd, 56)
        limit = limit64 or limit
    sig.hashing = (hash_off, n_special, n_code, limit, hash_size, hash_type, page_shift)
    cms = slots.get(SLOT_CMS)
    sig.has_certificate = cms is not None and len(cms) > 8 + 64      # an empty wrapper means ad-hoc
    if sig.has_certificate:
        sig.signer = _signer(cms[8:MAX_CMS])
    ent = slots.get(SLOT_ENTITLEMENTS)
    if ent is not None and int.from_bytes(ent[:4], "big") == CS_ENTITLEMENTS and len(ent) <= MAX_ENTITLEMENTS:
        try:
            value = plistlib.loads(ent[8:])
            sig.entitlements = value if isinstance(value, dict) else {}
        except Exception:  # noqa: BLE001 - not a plist, or one plistlib refuses (entities, bad XML)
            sig.entitlements = {}
        sig.entitlements_changed = not _special_ok(cd, sig.hashing, SLOT_ENTITLEMENTS, ent)
    return sig


def _special_ok(cd: bytes, hashing: tuple, slot: int, blob: bytes) -> bool:
    """Whether the code directory's hash for a special slot (entitlements: 5) matches the blob."""
    hash_off, n_special, _n, _limit, hash_size, hash_type, _shift = hashing
    if slot > n_special or hash_type not in HASHES:
        return True        # not covered, or a hash we don't know: nothing to compare
    at = hash_off - slot * hash_size
    want = cd[at:at + hash_size]
    if len(want) != hash_size or not any(want):
        return True
    return hashlib.new(HASHES[hash_type][0], blob).digest()[:hash_size] == want


def _check_pages(sig: Signature, data: bytes) -> None:
    hash_off, _special, n_code, limit, hash_size, hash_type, shift = sig.hashing
    cd = sig.cd
    if hash_type not in HASHES or hash_size != HASHES[hash_type][1]:
        sig.problem = f"it uses a hash ZScan does not know ({hash_type})"
        return
    if limit > len(data) or hash_off + n_code * hash_size > len(cd) or not 0 <= shift < 32:
        sig.problem = "the signature describes more code than the file holds"
        return
    page = 1 << shift if shift else max(limit, 1)
    algo = HASHES[hash_type][0]
    view = memoryview(data)
    sig.pages = n_code
    for i in range(n_code):
        start = i * page
        want = cd[hash_off + i * hash_size:hash_off + (i + 1) * hash_size]
        if hashlib.new(algo, view[start:min(start + page, limit)]).digest()[:hash_size] != want:
            sig.bad_pages += 1
    sig.uncovered = max(0, sig.offset - limit)


_CN = re.compile(rb"\x06\x03\x55\x04\x03[\x0c\x13\x14\x16]([\x01-\x7f])")


def _signer(cms: bytes) -> str:
    """The name on the signing certificate (the one that is not a certification authority)."""
    names = []
    for m in _CN.finditer(cms):
        n = m.group(1)[0]
        names.append(cms[m.end():m.end() + n].decode("utf-8", "replace"))
    leaf = [n for n in names if "Certification Authority" not in n and "Root CA" not in n
            and "Timestamp" not in n and "Time Stamp" not in n]
    return leaf[0] if leaf else ""


# ---------------------------------------------------------------- warning signs

def _odd_folder(path: str) -> str:
    """Why a library path or search path is a risky place to load code from, or ""."""
    if path.startswith("@"):
        return ""          # relative to the program or its search paths
    if _TEMP_DIR.match(path):
        return "a temporary or shared folder"
    if _HOME.match(path):
        return ""          # a developer's own build (pyenv and the like keep tools in hidden folders)
    if _HIDDEN.search(path):
        return "a hidden folder"
    return ""


def describe(sig: Signature | None) -> str:
    if sig is None:
        return "not signed"
    if sig.problem:
        return f"signature could not be checked ({sig.problem})"
    if sig.has_certificate:
        who = sig.signer or (f"team {sig.team}" if sig.team else "a certificate")
        text = f"signed by {who} (certificate not checked)"
    else:
        text = "ad-hoc signed by the linker (no developer identity)" if sig.flags & CS_LINKER_SIGNED \
            else "ad-hoc signed (no developer identity)"
    if sig.flags & CS_RUNTIME:
        text += ", hardened runtime"
    notable = [v for k, v in NOTABLE_ENTITLEMENTS.items() if (sig.entitlements or {}).get(k) is True]
    if notable:
        text += "; " + ", ".join(notable[:4])
    return text


def slice_findings(m: MachO, data: bytes) -> list[Finding]:
    out: list[Finding] = []
    if m.damaged:
        out.append(Finding("macho", "Damaged Mach-O header", 2, m.damaged))
    sig = m.signature

    # ---- changed after it was built or signed
    if sig is not None and not sig.problem:
        if sig.bad_pages and not m.encrypted:
            out.append(Finding("macho", "Changed after it was signed", 3,
                               f"{sig.bad_pages} of {sig.pages} code pages no longer match the signature "
                               "(patched, cracked or infected?)", group=TAMPERED))
        if sig.entitlements_changed:
            out.append(Finding("macho", "Entitlements changed after signing", 3,
                               "the permissions the program claims are not the ones it was signed with",
                               group=TAMPERED))
        if sig.uncovered > 4096:
            out.append(Finding("macho", "Part of the program is not covered by its signature", 2,
                               f"{sig.uncovered} bytes before the signature", group=TAMPERED))
    elif sig is not None and not sig.problem.startswith("it uses a hash"):
        out.append(Finding("macho", "Code signature is damaged", 2, sig.problem, group=TAMPERED))
    if m.signature_at >= 0:
        added = [path for cmd, path, pos in m.dylibs if pos > m.signature_at]
        if added:
            out.append(Finding("macho", "Library added after the program was signed", 3,
                               f"loads {added[0]}; tools that turn apps into cracked or trojanised copies "
                               "add libraries this way", group=TAMPERED))

    # ---- where code comes from
    for cmd, path, _pos in m.dylibs:
        why = _odd_folder(path)
        if why:
            out.append(Finding("macho", f"Loads a library from {why}", 3, path))
            break
    # A search path there is weaker: build tools leave their temporary folders in it by mistake
    # (seen in a widely used Python package). It still lets a planted library be loaded.
    for path in m.rpaths + [p for env in m.dyld_env for p in env.partition("=")[2].split(":")]:
        why = _odd_folder(path)
        if why:
            out.append(Finding("macho", f"Looks for libraries in {why}", 2, path))
            break
    if m.loader and m.loader not in LOADERS:
        out.append(Finding("macho", "Uses an unusual program loader", 3, m.loader))
    if m.filetype == MH_EXECUTE and not m.loader:
        out.append(Finding("macho", "Program does without the system's loader", 2,
                           "hand-made or packed: ordinary Mac programs are loaded by dyld", group=PACKING))

    # ---- memory and code
    rwx = [s.name or "(unnamed)" for s in m.segments if s.initprot & VM_PROT_WRITE and s.initprot & VM_PROT_EXECUTE]
    if rwx:
        out.append(Finding("macho", "Memory segment is writable and executable", 3,
                           f"{', '.join(rwx[:3])}; normal programs keep code read-only", group=PACKING))
    if m.flags & MH_ALLOW_STACK_EXECUTION:
        out.append(Finding("macho", "Program asks for an executable stack", 2,
                           "no compiler does this by default"))
    code = [s for s in m.segments if s.initprot & VM_PROT_EXECUTE]
    if m.entry is not None and code:
        kind, where = m.entry
        if kind == "main":
            inside = any(s.fileoff <= where < s.fileoff + s.filesize for s in code)
        else:
            inside = any(s.vmaddr <= where < s.vmaddr + s.vmsize for s in code)
        if not inside:
            out.append(Finding("macho", "Entry point is outside the code", 3, f"entry {where:#x}"))
    # ARM code is denser than x86 code: media and crypto libraries full of vector code reach 7.2
    # there. Packed or encrypted code is close to 8 either way.
    limit = 7.5 if m.arch.startswith("arm") else 7.2
    part = SectionEntropy(data)
    for seg in code:
        for name, offset, size, flags in seg.sections:
            # Only machine code: __TEXT also holds strings and constant data, often compressed.
            if flags & S_ATTR_INSTRUCTIONS and size > 1024 and offset + size <= len(data) and not m.encrypted:
                ent = part(offset, min(size, ENTROPY_SAMPLE))
                if ent > limit:
                    out.append(Finding("macho", f"High-entropy code section '{name}'", 3,
                                       f"entropy {ent:.2f} (packed or encrypted code?)", group=PACKING))
    out = limited(out) + part.findings("macho")

    # ---- entitlements
    if sig is not None and sig.entitlements and (sig.adhoc or sig.team or not sig.has_certificate):
        claimed = sorted(k for k, v in sig.entitlements.items() if v and k.startswith(APPLE_ONLY))
        if claimed:
            out.append(Finding("macho", "Claims permissions only Apple's own programs get", 3,
                               ", ".join(claimed[:3]) + "; they only work with the Mac's security protections "
                               "turned off"))

    # ---- imported functions
    out += _import_findings(m)
    return out


def _import_findings(m: MachO) -> list[Finding]:
    out, imp = [], m.imports
    debugger = bool(m.signature and (m.signature.entitlements or {}).get("com.apple.security.cs.debugger"))
    inject = sorted(imp & {"mach_vm_write", "vm_write", "thread_create_running", "thread_set_state",
                           "mach_vm_allocate", "mach_vm_protect"})
    if "task_for_pid" in imp and inject:
        sev = 3 if len(inject) >= 2 and not debugger else 2
        detail = ", ".join(["task_for_pid"] + inject) + ("; it says it is a debugger" if debugger else "")
        out.append(Finding("macho", "Imports suggest process injection", sev, detail, group=INJECTION))
    memory = sorted(imp & {"NSCreateObjectFileImageFromMemory", "NSLinkModule"})
    if memory:
        out.append(Finding("macho", "Imports functions that run program code straight from memory",
                           3 if len(memory) == 2 else 2, ", ".join(memory)))
    if "AuthorizationExecuteWithPrivileges" in imp:
        out.append(Finding("macho", "Runs programs as root after asking for a password", 2,
                           "AuthorizationExecuteWithPrivileges, an old method Apple deprecated"))
    if not m.is_go:
        # Go's runtime imports these for every program that uses the network and starts others.
        # So do big tools (cmake, Node.js); a reverse shell is a small program.
        if {"socket", "connect", "dup2"} <= imp and imp & {"execve", "execv", "execvp", "execl", "execlp",
                                                            "system", "popen", "posix_spawn"} and len(imp) <= 60:
            out.append(Finding("macho", "Imports suggest reverse-shell behavior", 2, "socket + connect + dup2 + exec"))
        if "ptrace" in imp:
            out.append(Finding("macho", "Imports ptrace", 2, "on a Mac, mostly to keep debuggers away"))
    return out


def findings(data: bytes) -> tuple[list[Finding], list[str]]:
    """Warning signs for a Mach-O file (thin or universal) and what could not be checked."""
    parts, odd = slices(data)
    if not parts:
        return [Finding("macho", "Damaged Mach-O header", 2, odd or "no readable part")], []
    out, notes, summary, kinds = [], [], [], set()
    if odd:
        out.append(Finding("macho", "Damaged universal binary header", 2, odd))
    seen = set()
    for offset, size in parts:
        piece = data[offset:offset + size]
        m = parse(piece)
        if m is None and offset == 0:
            return [Finding("macho", "Damaged Mach-O header", 2, "the header is cut off")], []
        if m is None:
            out.append(Finding("macho", "Part of the universal binary is not a Mac program", 2,
                               f"at offset {offset}"))
            continue
        if m.filetype not in KINDS:
            continue       # object files, debug symbols, core dumps: nothing useful to say
        platform = m.platform if m.platform not in ("", "macOS") else "Mac"
        kinds.add(f"{platform} {KINDS[m.filetype]}")
        summary.append((m.arch, describe(m.signature)))
        if m.encrypted:
            notes.append(f"{m.arch}: the code is encrypted (App Store protection) and could not be checked")
        for f in slice_findings(m, piece):
            if (f.title, f.detail) not in seen:
                seen.add((f.title, f.detail))
                out.append(f)
    if not summary:
        return out, notes
    arches = ", ".join(a for a, _ in summary)
    states = {s for _, s in summary}
    detail = states.pop() if len(states) == 1 else "; ".join(f"{a}: {s}" for a, s in summary)
    out.insert(0, Finding("macho", f"{' / '.join(sorted(kinds))} ({arches})", 1, detail))
    return out, notes
