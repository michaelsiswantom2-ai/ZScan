"""Harmless test-sample generators. Nothing here is real malware.

Samples are built at test time so the repo itself never contains files that
trip other antivirus products.
"""
import base64
import hashlib
import io
import os
import re
import struct
import tarfile
import uuid
import zipfile
import zlib

# EICAR assembled from two halves so this source file is not itself flagged.
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def build_pe(sections, entry_rva=0x1000, timestamp=0x5F000000, imports=None, overlay=b"",
             certificate=None, subsystem=2, exports=None, dll=False, bits=32):
    """Build a tiny, non-runnable PE32 (with bits=64: PE32+) image for parser tests.

    sections:    list of (name: bytes, data: bytes, characteristics: int)
    imports:     {"KERNEL32.dll": ["FunctionName", 17, ...]}, added as an .idata section
    overlay:     bytes appended after the last section
    certificate: bytes for a certificate table (where an Authenticode signature lives) at the
                 very end; only its place in the file is real, not the signature
    subsystem:   2 for a Windows program, 1 (native) for a driver
    exports:     ["FunctionName", ...], added as an .edata section, all pointing at entry_rva
    dll:         mark the image as a DLL
    """
    file_align, sect_align = 0x200, 0x1000
    import_dir = (0, 0)
    if imports:
        idata_va = sect_align * (len(sections) + 1)
        idata = _idata(imports, idata_va, bits // 8)
        sections = list(sections) + [(b".idata", idata, 0xC0000040)]
        import_dir = (idata_va, len(idata))
    export_dir = (0, 0)
    if exports:
        edata_va = sect_align * (len(sections) + 1)
        edata = _edata(exports, edata_va, entry_rva)
        sections = list(sections) + [(b".edata", edata, 0x40000040)]
        export_dir = (edata_va, len(edata))
    n = len(sections)
    opt_size = 224 if bits == 32 else 240
    headers_size = 0x40 + 4 + 20 + opt_size + 40 * n
    headers_size = (headers_size + file_align - 1) // file_align * file_align

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    file_hdr = struct.pack("<HHIIIHH", 0x14C if bits == 32 else 0x8664, n, timestamp, 0, 0, opt_size,
                           0x0102 | (0x2000 if dll else 0))

    sect_hdrs, raw = b"", b""
    va, ptr = sect_align, headers_size
    for name, data, chars in sections:
        raw_size = (len(data) + file_align - 1) // file_align * file_align
        sect_hdrs += struct.pack("<8sIIIIIIHHI", name, max(len(data), 1), va, raw_size,
                                 ptr if raw_size else 0, 0, 0, 0, 0, chars)
        raw += data.ljust(raw_size, b"\x00")
        ptr += raw_size
        va += sect_align
    size_of_image = va

    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII" if bits == 32 else "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
                      0x10B if bits == 32 else 0x20B, 14, 0, 0, 0, 0, entry_rva, 0x1000,
                      *((0, 0x400000) if bits == 32 else (0x140000000,)),
                      sect_align, file_align, 6, 0, 0, 0, 6, 0, 0,
                      size_of_image, headers_size, 0, subsystem, 0,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 0, *export_dir)     # data directory 0: the export table
    struct.pack_into("<II", dirs, 8, *import_dir)     # data directory 1: the import table
    opt += bytes(dirs)

    hdr = bytes(dos) + b"PE\x00\x00" + file_hdr + opt + sect_hdrs
    image = bytearray(hdr.ljust(headers_size, b"\x00") + raw + overlay)
    if certificate is not None:
        image += b"\x00" * (-len(image) % 8)          # the table starts on an 8-byte boundary
        offset = len(image)
        entry = struct.pack("<IHH", 8 + len(certificate), 0x0200, 0x0002) + certificate   # WIN_CERTIFICATE
        image += entry + b"\x00" * (-len(entry) % 8)
        struct.pack_into("<II", image, 0x40 + 4 + 20 + opt_size - 128 + 4 * 8, offset, len(image) - offset)
    return bytes(image)


def _edata(names: list, va: int, target: int) -> bytes:
    """An export directory at RVA `va`: every name exported, all pointing at `target`."""
    names = sorted(names)
    n = len(names)
    funcs_at, names_at, ords_at = 40, 40 + 4 * n, 40 + 8 * n
    strings_at = ords_at + 2 * n
    strings, name_rvas = bytearray(b"addin.dll\0"), []
    for nm in names:
        name_rvas.append(va + strings_at + len(strings))
        strings += nm.encode() + b"\0"
    head = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, va + strings_at, 1, n, n,
                       va + funcs_at, va + names_at, va + ords_at)
    return (head + struct.pack(f"<{n}I", *([target] * n)) + struct.pack(f"<{n}I", *name_rvas)
            + struct.pack(f"<{n}H", *range(n)) + bytes(strings))


def _idata(imports: dict, va: int, wide: int = 4) -> bytes:
    """An import directory laid out at RVA `va`: descriptors, then the lookup and address
    tables (identical), then the hint/name entries and DLL names they point at. A number
    stands for a function that is imported by its ordinal; `wide` is the bytes per entry."""
    dlls = list(imports.items())
    desc_size = 20 * (len(dlls) + 1)
    thunks_size = sum(wide * (len(funcs) + 1) for _, funcs in dlls)
    names_at = desc_size + 2 * thunks_size
    names = bytearray()
    func_rvas, dll_rvas = [], []
    for _, funcs in dlls:
        rvas = []
        for f in funcs:
            if isinstance(f, int):
                rvas.append(1 << (8 * wide - 1) | f)
                continue
            rvas.append(va + names_at + len(names))
            entry = b"\0\0" + f.encode() + b"\0"
            names += entry + (b"\0" if len(entry) % 2 else b"")
        func_rvas.append(rvas)
    for dll, _ in dlls:
        dll_rvas.append(va + names_at + len(names))
        names += dll.encode() + b"\0"
    desc, thunks, off = bytearray(), bytearray(), 0
    for rvas, dll_rva in zip(func_rvas, dll_rvas):
        desc += struct.pack("<IIIII", va + desc_size + off, 0, 0, dll_rva, va + desc_size + thunks_size + off)
        arr = b"".join(r.to_bytes(wide, "little") for r in (*rvas, 0))
        thunks += arr
        off += len(arr)
    desc += bytes(20)
    return bytes(desc + thunks + thunks + names)


CODE_RX = 0x60000020   # code | execute | read
CODE_RWX = 0xE0000020  # code | execute | read | write
DATA_RW = 0xC0000040


def benign_pe():
    return build_pe([(b".text", b"\x90" * 300 + b"\xc3", CODE_RX),
                     (b".data", b"hello world\x00" * 10, DATA_RW)])


def packed_like_pe():
    """Looks like a UPX-packed binary: UPX0/UPX1 names, RWX, random payload, EP in last section."""
    payload = os.urandom(16 * 1024)
    return build_pe([(b"UPX0", b"", CODE_RWX),
                     (b"UPX1", b"UPX!" + payload, CODE_RWX)],
                    entry_rva=0x2000, timestamp=0)


def make_zip(files, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def build_elf(*, bits=64, big=False, load_flags=5, entry=None, text=None, imports=(),
              with_sections=True, shoff_delta=0, etype=2, extra=()):
    """Tiny, non-runnable ELF image for parser tests.

    One PT_LOAD segment covers the whole file at 0x400000 with `load_flags`
    (R=4, W=2, X=1, so 5 is the normal read+execute). Sections: null, .text,
    optionally .dynsym/.dynstr holding `imports` as undefined symbols, then
    `extra` sections given as (name, type, flags, data), and .shstrtab.
    """
    e = ">" if big else "<"
    eh, ph, sh, sym = (64, 56, 64, 24) if bits == 64 else (52, 32, 40, 16)
    base = 0x400000
    text = b"\x90" * 64 + b"\xc3" if text is None else text
    blob = bytearray()
    start = eh + ph

    def add(b):
        off = start + len(blob)
        blob.extend(b)
        return off

    # section table entries: (name, type, flags, offset, size, link, entsize)
    secs = [(b"", 0, 0, 0, 0, 0, 0)]
    secs.append((b".text", 1, 6, add(text), len(text), 0, 0))
    if imports:
        dynstr, offs = b"\0", []
        for name in imports:
            offs.append(len(dynstr))
            dynstr += name.encode() + b"\0"
        syms = bytes(sym)
        for o in offs:  # undefined global functions
            syms += (struct.pack(e + "IBBHQQ", o, 0x12, 0, 0, 0, 0) if bits == 64
                     else struct.pack(e + "IIIBBH", o, 0, 0, 0x12, 0, 0))
        dynstr_index = len(secs) + 1
        secs.append((b".dynsym", 11, 2, add(syms), len(syms), dynstr_index, sym))
        secs.append((b".dynstr", 3, 2, add(dynstr), len(dynstr), 0, 0))
    for name, typ, flags, data in extra:
        secs.append((name, typ, flags, add(data), len(data), 0, 0))
    shstr = b"\0" + b"".join(s[0] + b"\0" for s in secs[1:]) + b".shstrtab\0"
    shstr_off = add(shstr)
    secs.append((b".shstrtab", 3, 0, shstr_off, len(shstr), 0, 0))

    shoff = (start + len(blob) + 7) // 8 * 8
    total = shoff + sh * len(secs) if with_sections else start + len(blob)
    entry = base + start if entry is None else entry

    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 2 if big else 1, 1, 0]) + bytes(8)
    if bits == 64:
        header = struct.pack(e + "HHIQQQIHHHHHH", etype, 62, 1, entry, eh, shoff if with_sections else 0,
                             0, eh, ph, 1, sh, len(secs) if with_sections else 0,
                             len(secs) - 1 if with_sections else 0)
        phdr = struct.pack(e + "IIQQQQQQ", 1, load_flags, 0, base, base, total, total, 0x1000)
    else:
        header = struct.pack(e + "HHIIIIIHHHHHH", etype, 3, 1, entry, eh, shoff if with_sections else 0,
                             0, eh, ph, 1, sh, len(secs) if with_sections else 0,
                             len(secs) - 1 if with_sections else 0)
        phdr = struct.pack(e + "IIIIIIII", 1, 0, base, base, total, total, load_flags, 0x1000)
    out = bytearray(ident + header + phdr + bytes(blob))
    if with_sections:
        out = out.ljust(shoff, b"\0")
        name_pos = 1
        for name, typ, flags, off, size, link, entsize in secs:
            n_off = name_pos if name else 0
            if name:
                name_pos += len(name) + 1
            if bits == 64:
                out += struct.pack(e + "IIQQQQIIQQ", n_off, typ, flags, base + off, off, size, link, 0, 8, entsize)
            else:
                out += struct.pack(e + "IIIIIIIIII", n_off, typ, flags, base + off, off, size, link, 0, 8, entsize)
        if shoff_delta:   # point the section table somewhere past the end of the file
            e_shoff = 40 if bits == 64 else 32
            fmt = e + ("Q" if bits == 64 else "I")
            struct.pack_into(fmt, out, e_shoff, len(out) + shoff_delta)
    return bytes(out)


def make_tar(files, links=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            t.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _vint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _rar5_block(kind: int, fields: bytes, data: bytes = b"", flags: int = 0) -> bytes:
    if data:
        flags |= 0x0002                                     # a data area follows the header
    body = _vint(kind) + _vint(flags) + (_vint(len(data)) if data else b"") + fields
    head = _vint(len(body)) + body
    return struct.pack("<I", zlib.crc32(head)) + head + data


def build_rar5(files, solid=False, split_after=()):
    """A RAR 5 archive with stored (uncompressed) members, built by hand from RARLAB's format
    description. Names are taken as given, so traversal tricks can be built too."""
    out = b"Rar!\x1a\x07\x01\x00" + _rar5_block(1, _vint(0x0004 if solid else 0))
    for name, data in files.items():
        raw = name.encode("utf-8")
        fields = (_vint(0x0004) + _vint(len(data)) + _vint(0x20) + struct.pack("<I", zlib.crc32(data))
                  + _vint(0) + _vint(0) + _vint(len(raw)) + raw)   # stored; Windows host
        out += _rar5_block(2, fields, data, flags=0x0010 if name in split_after else 0)
    return out + _rar5_block(5, _vint(0))


def zstd_frame(data: bytes) -> bytes:
    """A Zstandard frame of raw (uncompressed) blocks, built by hand from RFC 8878."""
    out = b"\x28\xb5\x2f\xfd" + b"\xe0" + struct.pack("<Q", len(data))   # single segment, 8-byte size
    chunks = [data[i:i + 128 * 1024] for i in range(0, len(data), 128 * 1024)] or [b""]
    for n, chunk in enumerate(chunks):
        header = (len(chunk) << 3) | (1 if n == len(chunks) - 1 else 0)  # block type 0: raw
        out += header.to_bytes(3, "little") + chunk
    return out


def build_pyz(modules: dict, as_dict: bool = True) -> bytes:
    """A PyInstaller PYZ archive: zlib-compressed module bodies and a marshalled table of contents."""
    import marshal
    body, toc = b"", []
    for name, data in modules.items():
        blob = zlib.compress(data)
        toc.append((name, (0, 12 + len(body), len(blob))))
        body += blob
    toc_bytes = marshal.dumps(dict(toc) if as_dict else toc)
    return b"PYZ\0" + b"\xcb\r\r\n" + struct.pack("!i", 12 + len(body)) + body + toc_bytes


def build_pyinstaller(entries, stub: bytes | None = None, lib_name: bool = True) -> bytes:
    """A PyInstaller-style program: a stub (a harmless PE by default) followed by a CArchive.
    entries: (name, typecode, data, compressed) tuples."""
    stub = benign_pe() if stub is None else stub
    body, toc = b"", b""
    for name, code, data, compressed in entries:
        blob = zlib.compress(data) if compressed else data
        raw = name.encode() + b"\0"
        raw += b"\0" * (-(18 + len(raw)) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(raw), len(body), len(blob), len(data), int(compressed),
                           code.encode()) + raw
        body += blob
    cookie_fmt = "!8sIIII64s" if lib_name else "!8sIIII"
    total = len(body) + len(toc) + struct.calcsize(cookie_fmt)
    fields = [b"MEI\014\013\012\013\016", total, len(body), len(toc), 312]
    if lib_name:
        fields.append(b"libpython3.12.so.1.0")
    return stub + body + toc + struct.pack(cookie_fmt, *fields)


# ---------------------------------------------------------------- Office documents

def ovba_compress(data: bytes) -> bytes:
    """MS-OVBA compressed container using literal tokens only. Chunks hold 3640 bytes, the most
    that fit a chunk as literals (Office itself fills chunks to 4096 using copy tokens)."""
    out = bytearray(b"\x01")
    for c in range(0, max(len(data), 1), 3640):
        chunk = data[c:c + 3640]
        body = bytearray()
        for i in range(0, len(chunk), 8):
            body.append(0)
            body += chunk[i:i + 8]
        out += struct.pack("<H", 0xB000 | (len(body) + 2 - 3)) + body
    return bytes(out)


class Storage(dict):
    """A storage for build_cfb that names the class of object it holds."""

    def __init__(self, items=(), clsid: bytes = b"\0" * 16):
        super().__init__(items)
        self.clsid = clsid


def build_cfb(tree: dict, root_clsid: bytes = b"\0" * 16, sector: int = 512) -> bytes:
    """An OLE compound file. tree maps names to bytes (streams) or dicts (storages; a Storage gives its class id).
    Streams under 4096 bytes go in the mini stream (64-byte sectors), as in real files. The entries of a storage form
    a list, not a balanced tree: each one points to the next. sector: 512 (version 3) or 4096 (version 4)."""
    MINI, CUTOFF, PER = 64, 4096, sector // 4
    END, FREE, FATSECT, DIFSECT, NONE = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFC, 0xFFFFFFFF
    entries = []        # [name, type, data, children, class id]

    def add(name, value):
        idx = len(entries)
        if isinstance(value, dict):
            entries.append([name, 1, None, [], getattr(value, "clsid", b"\0" * 16)])
            for k in sorted(value, key=lambda n: (len(n), n.upper())):
                entries[idx][3].append(add(k, value[k]))
        else:
            entries.append([name, 2, value, [], b"\0" * 16])
        return idx
    entries.append(["Root Entry", 5, None, [], root_clsid])
    for k in sorted(tree, key=lambda n: (len(n), n.upper())):
        entries[0][3].append(add(k, tree[k]))
    sectors, fat, starts = [], [], {}

    def chain(data: bytes) -> int:
        data += b"\0" * (-len(data) % sector)
        first = len(sectors)
        n = len(data) // sector
        for j in range(n):
            sectors.append(data[j * sector:(j + 1) * sector])
            fat.append(first + j + 1 if j < n - 1 else END)
        return first
    for i, e in enumerate(entries):
        if e[1] == 2 and len(e[2]) >= CUTOFF:
            starts[i] = chain(e[2])
    mini, mini_fat = [], []
    for i, e in enumerate(entries):
        if e[1] == 2 and 0 < len(e[2]) < CUTOFF:
            data = e[2] + b"\0" * (-len(e[2]) % MINI)
            first = len(mini_fat)
            n = len(data) // MINI
            mini.append(data)
            mini_fat += [first + j + 1 if j < n - 1 else END for j in range(n)]
            starts[i] = first
    mini = b"".join(mini)
    if mini:
        starts[0] = chain(mini)
        mini_fat += [FREE] * (-len(mini_fat) % PER)
        mini_fat_start = chain(struct.pack(f"<{len(mini_fat)}I", *mini_fat))
    dirs, after = [], {}
    for e in entries:
        after.update(zip(e[3], e[3][1:]))
    for i, (name, typ, data, kids, clsid) in enumerate(entries):
        raw = (name.encode("utf-16-le") + b"\0\0").ljust(64, b"\0")
        size = len(mini) if i == 0 else len(data) if data else 0
        dirs.append(raw + struct.pack("<HBBIII", len(name.encode("utf-16-le")) + 2, typ, 1, NONE, after.get(i, NONE),
                                      kids[0] if kids else NONE)
                    + clsid + b"\0" * 4 + b"\0" * 16 + struct.pack("<IQ", starts.get(i, END), size))
    first = len(sectors)
    dir_start = chain(b"".join(dirs))
    ndir = len(sectors) - first if sector == 4096 else 0
    nfat = ndif = 0
    while len(sectors) + nfat + ndif > nfat * PER:
        nfat += 1
        ndif = max(0, -(-(nfat - 109) // (PER - 1)))
    fat_start, dif_start = len(sectors), len(sectors) + nfat
    fat += [FATSECT] * nfat + [DIFSECT] * ndif
    fat += [FREE] * (nfat * PER - len(fat))
    for j in range(nfat):
        sectors.append(struct.pack(f"<{PER}I", *fat[j * PER:(j + 1) * PER]))
    difat = [fat_start + j for j in range(nfat)] + [FREE] * (109 + ndif * (PER - 1) - nfat)
    for j in range(ndif):
        part = difat[109 + j * (PER - 1):109 + (j + 1) * (PER - 1)]
        sectors.append(struct.pack(f"<{PER}I", *part, dif_start + j + 1 if j < ndif - 1 else END))
    mini_fields = (mini_fat_start, len(mini_fat) // PER) if mini else (END, 0)
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16
              + struct.pack("<HHHHH", 0x3E, 4 if sector == 4096 else 3, 0xFFFE, sector.bit_length() - 1, 6)
              + b"\0" * 6 + struct.pack("<IIIIIIIII", ndir, nfat, dir_start, 0, CUTOFF, *mini_fields, dif_start if ndif else END, ndif)
              + struct.pack("<109I", *difat[:109]))
    return header.ljust(sector, b"\0") + b"".join(sectors)


def _dir_record(rid: int, body: bytes) -> bytes:
    return struct.pack("<HI", rid, len(body)) + body


def build_vba_project(modules: dict, with_dir: bool = True) -> dict:
    """The storages and streams of a VBA project: {"VBA": {"dir": ..., name: ...}}.
    Each module stream starts with 4096 bytes of stand-in p-code, as real ones carry compiled code."""
    vba, dir_body = {}, b""
    for name, source in modules.items():
        pcode = b"\xcc" * 4096
        vba[name] = pcode + ovba_compress(source)
        dir_body += (_dir_record(0x0019, name.encode()) + _dir_record(0x001A, name.encode())
                     + _dir_record(0x0032, name.encode("utf-16-le")) + _dir_record(0x0031, struct.pack("<I", 4096))
                     + _dir_record(0x002B, b""))
    if with_dir:
        project = (_dir_record(0x0001, struct.pack("<I", 1)) + struct.pack("<HIIH", 0x0009, 4, 0x5E, 0x10)
                   + _dir_record(0x000F, struct.pack("<H", len(modules))))
        plain = project + dir_body + _dir_record(0x0010, b"")
        plain += b"\0" * max(0, 4200 - len(plain))      # padding after the end record, so >= 4096
        vba["dir"] = ovba_compress(plain)
    return {"VBA": vba}


def vba_source(body: str, name: str = "Module1") -> bytes:
    return (f'Attribute VB_Name = "{name}"\r\n' + body).encode()


def build_doc_with_macros(modules: dict, with_dir: bool = True) -> bytes:
    """A Word 97-style file: a WordDocument stream and the project under Macros/VBA."""
    return build_cfb({"WordDocument": b"\xec\xa5" + b"\0" * 4094, "Macros": build_vba_project(modules, with_dir)})


def content_types(parts: dict, extensions: dict | None = None) -> bytes:
    """A [Content_Types].xml: the content types of parts, by name, and of the others, by extension."""
    extensions = {"rels": "application/vnd.openxmlformats-package.relationships+xml", "xml": "application/xml",
                  **(extensions or {})}
    return ('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            + "".join(f'<Default Extension="{e}" ContentType="{t}"/>' for e, t in extensions.items())
            + "".join(f'<Override PartName="/{n}" ContentType="{t}"/>' for n, t in parts.items()) + "</Types>").encode()


def build_ooxml(parts: dict, types: dict | None = None) -> bytes:
    """A .docx-shaped zip. parts maps part names to bytes, types to their content types; [Content_Types].xml
    is added."""
    return make_zip({"[Content_Types].xml": content_types(types or {}), **parts})


def rels(*targets) -> bytes:
    """A .rels part with (type, target, external) relationships."""
    out = b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    for i, (typ, target, external) in enumerate(targets):
        mode = b' TargetMode="External"' if external else b""
        out += (b'<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                b'relationships/%s" Target="%s"%s/>' % (i + 1, typ.encode(), target.encode(), mode))
    return out + b"</Relationships>"


def build_lnk(target: str = "", args: str = "", icon: str = "", show: int = 1, idlist_target: str = "",
              unicode: bool = True) -> bytes:
    """A Windows shortcut ([MS-SHLLINK]) pointing at `target` (via LinkInfo) or at `idlist_target`
    (named inside the ID list only, as shortcuts made by Explorer often are)."""
    flags = 0x80 if unicode else 0
    body = b""
    if idlist_target:
        flags |= 0x01
        item = b"\x32\x00" + b"\0" * 12 + idlist_target.encode() + b"\0"
        idlist = struct.pack("<H", len(item) + 2) + item + b"\0\0"
        body += struct.pack("<H", len(idlist)) + idlist
    if target:
        flags |= 0x02
        volume = struct.pack("<IIII", 0x10, 3, 0x1234, 0x10)          # size, drive type, serial, label off
        base = target.encode("latin-1") + b"\0"
        hdr_size = 0x1C
        vol_off = hdr_size
        base_off = vol_off + len(volume) + 1
        suffix_off = base_off + len(base)
        size = suffix_off + 1
        body += struct.pack("<IIIIIII", size, hdr_size, 1, vol_off, base_off, 0, suffix_off)
        body += volume + b"\0" + base + b"\0"
    for flag, text in ((0x20, args), (0x40, icon)):
        if text:
            flags |= flag
            body += struct.pack("<H", len(text)) + (text.encode("utf-16-le") if unicode else text.encode("latin-1"))
    header = (b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"
              + struct.pack("<II", flags, 0x20) + b"\0" * 24 + struct.pack("<III", 0, 0, show) + b"\0" * 12)
    assert len(header) == 0x4C
    return header + body + b"\0\0\0\0"


def build_iso(files: dict, udf: bool = False) -> bytes:
    """An ISO 9660 image (Joliet names) built with pycdlib, which the test extras install."""
    import pycdlib
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, udf="2.60" if udf else None, interchange_level=3)
    for i, (name, data) in enumerate(files.items()):
        iso.add_fp(io.BytesIO(data), len(data), f"/F{i};1", joliet_path="/" + name,
                   udf_path="/" + name if udf else None)
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    return out.getvalue()


def build_onenote(files) -> bytes:
    """A OneNote section file reduced to what matters here: its header GUID and FileDataStoreObjects
    ([MS-ONESTORE] 2.6.13) holding `files`, padded to 8 bytes as OneNote does."""
    import uuid
    magic = uuid.UUID("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3").bytes_le
    start = uuid.UUID("BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC").bytes_le
    end = uuid.UUID("71FBA722-0F79-4A0B-BB13-899256426B24").bytes_le
    out = magic + b"\0" * 1008
    for data in files:
        out += start + struct.pack("<QIQ", len(data), 0, 0) + data + b"\0" * (-len(data) % 8) + end
    return out + b"\0" * 64


def _nsis_str(s: str, wide: bool) -> bytes:
    """An NSIS 3 string: $INSTDIR, $OUTDIR and $TEMP become variable codes, as makensis writes them."""
    import re as _re
    out = b""
    for part in _re.split(r"(\$INSTDIR|\$OUTDIR|\$TEMP)", s):
        if part in ("$INSTDIR", "$OUTDIR", "$TEMP"):
            n = {"$INSTDIR": 21, "$OUTDIR": 22, "$TEMP": 25}[part]
            lo, hi = (n & 0x7F) | 0x80, (n >> 7) | 0x80
            out += struct.pack("<HBB", 3, lo, hi) if wide else bytes([3, lo, hi])
        elif part:
            out += part.encode("utf-16-le" if wide else "latin-1")
    return out + (b"\0\0" if wide else b"\0")


def build_nsis(files, method="zlib", solid=False, wide=False, extra_blocks=()) -> bytes:
    """An NSIS installer's data block (first header onwards), as makensis lays it out, holding
    the given {outdir: {name: data}} files plus unnamed `extra_blocks`. Put it after a program."""
    import lzma as _lzma
    strings = [b"\0\0" if wide else b"\0"]
    pos = len(strings[0])

    def add(s):
        nonlocal pos
        enc = _nsis_str(s, wide)
        at = pos // 2 if wide else pos
        strings.append(enc)
        pos += len(enc)
        return at
    blocks, entries = [], []
    off = 0
    for outdir, members in files.items():
        entries.append((11, add(outdir), 1, 0, 0, 0, 0))
        for name, data in members.items():
            entries.append((20, 0, add(name), off, 0, 0, 0))
            blocks.append(data)
            off += 4 + len(data)        # solid offsets; non-solid ones are set below
    blocks += list(extra_blocks)
    table = b"".join(strings)
    ent = b"".join(struct.pack("<7i", *e) for e in entries)
    hdr_fixed = 4 + 8 * 8
    sections = [(0, 0), (0, 0), (hdr_fixed, len(entries)), (hdr_fixed + len(ent), 0)] + [(0, 0)] * 4
    header = struct.pack("<I", 0) + b"".join(struct.pack("<II", *s) for s in sections) + ent + table

    def pack(raw):
        if method == "lzma":
            dict_size = 1 << 16
            body = _lzma.compress(raw, format=_lzma.FORMAT_RAW, filters=[
                {"id": _lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}])
            return b"\x5d" + struct.pack("<I", dict_size) + body
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return c.compress(raw) + c.flush()
    if solid:
        stream = struct.pack("<I", len(header)) + header
        stream += b"".join(struct.pack("<I", len(b)) + b for b in blocks)
        body = pack(stream)
    else:
        body = b""
        offsets = []
        rest = b""
        for b in blocks:
            offsets.append(len(rest))
            c = pack(b)
            rest += struct.pack("<I", len(c) | 0x80000000) + c
        # the script's offsets point into the data that follows the header block
        k = 0
        new = []
        for e in entries:
            if e[0] == 20:
                e = e[:3] + (offsets[k],) + e[4:]
                k += 1
            new.append(e)
        ent = b"".join(struct.pack("<7i", *e) for e in new)
        header = struct.pack("<I", 0) + b"".join(struct.pack("<II", *s) for s in sections) + ent + table
        h = pack(header)
        body = struct.pack("<I", len(h) | 0x80000000) + h + rest
    first = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", len(header), 28 + len(body))
    return first + body


def build_cab(files: dict, reserve: bytes = b"") -> bytes:
    """A Microsoft cabinet with one uncompressed folder holding the files ({name: data}). Behind its header can
    be room for anything else."""
    names = list(files)
    data = b"".join(files.values())
    entries, off = b"", 0
    for n in names:
        entries += struct.pack("<IIHHHH", len(files[n]), off, 0, 0x5A21, 0, 0x20) + n.encode() + b"\0"
        off += len(files[n])
    head_size, folder_size = 36 + (4 + len(reserve) if reserve else 0), 8
    files_at = head_size + folder_size
    data_at = files_at + len(entries)
    block = struct.pack("<IHH", 0, len(data), len(data)) + data       # one CFDATA block (<32 KiB)
    total = data_at + len(block)
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_at, 0, 3, 1, 1, len(names), 4 if reserve else 0, 0, 0)
    if reserve:
        header += struct.pack("<HBB", len(reserve), 0, 0) + reserve
    folder = struct.pack("<IHH", data_at, 1, 0)                         # stored, no compression
    return header + folder + entries + block


_MSI_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
MSI_CLSID = bytes.fromhex("8410 0c00 0000 0000 c000 0000 0000 0046".replace(" ", ""))


def msi_stream_name(name: str, table: bool = False) -> str:
    """A stream name in the MSI encoding: two name characters per UTF-16 code unit."""
    out = [chr(0x4840)] if table else []
    i = 0
    while i < len(name):
        a = _MSI_ALPHABET.index(name[i])
        if i + 1 < len(name):
            out.append(chr(0x3800 + a + (_MSI_ALPHABET.index(name[i + 1]) << 6)))
            i += 2
        else:
            out.append(chr(0x4800 + a))
            i += 1
    return "".join(out)


def build_msi(streams: dict, tables: dict | None = None) -> bytes:
    """An installer package: an OLE file with the MSI class id, given data streams and table
    streams (names without the "!"). Streams are padded to the 4096 bytes build_cfb needs."""
    tree = {msi_stream_name(n): d.ljust(4096, b"\0") for n, d in streams.items()}
    tree.update({msi_stream_name(n, table=True): d.ljust(4096, b"\0") for n, d in (tables or {}).items()})
    tree["\x05SummaryInformation"] = b"\xfe\xff".ljust(4096, b"\0")
    return build_cfb(tree, root_clsid=MSI_CLSID)


def build_msi_tables(actions, streams=None) -> bytes:
    """An installer package whose CustomAction table holds `actions`: (name, type, source, target).
    Tables are laid out column by column with 2-byte string references, padded with empty rows
    to 4096 bytes (512 rows of 8 bytes), as build_cfb needs."""
    strings, index = [], {}

    def ref(s):
        if not s:
            return 0
        if s not in index:
            strings.append(s.encode())
            index[s] = len(strings)
        return index[s]

    def table(rows, kinds):         # kinds: "s" string ref or "i" 2-byte integer
        rows = rows + [None] * (512 - len(rows))
        out = b""
        for c, k in enumerate(kinds):
            for r in rows:
                v = 0 if r is None else (ref(r[c]) if k == "s" else (r[c] + 0x8000 if r[c] is not None else 0))
                out += struct.pack("<H", v)
        return out
    S, I = 0x0D48, 0x1502
    columns = [("CustomAction", 1, "Action", S), ("CustomAction", 2, "Type", I),
               ("CustomAction", 3, "Source", S), ("CustomAction", 4, "Target", S)]
    tables = {"_Columns": table(columns, "sisi"), "CustomAction": table(list(actions), "siss")}
    pool = struct.pack("<I", 1252) + b"".join(struct.pack("<HH", len(s), 1) for s in strings)
    tables.update({"_StringPool": pool, "_StringData": b"".join(strings)})
    return build_msi(streams or {}, tables=tables)


def biff_record(rtype: int, body: bytes) -> bytes:
    return struct.pack("<HH", rtype, len(body)) + body


def xls_workbook(sheets, auto_open=False, formulas=b"") -> bytes:
    """A BIFF8 Workbook stream with BoundSheet8 records for [(name, state, kind)] (state 0 visible,
    1 hidden, 2 very hidden; kind 0 worksheet, 1 macro sheet), an optional built-in Auto_Open name,
    and `formulas` as an opaque record (string constants in formulas)."""
    wb = biff_record(0x0809, struct.pack("<HHHHII", 0x600, 5, 0, 0, 0, 0))     # BOF, workbook globals
    for name, state, kind in sheets:
        wb += biff_record(0x0085, struct.pack("<IBBBB", 0, state, kind, len(name), 0) + name.encode("latin-1"))
    if auto_open:
        wb += biff_record(0x0018, struct.pack("<HBBHHHBBBB", 0x20, 0, 1, 0, 0, 0, 0, 0, 0, 0) + b"\x00\x01")
    if formulas:
        wb += biff_record(0x0006, formulas)                                     # Formula record
    return wb + biff_record(0x000A, b"")                                        # EOF


def build_xls(sheets, auto_open=False, formulas=b"", password: str | None = None, method: str = "rc4",
              key_bits: int = 128) -> bytes:
    """An .xls (OLE + the Workbook stream of xls_workbook), encrypted with password if one is given
    (see encrypt_workbook)."""
    wb = xls_workbook(sheets, auto_open, formulas)
    if password is not None:
        wb = encrypt_workbook(wb, password, method, key_bits)
    return build_cfb({"Workbook": wb.ljust(4096, b"\0")})


def _encint(n: int) -> bytes:
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append(0x80 | (n & 0x7F))
        n >>= 7
    return bytes(reversed(out))


def build_chm(files: dict, chunk_size: int = 4096) -> bytes:
    """A CHM file (ITSF v3) with one PMGL directory chunk. files: {"/name": (section, data)};
    section 0 data is stored, section 1 entries only point at a (fake) compressed section."""
    entries, content, offsets = b"", b"", {}
    for name, (section, data) in files.items():
        off = len(content) if section == 0 else 0
        if section == 0:
            content += data
        raw = name.encode()
        entries += _encint(len(raw)) + raw + _encint(section) + _encint(off) + _encint(len(data))
    assert 0x14 + len(entries) <= chunk_size
    pmgl = b"PMGL" + struct.pack("<IIii", chunk_size - 0x14 - len(entries), 0, -1, -1) + entries
    pmgl = pmgl.ljust(chunk_size, b"\0")
    itsp = (b"ITSP" + struct.pack("<IIIIIIiiiiI", 1, 0x54, 10, chunk_size, 2, 1, -1, 0, 0, -1, 1)
            + struct.pack("<I", 0x409) + b"\0" * 16 + struct.pack("<I", 0x54) + b"\0" * 12)
    itsp = itsp.ljust(0x54, b"\0")
    dir_off = 0x60 + 0x18                          # header, then the (unused) header section 0
    dir_len = len(itsp) + len(pmgl)
    content_off = dir_off + dir_len
    head = (b"ITSF" + struct.pack("<IIIII", 3, 0x60, 1, 0, 0x409) + b"\0" * 32
            + struct.pack("<QQQQQ", 0x60, 0x18, dir_off, dir_len, content_off))
    return head + b"\0" * 0x18 + itsp + pmgl + content


# Android attribute resource ids (android:name and friends), as in Android's public.xml.
ANDROID_ATTRS = {"label": 0x01010001, "name": 0x01010003, "permission": 0x01010006, "sharedUserId": 0x0101000b,
                 "debuggable": 0x0101000f, "exported": 0x01010010, "priority": 0x0101001c}
ANDROID_NS = "http://schemas.android.com/apk/res/android"


def build_axml(root, utf8=False, header_type=0x0003, hide_attr_names=False) -> bytes:
    """Android binary XML, laid out as aapt does. root: (tag, {attr: value}, [children]); str
    values are strings, bool and int typed values; "package" and "split" have no namespace.
    hide_attr_names blanks the android attribute names, leaving only their resource ids."""
    nodes = []

    def walk(n):
        nodes.append(n)
        for c in n[2]:
            walk(c)
    walk(root)
    attr_names = []
    for _, attrs, _ in nodes:
        for k in attrs:
            if k in ANDROID_ATTRS and k not in attr_names:
                attr_names.append(k)
    strings = list(attr_names)

    def idx(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)
    for tag, attrs, _ in nodes:
        idx(tag)
        for k, v in attrs.items():
            idx(k)
            if isinstance(v, str):
                idx(v)
    ns_prefix, ns_uri = idx("android"), idx(ANDROID_NS)

    def chunk(ctype, header, body):
        return struct.pack("<HHI", ctype, 8 + len(header), 8 + len(header) + len(body)) + header + body

    shown = ["" if hide_attr_names and i < len(attr_names) else s for i, s in enumerate(strings)]
    blobs = []
    for s in shown:
        if utf8:
            raw = s.encode()
            blobs.append(bytes([len(s), len(raw)]) + raw + b"\0")
        else:
            blobs.append(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0")
    offsets, pos = [], 0
    for b in blobs:
        offsets.append(pos)
        pos += len(b)
    data = b"".join(blobs)
    data += b"\0" * (-len(data) % 4)
    header = struct.pack("<5I", len(strings), 0, 0x100 if utf8 else 0, 28 + 4 * len(strings), 0)
    pool = chunk(0x0001, header, struct.pack(f"<{len(strings)}I", *offsets) + data)
    resmap = chunk(0x0180, b"", struct.pack(f"<{len(attr_names)}I", *(ANDROID_ATTRS[a] for a in attr_names)))
    node_header = struct.pack("<II", 1, 0xFFFFFFFF)
    body = chunk(0x0100, node_header, struct.pack("<II", ns_prefix, ns_uri))

    def element(n):
        tag, attrs, children = n
        packed = b""
        for k, v in attrs.items():
            ns = 0xFFFFFFFF if k in ("package", "split") else ns_uri
            if isinstance(v, bool):
                raw, typed = 0xFFFFFFFF, struct.pack("<HBBI", 8, 0, 0x12, 0xFFFFFFFF if v else 0)
            elif isinstance(v, int):
                raw, typed = 0xFFFFFFFF, struct.pack("<HBBI", 8, 0, 0x10, v & 0xFFFFFFFF)
            else:
                raw, typed = idx(v), struct.pack("<HBBI", 8, 0, 0x03, idx(v))
            packed += struct.pack("<III", ns, idx(k), raw) + typed
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(tag), 20, 20, len(attrs), 0, 0, 0)
        out = chunk(0x0102, node_header, ext + packed)
        for c in children:
            out += element(c)
        return out + chunk(0x0103, node_header, struct.pack("<II", 0xFFFFFFFF, idx(tag)))
    body += element(root)
    body += chunk(0x0101, node_header, struct.pack("<II", ns_prefix, ns_uri))
    whole = pool + resmap + body
    return struct.pack("<HHI", header_type, 8, 8 + len(whole)) + whole


def manifest(package, permissions=(), components=(), launcher=True):
    """A manifest tree for build_axml: uses-permission names (without android.permission.) and
    component tuples (tag, {attrs}, [intent-filter children])."""
    perms = [("uses-permission", {"name": "android.permission." + p}, []) for p in permissions]
    comps = list(components)
    if launcher:
        comps.insert(0, ("activity", {"name": ".Main"}, [("intent-filter", {}, [
            ("action", {"name": "android.intent.action.MAIN"}, []),
            ("category", {"name": "android.intent.category.LAUNCHER"}, [])])]))
    return ("manifest", {"package": package}, perms + [("application", {"label": "App"}, comps)])


def bound(tag, permission, action, **attrs):
    """A service or receiver bound by a permission and answering one action."""
    return (tag, dict({"name": ".C", "permission": "android.permission." + permission}, **attrs),
            [("intent-filter", {}, [("action", {"name": action}, [])])])


def build_apk(axml: bytes, files=None, manifest_method=zipfile.ZIP_DEFLATED) -> bytes:
    """An APK: the manifest, a stub classes.dex and `files`. A manifest_method other than stored or
    deflated is written into the zip headers afterwards, with the manifest bytes left stored."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        method = manifest_method if manifest_method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) else zipfile.ZIP_STORED
        z.writestr(zipfile.ZipInfo("AndroidManifest.xml"), axml, compress_type=method)
        z.writestr("classes.dex", b"dex\n035\0" + b"\0" * 104)
        for name, data in (files or {}).items():
            z.writestr(name, data)
    data = bytearray(buf.getvalue())
    if manifest_method not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        struct.pack_into("<H", data, 8, manifest_method)                 # local header (first entry)
        cd = data.rfind(b"PK\x01\x02", 0, data.rfind(b"PK\x05\x06"))
        while cd > 0 and data[cd + 46:cd + 46 + 19] != b"AndroidManifest.xml":
            cd = data.rfind(b"PK\x01\x02", 0, cd)
        struct.pack_into("<H", data, cd + 10, manifest_method)          # central directory
    return bytes(data)


# ---------------------------------------------------------------- Mac programs (Mach-O)

MACHO_ARM64, MACHO_X86_64, MACHO_I386, MACHO_PPC = 0x0100000C, 0x01000007, 7, 18
_LC = {"segment": 0x1, "symtab": 0x2, "unixthread": 0x5, "dysymtab": 0xB, "load": 0xC, "dylinker": 0xE,
       "segment64": 0x19, "signature": 0x1D, "dyld_env": 0x27, "encryption64": 0x2C,
       "weak": 0x80000018, "rpath": 0x8000001C, "main": 0x80000028}


def _lc_str(cmd: int, fixed: bytes, text: str, e: str, align: int) -> bytes:
    """A load command carrying a string: the fixed part, then the string, padded."""
    raw = text.encode() + b"\0"
    size = -(-(8 + 4 + len(fixed) + len(raw)) // align) * align
    return struct.pack(e + "III", cmd, size, 12 + len(fixed)) + fixed + raw.ljust(size - 12 - len(fixed), b"\0")


def _cms_standin(names) -> bytes:
    """Not a real CMS structure: just the certificate name fields ZScan reads the signer from."""
    body = b"0\x82\x00\x00"
    for name in names:
        raw = name.encode()
        body += b"\x06\x03\x55\x04\x03\x0c" + bytes([len(raw)]) + raw
    return body.ljust(256, b"\0")


def _code_signature(image: bytes, identifier: str, team: str, entitlements: bytes | None, signer: str,
                    flags: int, size: int) -> bytes:
    """An embedded signature over `image` (everything before the signature), `size` bytes long."""
    reqs = struct.pack(">III", 0xFADE0C01, 12, 0)
    ents = struct.pack(">II", 0xFADE7171, 8 + len(entitlements)) + entitlements if entitlements is not None else None
    n_special = 5 if ents is not None else 2
    specials = [b"\0" * 32] * n_special                 # slot -1 first
    specials[1] = hashlib.sha256(reqs).digest()
    if ents is not None:
        specials[4] = hashlib.sha256(ents).digest()
    ident = identifier.encode() + b"\0"
    team_raw = team.encode() + b"\0" if team else b""
    pages = [hashlib.sha256(image[i:i + 4096]).digest() for i in range(0, len(image), 4096)]
    hash_off = 88 + len(ident) + len(team_raw) + 32 * n_special
    head = struct.pack(">IIIIIIIIIBBBBIIIIQQQQ", 0xFADE0C02, hash_off + 32 * len(pages), 0x20400, flags, hash_off,
                       88, n_special, len(pages), len(image), 32, 2, 0, 12, 0, 0,
                       88 + len(ident) if team else 0, 0, 0, 0, 0, 0)
    cd = head + ident + team_raw + b"".join(reversed(specials)) + b"".join(pages)
    cms = _cms_standin(["Apple Root CA", "Developer ID Certification Authority", signer]) if signer else b""
    blobs = [(0, cd), (2, reqs)] + ([(5, ents)] if ents is not None else []) + \
            [(0x10000, struct.pack(">II", 0xFADE0B01, 8 + len(cms)) + cms)]
    at = 12 + 8 * len(blobs)
    index, body = b"", b""
    for kind, blob in blobs:
        index += struct.pack(">II", kind, at + len(body))
        body += blob
    sig = struct.pack(">III", 0xFADE0CC0, at + len(body), len(blobs)) + index + body
    assert len(sig) <= size, "signature larger than planned"
    return sig.ljust(size, b"\0")


def _signature_size(image_size: int, identifier: str, team: str, entitlements: bytes | None, signer: str) -> int:
    pages = -(-image_size // 4096)
    n_special = 5 if entitlements is not None else 2
    cd = 88 + len(identifier) + 1 + (len(team) + 1 if team else 0) + 32 * (n_special + pages)
    total = 12 + 8 * 4 + cd + 12 + (8 + len(entitlements) if entitlements is not None else 0) + 8 + (256 if signer else 0)
    return -(-total // 16) * 16


def build_macho(*, cpu=MACHO_ARM64, bits=64, big=False, filetype=2, flags=0x00200085, text=None, imports=(),
                dylibs=("/usr/lib/libSystem.B.dylib",), weak_dylibs=(), rpaths=(), dyld_env=(),
                loader="/usr/lib/dyld", entry="main", entry_at=None, segments=(), sections=(),
                sign=True, identifier="com.example.tool", team="", signer="", entitlements=None,
                linker_signed=False, runtime=False, after_signature=(), encrypted=False) -> bytes:
    """Tiny, non-runnable Mach-O for parser tests.

    __PAGEZERO; __TEXT with a __text section (`text`) and any `sections` as (name, data); extra
    `segments` as (name, initprot, data); __LINKEDIT with `imports` as undefined symbols and, if
    `sign`, a code signature whose page hashes match. `after_signature` names libraries loaded by
    commands placed after LC_CODE_SIGNATURE, as insert_dylib adds them. `entitlements` is a dict,
    written as an XML plist. `signer` adds a stand-in certificate with that common name (ad-hoc
    otherwise). `entry_at` overrides the entry point: a file offset for LC_MAIN, an address for
    a thread command.
    """
    import plistlib
    e = ">" if big else "<"
    wide = bits == 64
    align = 8 if wide else 4
    page = 0x1000
    text = b"\xc0\x03\x5f\xd6" * 16 if text is None else text
    ents = plistlib.dumps(entitlements) if entitlements is not None else None
    base = 0x100000000 if wide else 0x1000

    # File layout: page 0 holds the header and load commands, then __TEXT's sections, the extra
    # segments, and __LINKEDIT (symbols, strings, signature), each starting on a page.
    tsections = [("__text", text)] + list(sections)
    toffs, at = [], page
    for _name, data in tsections:
        toffs.append(at)
        at += len(data)
    text_end = -(-at // page) * page
    segs, at = [], text_end
    for name, prot, data in segments:
        segs.append((name, prot, at, data))
        at += -(-len(data) // page) * page
    linkedit = at
    strtab = b" \0"
    nlist = b""
    for name in imports:
        sym = name if name.startswith("_") else "_" + name
        fmt = e + ("IBBHQ" if wide else "IBBHI")
        nlist += struct.pack(fmt, len(strtab), 0x01, 0, 0x0100, 0)
        strtab += sym.encode() + b"\0"
    symoff, stroff = linkedit, linkedit + len(nlist)
    sig_off = -(-(stroff + len(strtab)) // 16) * 16
    sig_size = _signature_size(sig_off, identifier, team, ents, signer) if sign else 0
    file_end = sig_off + sig_size

    def segment(name, vmaddr, vmsize, fileoff, filesize, prot, sects=()):
        if wide:
            head = struct.pack(e + "16sQQQQiiII", name.encode(), vmaddr, vmsize, fileoff, filesize, 7, prot, len(sects), 0)
            body = b"".join(struct.pack(e + "16s16sQQIIIIIIII", s.encode(), name.encode(), vmaddr + off - fileoff,
                                        size, off, 2, 0, 0, 0x80000400 if s == "__text" else 0, 0, 0, 0)
                            for s, off, size in sects)
            cmd = _LC["segment64"]
        else:
            head = struct.pack(e + "16sIIIIiiII", name.encode(), vmaddr, vmsize, fileoff, filesize, 7, prot, len(sects), 0)
            body = b"".join(struct.pack(e + "16s16sIIIIIIIII", s.encode(), name.encode(), vmaddr + off - fileoff,
                                        size, off, 2, 0, 0, 0x80000400 if s == "__text" else 0, 0, 0)
                            for s, off, size in sects)
            cmd = _LC["segment"]
        return struct.pack(e + "II", cmd, 8 + len(head) + len(body)) + head + body

    cmds = []
    if wide and filetype == 2:
        cmds.append(segment("__PAGEZERO", 0, base, 0, 0, 0))
    cmds.append(segment("__TEXT", base, text_end, 0, text_end, 5,
                        [(n, off, len(d)) for (n, d), off in zip(tsections, toffs)]))
    for name, prot, off, data in segs:
        size = -(-len(data) // page) * page
        cmds.append(segment(name, base + off, size, off, size, prot, [("__" + name.strip("_").lower(), off, len(data))]))
    cmds.append(segment("__LINKEDIT", base + linkedit, -(-(file_end - linkedit) // page) * page, linkedit,
                        file_end - linkedit, 1))
    if loader:
        cmds.append(_lc_str(_LC["dylinker"], b"", loader, e, align))
    if entry == "main":
        cmds.append(struct.pack(e + "IIQQ", _LC["main"], 24, toffs[0] if entry_at is None else entry_at, 0))
    elif entry == "thread":
        pc = base + toffs[0] if entry_at is None else entry_at
        if cpu == MACHO_X86_64:
            regs = [0] * 21
            regs[16] = pc
            state = struct.pack(e + "II", 4, 42) + struct.pack(e + "21Q", *regs)
        else:
            regs = [0] * 33
            regs[32] = pc
            state = struct.pack(e + "II", 6, 68) + struct.pack(e + "33Q", *regs) + struct.pack(e + "II", 0, 0)
        cmds.append(struct.pack(e + "II", _LC["unixthread"], 8 + len(state)) + state)
    fixed = struct.pack(e + "III", 2, 0x10000, 0x10000)          # timestamp, current, compatibility version
    for path in dylibs:
        cmds.append(_lc_str(_LC["load"], fixed, path, e, align))
    for path in weak_dylibs:
        cmds.append(_lc_str(_LC["weak"], fixed, path, e, align))
    for path in rpaths:
        cmds.append(_lc_str(_LC["rpath"], b"", path, e, align))
    for var in dyld_env:
        cmds.append(_lc_str(_LC["dyld_env"], b"", var, e, align))
    if encrypted:
        cmds.append(struct.pack(e + "IIIIII", _LC["encryption64"], 24, toffs[0], len(text), 1, 0))
    cmds.append(struct.pack(e + "IIIIII", _LC["symtab"], 24, symoff, len(imports), stroff, len(strtab)))
    cmds.append(struct.pack(e + "II18I", _LC["dysymtab"], 80, 0, 0, 0, 0, 0, len(imports), *([0] * 12)))
    if sign:
        cmds.append(struct.pack(e + "IIII", _LC["signature"], 16, sig_off, sig_size))
    for path in after_signature:
        cmds.append(_lc_str(_LC["load"], fixed, path, e, align))
    lcs = b"".join(cmds)
    magic = 0xFEEDFACF if wide else 0xFEEDFACE
    header = struct.pack(e + "IiiIIII", magic, cpu, 0, filetype, len(cmds), len(lcs), flags) + (b"\0" * 4 if wide else b"")
    assert len(header) + len(lcs) <= page, "load commands do not fit in the first page"

    image = bytearray(sig_off)
    image[:len(header) + len(lcs)] = header + lcs
    for (_name, data), off in zip(tsections, toffs):
        image[off:off + len(data)] = data
    for _name, _prot, off, data in segs:
        image[off:off + len(data)] = data
    image[symoff:symoff + len(nlist)] = nlist
    image[stroff:stroff + len(strtab)] = strtab
    if not sign:
        return bytes(image)
    cs_flags = (0 if signer else 0x2) | (0x20000 if linker_signed else 0) | (0x10000 if runtime else 0)
    return bytes(image) + _code_signature(bytes(image), identifier, team, ents, signer, cs_flags, sig_size)


def build_fat(parts, wide=False) -> bytes:
    """A universal binary holding the given thin Mach-O files, each on a 16 KiB boundary."""
    step = 32 if wide else 20
    at = -(-(8 + step * len(parts)) // 0x4000) * 0x4000
    head = (b"\xca\xfe\xba\xbf" if wide else b"\xca\xfe\xba\xbe") + struct.pack(">I", len(parts))
    body = b""
    for part in parts:
        e = "<" if part[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
        cpu, sub = struct.unpack_from(e + "ii", part, 4)
        offset = at + len(body)
        head += struct.pack(">iiQQII", cpu, sub, offset, len(part), 14, 0) if wide else \
            struct.pack(">iiIII", cpu, sub, offset, len(part), 14)
        body += part.ljust(-(-len(part) // 0x4000) * 0x4000, b"\0")
    return head.ljust(at, b"\0") + body


# ---------------------------------------------------------------- Mac installer packages


def build_cpio(files, fmt="odc", end=True) -> bytes:
    """A cpio archive of one of the five kinds: "odc" (the portable octal one, which Apple's Payload uses), "newc", "afio"
    (for large files), or the old binary one with the lower or higher byte first ("<" and ">"). `files` holds (name, data)
    pairs; data None makes a folder. After that can come the mode, a number, and how many names the file has. Files with
    the same number are the same file."""
    out, number = b"", 1000
    for name, data, *more in list(files) + [("TRAILER!!!", b"", 0)] * end:
        number += 1
        mode, ino, names = [*more, None, None, None][:3]
        mode = (0o040755 if data is None else 0o100755) if mode is None else mode
        ino, names, body = number if ino is None else ino, 1 if names is None else names, data or b""
        raw = (name if isinstance(name, bytes) else name.encode()) + b"\0"
        if fmt in ("<", ">"):
            head = struct.pack(fmt + "13H", 0o070707, 0, ino, mode, 0, 0, names, 0, 0, 0, len(raw), len(body) >> 16,
                               len(body) & 0xFFFF)
            out += b"".join(part + bytes(len(part) % 2) for part in (head, raw, body))
        elif fmt == "odc":
            out += b"070707" + b"".join(b"%06o" % v for v in (0, ino, mode, 0, 0, names, 0)) + b"%011o" % 0
            out += b"%06o" % len(raw) + b"%011o" % len(body) + raw + body
        elif fmt == "afio":
            out += b"070727%08x%016xm%06o" % (0, ino, mode) + b"".join(b"%08x" % v for v in (0, 0, names, 0))
            out += b"%016xn%04x%04x%04xs%016x:" % (0, len(raw), 0, 0, len(body)) + raw + body
        else:
            fields = (ino, mode, 0, 0, names, 0, len(body), 0, 0, 0, 0, len(raw), 0)
            head = b"070701" + b"".join(b"%08x" % v for v in fields) + raw
            out += head + b"\0" * (-len(head) % 4) + body + b"\0" * (-len(body) % 4)
    return out


def build_pbzx(data: bytes, chunk: int = 1 << 16, stored: bool = False) -> bytes:
    """Apple's pbzx: a header, then xz-compressed (or stored) chunks, each saying whether another
    follows (bit 24 of its flags)."""
    import lzma
    out = b"pbzx" + struct.pack(">Q", 1 << 24)
    parts = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]
    for n, part in enumerate(parts):
        body = part if stored else lzma.compress(part, format=lzma.FORMAT_XZ)
        flags = 1 << 24 if n < len(parts) - 1 else len(part)
        out += struct.pack(">QQ", flags, len(body)) + body
    return out


XAR_ENCODINGS = {"gzip": "application/x-gzip", "bzip2": "application/x-bzip2", "xz": "application/x-xz",
                 "none": "application/octet-stream"}


def _xar_encode(data: bytes, encoding: str) -> bytes:
    import bz2
    import lzma
    if encoding == "gzip":
        return zlib.compress(data)          # xar's "application/x-gzip" is a zlib stream
    if encoding == "bzip2":
        return bz2.compress(data)
    if encoding == "xz":
        return lzma.compress(data, format=lzma.FORMAT_XZ)
    return data


def build_xar(files: dict, encoding="gzip", certificates=None, encodings=None, doctype=b"",
              sizes=None, types=None) -> bytes:
    """A xar archive. `files` maps path -> bytes, or the target of a link as text (folders come from the paths), or None.
    `certificates` adds a signature with those DER certificates (the signature bytes themselves are zeros);
    `encodings` overrides the encoding per path; `sizes` overrides the size the table of contents claims; `types`
    gives a path another type than "file"; `doctype` goes right after the XML declaration."""
    import base64
    heap_parts: list = [b"\0" * 20]         # the table of contents' SHA-1 goes first
    tree: dict = {}
    for path in files:
        node = tree
        for part in path.split("/")[:-1]:
            node = node.setdefault(part, {})
        node[(path.split("/")[-1],)] = path         # there can be a folder of the same name
    ids = [0]

    def xml(node, indent):
        out = ""
        for name, value in node.items():
            name = "".join(name)
            ids[0] += 1
            pad = " " * indent
            if isinstance(value, dict):
                out += (f'{pad}<file id="{ids[0]}">\n{pad} <name>{name}</name>\n{pad} <type>directory</type>\n'
                        + xml(value, indent + 1) + f"{pad}</file>\n")
                continue
            kind = (types or {}).get(value, "symlink" if isinstance(files[value], str) else "file")
            if not isinstance(files[value], bytes):
                link = f'{pad} <link type="broken">{files[value]}</link>\n' if files[value] is not None else ""
                out += f'{pad}<file id="{ids[0]}">\n{link}{pad} <name>{name}</name>\n'
                out += f'{pad} <type>{kind}</type>\n{pad}</file>\n'
                continue
            enc = (encodings or {}).get(value, encoding)
            stored = _xar_encode(files[value], enc)
            offset = sum(len(p) for p in heap_parts)
            heap_parts.append(stored)
            size = (sizes or {}).get(value, len(files[value]))
            out += (f'{pad}<file id="{ids[0]}">\n{pad} <data>\n{pad}  <length>{len(stored)}</length>\n'
                    f"{pad}  <offset>{offset}</offset>\n{pad}  <size>{size}</size>\n"
                    f'{pad}  <encoding style="{XAR_ENCODINGS.get(enc, enc)}"/>\n'
                    f'{pad}  <extracted-checksum style="sha1">{hashlib.sha1(files[value]).hexdigest()}'
                    f"</extracted-checksum>\n{pad} </data>\n{pad} <name>{name}</name>\n{pad} <type>{kind}</type>\n"
                    f"{pad}</file>\n")
        return out
    signature = ""
    if certificates:
        heap_parts.append(b"\0" * 256)
        certs = "".join(f"<X509Certificate>{base64.b64encode(c).decode()}</X509Certificate>" for c in certificates)
        signature = (' <signature style="RSA">\n  <offset>20</offset>\n  <size>256</size>\n'
                     '  <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">\n'
                     f"   <X509Data>{certs}</X509Data>\n  </KeyInfo>\n </signature>\n")
    body = xml(tree, 1)
    toc = (b'<?xml version="1.0" encoding="UTF-8"?>\n' + doctype + b'<xar>\n<toc>\n'
           b' <checksum style="sha1">\n  <offset>0</offset>\n  <size>20</size>\n </checksum>\n'
           + signature.encode() + b" <creation-time>2026-12-17T00:00:00</creation-time>\n" + body.encode()
           + b"</toc>\n</xar>\n")
    packed = zlib.compress(toc)
    heap_parts[0] = hashlib.sha1(packed).digest()
    head = b"xar!" + struct.pack(">HHQQI", 28, 1, len(packed), len(toc), 1)
    return head + packed + b"".join(heap_parts)


def certificate_standin(subject: str, issuer: str = "Developer ID Certification Authority") -> bytes:
    """Not a real certificate: the issuer's and then the subject's name fields, as in X.509."""
    body = b"0\x82\x00\x00"
    for name in (issuer, subject):
        raw = name.encode()
        body += b"\x06\x03\x55\x04\x03\x0c" + bytes([len(raw)]) + raw
    return body.ljust(300, b"\0")


def package_info(identifier="com.example.tool", scripts=()) -> bytes:
    lines = "".join(f'  <{s} file="./{s}"/>\n' for s in scripts if s in ("preinstall", "postinstall"))
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<pkg-info overwrite-permissions="true" relocatable="false" '
            f'identifier="{identifier}" postinstall-action="none" version="1.0" format-version="2" '
            f'install-location="/" auth="root">\n <payload numberOfFiles="3" installKBytes="12"/>\n'
            f" <bundle-version/>\n <scripts>\n{lines} </scripts>\n</pkg-info>\n").encode()


def distribution(script: str = "", identifier="com.example.tool", component="tool.pkg") -> bytes:
    check = '    <installation-check script="InstallationCheck()"/>\n' if script else ""
    js = f"    <script><![CDATA[\n{script}\n]]></script>\n" if script else ""
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<installer-gui-script minSpecVersion="2">\n'
            f"    <title>Example Tool</title>\n"
            f'    <options customize="never" require-scripts="false" hostArchitectures="x86_64,arm64"/>\n'
            f"{check}{js}"
            f'    <choices-outline><line choice="default"><line choice="{identifier}"/></line></choices-outline>\n'
            f'    <choice id="default"/>\n'
            f'    <choice id="{identifier}" visible="false"><pkg-ref id="{identifier}"/></choice>\n'
            f'    <pkg-ref id="{identifier}" version="1.0" onConclusion="none">#{component}</pkg-ref>\n'
            f"</installer-gui-script>\n").encode()


def build_pkg(payload=None, scripts=None, *, product=False, script="", compression="gzip", certificates=None,
              fmt="odc", component="tool.pkg") -> bytes:
    """A Mac installer package: a flat component package, or with product=True a product package
    (Distribution plus one component). Payload and Scripts are cpio archives compressed with
    gzip, pbzx or nothing."""
    import gzip

    def pack(entries: dict) -> bytes:
        folders = sorted({"/".join(p.split("/")[:i]) for p in entries for i in range(1, p.count("/") + 1)})
        cpio = build_cpio([(".", None)] + [(f"./{d}", None) for d in folders]
                          + [(f"./{p}", d) for p, d in entries.items()], fmt=fmt)
        if compression == "gzip":
            return gzip.compress(cpio, mtime=0)
        if compression == "pbzx":
            return build_pbzx(cpio)
        return cpio
    payload = payload if payload is not None else {"usr/local/share/tool/README": b"Example tool\n"}
    files = {"Bom": b"BOMStore" + b"\0" * 64, "PackageInfo": package_info(scripts=sorted(scripts or {})),
             "Payload": pack(payload)}
    if scripts:
        files["Scripts"] = pack(scripts)
    if product:
        files = {f"{component}/{k}": v for k, v in files.items()}
        files = {"Distribution": distribution(script, component=component), **files}
    return build_xar(files, encoding="gzip", certificates=certificates,
                     encodings={k: "none" for k in files if k.endswith(("Payload", "Scripts"))})


# ---------------------------------------------------------------- saved email

MAIL_DATE = "Wed, 16 Dec 2026 09:30:00 +0700"


def mail_message(subject="Invoice 4471", sender="Accounts <billing@example.com>", to="you@example.com",
                 text="Please see the attached invoice.", html=None, attachments=()):
    """A message (email.message.EmailMessage). attachments: (name, data) pairs, (name, data, "type/sub")
    triples, or messages, which are attached as forwarded messages (message/rfc822)."""
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg["Date"], msg["Message-ID"] = MAIL_DATE, "<4471.1@example.com>"
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for a in attachments:
        if isinstance(a, EmailMessage):
            msg.add_attachment(a)
            continue
        name, data, ctype = (tuple(a) + ("application/octet-stream",))[:3]
        maintype, subtype = ctype.split("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg


def build_eml(crlf=False, **kw) -> bytes:
    """A message as a mail program saves it (.eml); crlf=True ends lines as Outlook and Windows do."""
    from email import policy
    return mail_message(**kw).as_bytes(policy=policy.SMTP if crlf else policy.default)


def build_mbox(messages) -> bytes:
    """A Unix mailbox: each message after a "From " line, with body lines that start with "From "
    written as ">From "."""
    import re
    out = b""
    for m in messages:
        out += (b"From billing@example.com Wed Dec 16 09:30:00 2026\n"
                + re.sub(rb"(?m)^(>*From )", rb">\1", m).rstrip(b"\n") + b"\n\n")
    return out


def compress_rtf(text: bytes) -> bytes:
    """Outlook's compressed RTF ([MS-OXRTFCP] "LZFu"), written with plain bytes only, then the end mark."""
    out, at = bytearray(), 207          # the dictionary starts out holding 207 bytes of RTF
    tokens = list(text) + [None]
    for g in range(0, len(tokens), 8):
        control, body = 0, bytearray()
        for bit, t in enumerate(tokens[g:g + 8]):
            if t is None:
                control |= 1 << bit
                body += struct.pack(">H", at << 4)
            else:
                body.append(t)
                at = (at + 1) & 0xFFF
        out += bytes([control]) + body
    crc = zlib.crc32(bytes(out), 0xFFFFFFFF) ^ 0xFFFFFFFF      # CRC-32 from 0, not inverted at the end
    return struct.pack("<IIII", len(out) + 12, len(text), 0x75465A4C, crc) + bytes(out)


MSG_CLSID = bytes.fromhex("0b0d020000000000c000000000000046")


def ole10_native(label: str, data: bytes, temp: str | None = None, wide: bool = False, sized: bool = True) -> bytes:
    """An OLE Package object's "\\x01Ole10Native" stream: a file someone dragged into a message or
    document. temp: the name it is saved under when opened (the label's by default); wide: add the
    Unicode copies of the names that Office 2007 and later write; sized: start with the size of
    the rest, as the stream does (an RTF object's native data doesn't)."""
    temp = temp or label
    path = f"C:\\Users\\me\\Desktop\\{label}"
    temp_path = f"C:\\Users\\me\\AppData\\Local\\Temp\\{temp}"
    t = temp_path.encode("cp1252", "replace") + b"\0"
    body = (struct.pack("<H", 2) + label.encode("cp1252", "replace") + b"\0" + path.encode("cp1252", "replace")
            + b"\0" + struct.pack("<I", 0x00030000) + struct.pack("<I", len(t)) + t
            + struct.pack("<I", len(data)) + data)
    if wide:
        for text in (temp_path, label, path):
            body += struct.pack("<I", len(text)) + text.encode("utf-16-le")
    return struct.pack("<I", len(body)) + body if sized else body


PACKAGE_CLSID = bytes.fromhex("0c00030000000000c000000000000046")     # {0003000C-0000-0000-C000-000000000046}
EQUATION_CLSID = bytes.fromhex("02ce020000000000c000000000000046")    # {0002CE02-0000-0000-C000-000000000046}


def package_object(label: str, data: bytes, **kw) -> Storage:
    """The storage of an OLE Package object holding a file, as Word keeps it under ObjectPool."""
    return Storage({"\x01Ole10Native": ole10_native(label, data, **kw), "\x03ObjInfo": b"\x00\x00\x03\x00\x0d\x00"},
                   clsid=PACKAGE_CLSID)


def equation_native(mtef: bytes) -> bytes:
    """An Equation Editor object's "Equation Native" stream: a 28-byte EQNOLEFILEHDR, then MTEF."""
    return struct.pack("<HIHI", 28, 0x00020000, 0xC1C6, len(mtef)) + bytes(16) + mtef


def equation_object(mtef: bytes) -> Storage:
    return Storage({"Equation Native": equation_native(mtef)}, clsid=EQUATION_CLSID)


def ole1_object(cls: str, native: bytes, fmt: int = 2) -> bytes:
    """An OLE 1.0 object as an RTF \\objdata carries it: version, format (2: embedded), class,
    topic and item names, then the native data with its size first."""
    def name(text: str) -> bytes:
        raw = text.encode() + b"\0" if text else b""
        return struct.pack("<I", len(raw)) + raw
    return struct.pack("<II", 0x0501, fmt) + name(cls) + name("") + name("") + struct.pack("<I", len(native)) + native


def guid_bytes(clsid: str) -> bytes:
    """A class ID as OLE stores it: its first three parts little-endian."""
    return uuid.UUID(clsid).bytes_le


URL_MONIKER = "79EAC9E0-BAF9-11CE-8C82-00AA004BA90B"
FILE_MONIKER = "00000303-0000-0000-C000-000000000046"
ITEM_MONIKER = "00000304-0000-0000-C000-000000000046"
COMPOSITE_MONIKER = "00000309-0000-0000-C000-000000000046"
NEW_MONIKER = "ECABAFC6-7F19-11D2-978E-0000F8757E2A"
SOAP_MONIKER = "ECABB0C7-7F19-11D2-978E-0000F8757E2A"
SCRIPT_MONIKER = "06290BD3-48AA-11D2-8432-006008C3FBFC"
STDOLELINK_CLSID = guid_bytes("00000300-0000-0000-C000-000000000046")


def url_moniker(url: str, serial: bool = True) -> bytes:
    """MS-OSHARED 2.3.7.6: its length, the URL in UTF-16 with its NUL, then (as Windows writes it)
    a serial GUID, a version and flags."""
    text = url.encode("utf-16-le") + b"\0\0"
    tail = guid_bytes("F4815879-1D3B-487F-AF2C-825DC4852763") + struct.pack("<II", 0, 0) if serial else b""
    return guid_bytes(URL_MONIKER) + struct.pack("<I", len(text) + len(tail)) + text + tail


def file_moniker(path: str, anti: int = 0, wide: bool = True, extra: bytes = b"") -> bytes:
    """MS-OSHARED 2.3.7.8: the path in the ANSI code page, then in a block of UTF-16 (extra: the
    further blocks Windows adds after it, for link tracking)."""
    ansi = path.encode("cp1252", "replace") + b"\0"
    body = struct.pack("<HI", anti, len(ansi)) + ansi + struct.pack("<HH", 0xFFFF, 0xDEAD) + bytes(20)
    if wide:
        uni = path.encode("utf-16-le")
        block = struct.pack("<IH", len(uni), 3) + uni + extra
        body += struct.pack("<I", len(block)) + block
    else:
        body += struct.pack("<I", 0)
    return guid_bytes(FILE_MONIKER) + body


def item_moniker(item: str, delimiter: str = "!") -> bytes:
    """MS-OSHARED 2.3.7.5: a delimiter and an item (a range in a workbook, say), each with its length."""
    d, i = delimiter.encode() + b"\0", item.encode() + b"\0"
    return guid_bytes(ITEM_MONIKER) + struct.pack("<I", len(d)) + d + struct.pack("<I", len(i)) + i


def composite_moniker(*monikers: bytes) -> bytes:
    return guid_bytes(COMPOSITE_MONIKER) + struct.pack("<I", len(monikers)) + b"".join(monikers)


def moniker(clsid: str, data: bytes = b"") -> bytes:
    """A moniker of another kind: its class ID, then its data."""
    return guid_bytes(clsid) + data


def ole_link_stream(absolute: bytes, relative: bytes = b"", flags: int = 1, reserved: bytes = b"") -> bytes:
    """MS-OLEDS 2.3.3: a linked object's \\x01Ole stream. Each moniker stream has its size first,
    counting the size's own 4 bytes (0: there is none)."""
    def sized(m: bytes) -> bytes:
        return struct.pack("<I", len(m) + 4) + m if m else struct.pack("<I", 0)
    head = struct.pack("<IIII", 0x02000001, flags, 1, 0) + sized(reserved)
    tail = (struct.pack("<i", -1) + guid_bytes("00020906-0000-0000-C000-000000000046") + struct.pack("<I", 0)
            + struct.pack("<I", 0xFFFFFFFF) + bytes(24))
    return head + sized(relative) + sized(absolute) + tail


def link_object(absolute: bytes, relative: bytes = b"", **kw) -> Storage:
    """A linked object's storage, as Word keeps it under ObjectPool (and as the root of the OLE file
    in an RTF "OLE2Link" object)."""
    return Storage({"\x01Ole": ole_link_stream(absolute, relative, **kw), "\x03ObjInfo": b"\x00\x00\x03\x00\x01\x00"},
                   clsid=STDOLELINK_CLSID)


def ole1_link(cls: str, topic: str, item: str = "") -> bytes:
    """An OLE 1.0 linked object (MS-OLEDS 2.2.6), as an RTF \\objdata carries it: version, format 1,
    class, topic (the file or address it reads), item, network name, reserved, update option."""
    def name(text: str) -> bytes:
        raw = text.encode() + b"\0" if text else b""
        return struct.pack("<I", len(raw)) + raw
    return struct.pack("<II", 0x0501, 1) + name(cls) + name(topic) + name(item) + name("") + struct.pack("<II", 0, 1)


def rtf_object(obj: bytes, objclass: str = "", width: int = 128, extra: bytes = b"") -> bytes:
    """An RTF document with one embedded object; obj is the OLE 1.0 object, written as hex in lines
    of width digits, with extra after the control word."""
    digits = obj.hex()
    lines = "\n".join(digits[i:i + width] for i in range(0, len(digits), width)).encode()
    cls = b"{\\*\\objclass " + objclass.encode() + b"}" if objclass else b""
    return (b"{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\pard See the object below.\\par"
            b"{\\object\\objemb" + cls + b"\\objw1440\\objh720{\\*\\objdata" + extra + b"\n" + lines
            + b"\n}{\\result{\\pict\\wmetafile8 0100}}}\\par}")


def ppt_record(rtype: int, body: bytes, instance: int = 0, version: int = 0) -> bytes:
    return struct.pack("<HHI", instance << 4 | version, rtype, len(body)) + body


def build_ppt(objects=(), compress: bool = True) -> bytes:
    """A PowerPoint 97-2003 file whose "PowerPoint Document" stream holds an ExOleObjStg record for each
    object (an OLE file), zlib-compressed as PowerPoint writes it, after a document container."""
    records = ppt_record(0x03E8, ppt_record(0x03E9, bytes(40)), version=0xF)       # Document, DocumentAtom
    for cfb in objects:
        if compress:
            records += ppt_record(0x1011, struct.pack("<I", len(cfb)) + zlib.compress(cfb), instance=1)
        else:
            records += ppt_record(0x1011, cfb)
    return build_cfb({"PowerPoint Document": records, "Current User": bytes(20)})


def msg_tree(subject="Invoice 4471", sender=("Accounts", "billing@example.com"),
             body="Please see the attached invoice.", html=None, rtf=None, attachments=(), top=True,
             ansi=False) -> dict:
    """The streams and storages of an Outlook item (for build_cfb). attachments: (name, value) pairs,
    where value is the file's bytes, msg_tree(top=False) for an item attached as an item, a dict
    for another kind of embedded object, or None for a link to a file stored elsewhere."""
    suffix, encoding = ("001E", "cp1252") if ansi else ("001F", "utf-16-le")
    t = {"__properties_version1.0": b"\0" * (32 if top else 24),
         "__nameid_version1.0": {"__substg1.0_00020102": b"", "__substg1.0_00030102": b"",
                                 "__substg1.0_00040102": b""}}

    def text(where, prop, value):
        where[f"__substg1.0_{prop}{suffix}"] = value.encode(encoding)
    text(t, "0037", subject)
    if sender:
        text(t, "0C1A", sender[0])
        text(t, "0C1F", sender[1])
    if body is not None:
        text(t, "1000", body)
    if html is not None:
        t["__substg1.0_10130102"] = html.encode()
    if rtf is not None:
        t["__substg1.0_10090102"] = compress_rtf(rtf)
    t["__recip_version1.0_#00000000"] = {"__properties_version1.0": b"\0" * 8,
                                         f"__substg1.0_3001{suffix}": "You".encode(encoding)}
    if not top:
        del t["__nameid_version1.0"]
    for i, (name, value) in enumerate(attachments):
        a = {"__properties_version1.0": b"\0" * 8}
        text(a, "3001", name)
        if isinstance(value, bytes):
            text(a, "3707", name)
            text(a, "3704", name[:8])
            a["__substg1.0_37010102"] = value
        elif value is not None:
            a["__substg1.0_3701000D"] = value
        t[f"__attach_version1.0_#{i:08X}"] = a
    return t


def build_msg(clsid=MSG_CLSID, **kw) -> bytes:
    """An Outlook item (.msg), as Outlook saves it: see msg_tree for the arguments."""
    return build_cfb(msg_tree(**kw), root_clsid=clsid)


TNEF_MAGIC = b"\x78\x9f\x3e\x22"
IID_IMESSAGE = bytes.fromhex("0703020000000000c000000000000046")


def _tnef_attr(level: int, attr: int, data: bytes) -> bytes:
    return struct.pack("<BII", level, attr, len(data)) + data + struct.pack("<H", sum(data) & 0xFFFF)


def mapi_props(props) -> bytes:
    """A TNEF property list from (type, id, value) triples: str for 0x001F and 0x001E, int for 0x0003,
    bytes otherwise (for 0x000D, an interface id and then the object)."""
    out = struct.pack("<I", len(props))
    for ptype, pid, value in props:
        out += struct.pack("<HH", ptype, pid)
        if ptype == 0x0003:
            out += struct.pack("<I", value)
            continue
        raw = (value.encode("utf-16-le") + b"\0\0" if ptype == 0x001F else
               value.encode("cp1252") + b"\0" if ptype == 0x001E else value)
        out += struct.pack("<II", 1, len(raw)) + raw + b"\0" * (-len(raw) % 4)
    return out


def build_tnef(attachments=(), body="Please see the attached invoice.", subject="Invoice 4471", html=None,
               rtf=None) -> bytes:
    """winmail.dat, as Outlook sends it. attachments: (name, data) pairs, or (name, data, how), where
    how is "short" (the title is an 8.3 name and the real one is a property), "binary" (the data is only
    a property), "object" (an OLE object), or "message" (data is a build_tnef() of an attached item)."""
    out = TNEF_MAGIC + struct.pack("<H", 0x4D2)
    out += _tnef_attr(1, 0x00089006, struct.pack("<I", 0x00010000))      # TNEF version
    out += _tnef_attr(1, 0x00069007, struct.pack("<II", 1252, 0))         # code page
    out += _tnef_attr(1, 0x00078008, b"IPM.Microsoft Mail.Note\0")
    if subject is not None:
        out += _tnef_attr(1, 0x00018004, subject.encode("cp1252") + b"\0")
    if body is not None:
        out += _tnef_attr(1, 0x0002800C, body.encode("cp1252"))
    props = [(0x0003, 0x0E07, 1)]
    if html is not None:
        props.append((0x0102, 0x1013, html.encode()))
    if rtf is not None:
        props.append((0x0102, 0x1009, compress_rtf(rtf)))
    out += _tnef_attr(1, 0x00069003, mapi_props(props))
    for name, data, *how in attachments:
        how = how[0] if how else ""
        out += _tnef_attr(2, 0x00069002, struct.pack("<HIHHI", 1, 0xFFFFFFFF, 0, 0, 0))
        title = "ATTACH~1.BIN" if how == "short" else name
        out += _tnef_attr(2, 0x00018010, title.encode("cp1252", "replace") + b"\0")
        props = [(0x0003, 0x3705, 5 if how == "message" else 1), (0x001F, 0x3707, name)]
        if how == "message":
            props.append((0x000D, 0x3701, IID_IMESSAGE + data))
        elif how == "object":
            props.append((0x000D, 0x3701, bytes.fromhex("0b0000000000000000c0000000000046") + data))
        elif how == "binary":
            props.append((0x0102, 0x3701, data))
        else:
            out += _tnef_attr(2, 0x0006800F, data)
        out += _tnef_attr(2, 0x00069005, mapi_props(props))
    return out


def locked_zip(files) -> bytes:
    """A zip whose members are marked password-protected (the bytes themselves are not encrypted)."""
    data = bytearray(make_zip(files, zipfile.ZIP_STORED))
    at = 0
    while (at := data.find(b"PK\x03\x04", at)) >= 0:
        data[at + 6] |= 1
        at += 4
    at = 0
    while (at := data.find(b"PK\x01\x02", at)) >= 0:
        data[at + 8] |= 1
        at += 4
    return bytes(data)


# Password-protected zips from the writing side, really encrypted: the classic PKWARE method
# (APPNOTE 6.1) and WinZip's AES (AE-1 and AE-2). The classic key schedule here goes through
# zlib's CRC-32 rather than a table of its own; AES comes from zscan's ciphers, which
# test_ciphers.py checks against the standard's vectors. Zips that real tools made
# (zip_samples.py) check the rest independently.
ZIP_TIME, ZIP_DATE = 0x5A3C, 0x58A6       # 11:17:56 on 6 May 2024, as DOS writes it
_AES_STRENGTH = {"aes128": 1, "aes192": 2, "aes256": 3}


def _crc_step(crc: int, byte: int) -> int:
    """One byte of CRC-32 without the inversions zlib adds before and after."""
    return ~zlib.crc32(bytes([byte]), ~crc & 0xFFFFFFFF) & 0xFFFFFFFF


def zip_classic_encrypt(password: bytes, data: bytes) -> bytes:
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    out = bytearray()
    for i, c in enumerate(password + data):
        if i >= len(password):
            t = (k2 | 2) & 0xFFFF
            out.append(c ^ ((t * (t ^ 1)) >> 8) & 0xFF)
        k0 = _crc_step(k0, c)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = _crc_step(k2, k1 >> 24)
    return bytes(out)


def encrypt_zip(files, password, method: str = "classic", compression: int = zipfile.ZIP_DEFLATED,
                ae: int = 2, descriptor: bool = False) -> bytes:
    """A zip of files ({name: bytes}) each encrypted with password (str, UTF-8; or bytes as they
    are) by method: "classic", "aes128", "aes192" or "aes256" (AE-1 or AE-2, as ae says).
    compression: ZIP_STORED, ZIP_DEFLATED or ZIP_BZIP2; descriptor: sizes and CRC after the data
    (the classic method then checks a password against the time instead of the CRC)."""
    import hmac

    from zscan.ciphers import aes_ecb_encrypt

    key = password.encode("utf-8") if isinstance(password, str) else password
    local, central = bytearray(), bytearray()
    for name, plain in files.items():
        raw_name = name.encode()
        crc = zlib.crc32(plain)
        if compression == zipfile.ZIP_DEFLATED:
            pack = zlib.compressobj(9, zlib.DEFLATED, -15)
            packed = pack.compress(plain) + pack.flush()
        elif compression == zipfile.ZIP_BZIP2:
            import bz2
            packed = bz2.compress(plain)
        else:
            packed = plain
        seed = hashlib.sha256(raw_name + key).digest()
        if method == "classic":
            check = (ZIP_TIME >> 8) if descriptor else (crc >> 24)
            body = zip_classic_encrypt(key, seed[:11] + bytes([check]) + packed)
            kind, extra, stored_crc, version = compression, b"", crc, 20
        else:
            strength = _AES_STRENGTH[method]
            n = 8 + 8 * strength
            salt = seed[:n // 2]
            keys = hashlib.pbkdf2_hmac("sha1", key, salt, 1000, 2 * n + 2)
            counters = b"".join(i.to_bytes(16, "little") for i in range(1, len(packed) // 16 + 2))
            stream = aes_ecb_encrypt(keys[:n], counters)
            sealed = bytes(a ^ b for a, b in zip(packed, stream))
            code = hmac.new(keys[n:2 * n], sealed, hashlib.sha1).digest()[:10]
            body = salt + keys[2 * n:] + sealed + code
            kind, version = 99, 51
            extra = struct.pack("<HHH2sBH", 0x9901, 7, ae, b"AE", strength, compression)
            stored_crc = crc if ae == 1 else 0
        flags = 1 | (8 if descriptor else 0)
        offset = len(local)
        sizes = (stored_crc, len(body), len(plain))
        local += struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", version, flags, kind, ZIP_TIME, ZIP_DATE,
                             *((0, 0, 0) if descriptor else sizes), len(raw_name), len(extra))
        local += raw_name + extra + body
        if descriptor:
            local += struct.pack("<4sIII", b"PK\x07\x08", *sizes)
        central += struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, version, flags, kind, ZIP_TIME,
                               ZIP_DATE, *sizes, len(raw_name), len(extra), 0, 0, 0, 0, offset)
        central += raw_name + extra
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(files), len(files), len(central), len(local), 0)
    return bytes(local + central + end)


# ---------------------------------------------------------------- PDF

def lzw_encode(data: bytes, early: int = 1) -> bytes:
    """/LZWDecode's format: a clear code, codes of 9 to 12 bits (with EarlyChange 1 the width grows
    one code sooner), the table cleared before it fills, and the end-of-data code."""
    out, buf, bits = bytearray(), 0, 0
    width, next_code, table = 9, 258, {}

    def put(code: int) -> None:
        nonlocal buf, bits
        buf, bits = (buf << width) | code, bits + width
        while bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
        buf &= (1 << bits) - 1

    def grow() -> None:              # the reader adds an entry for each code: it widens its codes then
        nonlocal width, next_code
        next_code += 1
        if next_code + early > 1 << width and width < 12:
            width += 1

    def reset() -> None:
        nonlocal width, next_code, table
        width, next_code, table = 9, 258, {bytes([i]): i for i in range(256)}

    reset()
    put(256)
    w = b""
    for byte in data:
        wc = w + bytes([byte])
        if wc in table:
            w = wc
            continue
        put(table[w])
        table[wc] = next_code
        grow()
        if next_code >= 4000:
            put(256)
            reset()
        w = bytes([byte])
    if w:
        put(table[w])
        grow()
    put(257)
    if bits:
        out.append((buf << (8 - bits)) & 0xFF)
    return bytes(out)


def rle_encode(data: bytes) -> bytes:
    """/RunLengthDecode's format: runs of one byte and literal stretches, then 128 (the end)."""
    out, i, n = bytearray(), 0, len(data)
    while i < n:
        run = 1
        while i + run < n and run < 128 and data[i + run] == data[i]:
            run += 1
        if run > 1:
            out += bytes([257 - run, data[i]])
            i += run
            continue
        j = i + 1
        while j < n and j - i < 128 and (j + 1 >= n or data[j + 1] != data[j]):
            j += 1
        out += bytes([j - i - 1]) + data[i:j]
        i = j
    return bytes(out) + b"\x80"


PDF_ENCODERS = {
    "FlateDecode": zlib.compress, "ASCIIHexDecode": lambda d: d.hex().upper().encode() + b">",
    "ASCII85Decode": lambda d: base64.a85encode(d) + b"~>", "LZWDecode": lzw_encode,
    "RunLengthDecode": rle_encode}
PDF_ABBREVIATIONS = {"Fl": "FlateDecode", "AHx": "ASCIIHexDecode", "A85": "ASCII85Decode", "LZW": "LZWDecode",
                     "RL": "RunLengthDecode"}


def pdf_encode(data: bytes, filters=()) -> bytes:
    """data as a stream with these /Filter entries holds it (the first one is undone first)."""
    for f in reversed(filters):
        data = PDF_ENCODERS[PDF_ABBREVIATIONS.get(f, f)](data)
    return data


def pdf_stream(data: bytes, info: bytes = b"", filters=(), length=None) -> bytes:
    """A stream object's body: its dictionary (with /Filter and /Length) and its data."""
    raw = pdf_encode(data, filters)
    f = b"/Filter [" + b" ".join(b"/" + x.encode() for x in filters) + b"] " if filters else b""
    n = str(len(raw)).encode() if length is None else length
    return b"<< " + info + b" " + f + b"/Length " + n + b" >>\nstream\n" + raw + b"\nendstream"


def build_pdf(objects, root: int = 1, trailer: bytes = b"", tail: bytes = b"",
              header: bytes = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n") -> bytes:
    """A PDF file: {number: object body} (or a list numbered from 1), its cross-reference table and
    trailer, then tail (bytes after %%EOF)."""
    if not isinstance(objects, dict):
        objects = dict(enumerate(objects, 1))
    out = bytearray(header)
    offsets = {}
    for num, body in objects.items():
        offsets[num] = len(out)
        out += b"%d 0 obj\n" % num + body + b"\nendobj\n"
    size = max(objects, default=0) + 1
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for n in range(1, size):
        out += b"%010d 00000 n \n" % offsets[n] if n in offsets else b"0000000000 65535 f \n"
    out += b"trailer\n<< /Size %d /Root %d 0 R " % (size, root) + trailer + b" >>\n"
    out += b"startxref\n%d\n%%%%EOF\n" % xref
    return bytes(out) + tail


def pdf_objects(catalog: bytes = b"", objects=(), page: bytes = b"", text: bytes = b"Hello") -> dict:
    """The objects of a one-page document, {number: body}. catalog and page: more entries for those
    dictionaries; objects: more objects, {number: body} or a list numbered from 5 (1-4 are the
    catalog, page tree, page and text)."""
    objs = {1: b"<< /Type /Catalog /Pages 2 0 R " + catalog + b" >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << "
               b"/F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> " + page + b" >>",
            4: pdf_stream(b"BT /F1 24 Tf 72 700 Td (" + text + b") Tj ET", filters=("FlateDecode",))}
    objs.update(objects if isinstance(objects, dict) else enumerate(objects, 5))
    return objs


def pdf_document(catalog: bytes = b"", objects=(), page: bytes = b"", text: bytes = b"Hello", **kw) -> bytes:
    """A one-page document (see pdf_objects); kw: for build_pdf."""
    return build_pdf(pdf_objects(catalog, objects, page, text), **kw)


def object_stream(objects: dict, filters=("FlateDecode",), info: bytes = b"") -> bytes:
    """An object stream (/Type /ObjStm) holding {number: object body}."""
    header, at = [], 0
    for num, body in objects.items():
        header.append(b"%d %d" % (num, at))
        at += len(body) + 1
    head = b" ".join(header) + b"\n"
    data = head + b"\n".join(objects.values())
    return pdf_stream(data, b"/Type /ObjStm /N %d /First %d " % (len(objects), len(head)) + info, filters)


def pdf_attachment(num: int, name: bytes, data: bytes, filters=("FlateDecode",), spec: bytes = b"") -> dict:
    """An attached file as objects num (its file specification, with more entries from spec) and
    num + 1 (the /EmbeddedFile stream)."""
    return {num: b"<< /Type /Filespec /F (%s) /UF (%s) /EF << /F %d 0 R >> %s >>" % (name, name, num + 1, spec),
            num + 1: pdf_stream(data, b"/Type /EmbeddedFile", filters)}


# The standard security handler from the writing side (ISO 32000-2, 7.6.4), to make encrypted PDFs.
# It uses zscan's RC4 and AES, which test_ciphers.py checks against the standards' test vectors;
# the documents qpdf encrypted (qpdf_samples.py) check the rest independently.
PDF_ENCRYPTIONS = {     # method: (revision, /V, key bits, crypt filter method)
    "RC4-40": (2, 1, 40, None), "RC4-40-R3": (3, 2, 40, None), "RC4-128": (3, 2, 128, None), "RC4-128-CF": (4, 4, 128, "V2"),
    "AES-128": (4, 4, 128, "AESV2"), "AES-256-R5": (5, 5, 256, "AESV3"), "AES-256": (6, 5, 256, "AESV3")}
_CIPHERS = {"V2": "RC4", "AESV2": "AES-128", "AESV3": "AES-256"}
_ESCAPED = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def _pdf_strings(body: bytes, seal) -> bytes:
    """body (a dictionary or other value) with each string in it, (literal) or <hex>, replaced by
    <seal(its bytes)>."""
    out, i = bytearray(), 0
    while i < len(body):
        if body.startswith((b"<<", b">>"), i):
            out += body[i:i + 2]
            i += 2
        elif body[i:i + 1] == b"<":
            end = body.index(b">", i)
            digits = bytes(c for c in body[i + 1:end] if c not in b" \t\r\n")
            out += b"<" + seal(bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode())).hex().encode() + b">"
            i = end + 1
        elif body[i:i + 1] == b"(":
            raw, depth, i = bytearray(), 1, i + 1
            while True:
                c = body[i:i + 1]
                if c == b"\\":
                    octal = re.match(rb"[0-7]{1,3}", body[i + 1:i + 4])
                    if octal:
                        raw.append(int(octal.group(), 8) & 0xFF)
                        i += 1 + len(octal.group())
                        continue
                    raw += _ESCAPED.get(body[i + 1:i + 2], body[i + 1:i + 2])
                    i += 2
                    continue
                depth += {b"(": 1, b")": -1}.get(c, 0)
                i += 1
                if depth == 0:
                    break
                raw += c
            out += b"<" + seal(bytes(raw)).hex().encode() + b">"
        else:
            out += body[i:i + 1]
            i += 1
    return bytes(out)


def encrypt_pdf(objects, method: str = "AES-256", user: bytes = b"", owner: bytes | None = b"owner",
                trailer: bytes = b"", metadata: bool = True, strings: str | None = None, files: str | None = None,
                plain=(), gens=None, file_id: bytes = b"\x8f\x03" * 8, **kw) -> bytes:
    """A PDF of objects ({number: body}, as for build_pdf) encrypted with method (see
    PDF_ENCRYPTIONS), the /Encrypt dictionary being the object after the last. owner=None: no owner
    password (before AES-256, the user password is then the owner password too). strings, files: a
    crypt filter method ("V2", "AESV2", "AESV3") or "Identity" for strings or for attached files
    instead (revision 4 and later); plain: objects whose stream data is not encrypted (they name a
    crypt filter of their own); metadata=False: metadata streams are not encrypted either; gens:
    {number: generation} for objects of a later generation than 0 (at most 9)."""
    gens = gens or {}
    from zscan.ciphers import aes_cbc_encrypt, rc4
    from zscan.pdfcrypt import PAD, _hash_r6

    revision, v, bits, cfm = PDF_ENCRYPTIONS[method]
    n, p = bits // 8, -3392

    def pad(password):
        return (password + PAD)[:32]

    if revision <= 4:
        digest = hashlib.md5(pad(user if owner is None else owner)).digest()
        for _ in range(50 if revision >= 3 else 0):
            digest = hashlib.md5(digest).digest()
        o = pad(user)
        for i in range(20) if revision >= 3 else (0,):
            o = rc4(bytes(b ^ i for b in digest[:n]), o)
        digest = hashlib.md5(pad(user) + o + struct.pack("<i", p) + file_id
                             + (b"" if revision < 4 or metadata else b"\xff" * 4)).digest()
        for _ in range(50 if revision >= 3 else 0):
            digest = hashlib.md5(digest[:n]).digest()
        key = digest[:n]
        if revision == 2:
            u = rc4(key, PAD)
        else:
            u = rc4(key, hashlib.md5(PAD + file_id).digest())
            for i in range(1, 20):
                u = rc4(bytes(b ^ i for b in key), u)
            u += bytes(16)
        settings = b"/O <%s> /U <%s>" % (o.hex().encode(), u.hex().encode())
    else:
        key = hashlib.sha256(b"file key " + method.encode()).digest()

        def digest(password, salt, udata=b""):
            return hashlib.sha256(password + salt + udata).digest() if revision == 5 else _hash_r6(password, salt, udata)

        u = digest(user, b"uvalsalt") + b"uvalsalt" + b"ukeysalt"
        owner = user if owner is None else owner
        o = digest(owner, b"ovalsalt", u) + b"ovalsalt" + b"okeysalt"
        ue = aes_cbc_encrypt(digest(user, b"ukeysalt"), bytes(16), key)
        oe = aes_cbc_encrypt(digest(owner, b"okeysalt", u), bytes(16), key)
        perms = aes_cbc_encrypt(key, bytes(16), struct.pack("<i", p) + b"\xff" * 4 + (b"T" if metadata else b"F")
                                + b"adb" + bytes(4))
        settings = b"/O <%s> /U <%s> /OE <%s> /UE <%s> /Perms <%s>" % tuple(x.hex().encode() for x in (o, u, oe, ue, perms))

    def seal(data: bytes, num: int, cipher: str) -> bytes:
        if cipher == "Identity":
            return data
        if cipher == "AES-256":
            k = key
        else:
            k = hashlib.md5(key + num.to_bytes(3, "little") + gens.get(num, 0).to_bytes(2, "little")
                            + (b"sAlT" if cipher == "AES-128" else b"")).digest()[:min(n + 5, 16)]
        if cipher == "RC4":
            return rc4(k, data)
        iv = hashlib.md5(b"iv %d %d" % (num, len(data))).digest()
        fill = 16 - len(data) % 16
        return iv + aes_cbc_encrypt(k, iv, data + bytes([fill]) * fill)

    default = _CIPHERS.get(cfm, "RC4")
    for_strings = _CIPHERS.get(strings, strings) or default
    for_files = _CIPHERS.get(files, files) or default
    out = {}
    for num, body in objects.items():
        m = re.search(rb">>\s*stream\r?\n", body)
        head = body[:m.end()] if m else body
        head = _pdf_strings(head, lambda s, num=num: seal(s, num, for_strings))
        if m:
            data = body[m.end():body.rindex(b"\nendstream")]
            if num not in plain and b"/Type /XRef" not in head and not (b"/Type /Metadata" in head and not metadata):
                data = seal(data, num, for_files if b"/Type /EmbeddedFile" in head else default)
            head = re.sub(rb"/Length \d+(?= )", b"/Length %d" % len(data), head)
            body = head + data + b"\nendstream"
        else:
            body = head
        out[num] = body
    if revision <= 3:
        crypt = b"/Filter /Standard /V %d /R %d /Length %d " % (v, revision, bits)
    else:
        filters = {b"StdCF": cfm}
        named = {}
        for which, choice in ((b"StrF", strings), (b"EFF", files)):
            if choice == "Identity":
                named[which] = b"Identity"
            elif choice:
                filters[which + b"CF"] = choice
                named[which] = which + b"CF"
        table = b" ".join(b"/%s << /CFM /%s /AuthEvent /DocOpen /Length %d >>" % (name, c.encode(), n)
                          for name, c in filters.items())
        crypt = (b"/Filter /Standard /V %d /R %d /Length %d /CF << %s >> /StmF /StdCF /StrF /%s "
                 % (v, revision, bits, table, named.get(b"StrF", b"StdCF")))
        if b"EFF" in named:
            crypt += b"/EFF /%s " % named[b"EFF"]
        if not metadata:
            crypt += b"/EncryptMetadata false "
    number = max(out) + 1
    out[number] = b"<< " + crypt + settings + b" /P %d >>" % p
    ids = b"<%s>" % file_id.hex().encode()
    data = build_pdf(out, trailer=b"/Encrypt %d 0 R /ID [%s %s] " % (number, ids, ids) + trailer, **kw)
    for num, gen in gens.items():
        data = data.replace(b"\n%d 0 obj\n" % num, b"\n%d %d obj\n" % (num, gen), 1)
    return data


# ---------------------------------------------------------------- pictures, sound, video, fonts
# Laid out the way each format is, so that ZScan can tell what they are and where they end; the
# pictures and sounds in them are a few bytes of nothing.

def png_chunk(ctype: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body))


def build_png(chunks=(), pixels: bytes | None = None) -> bytes:
    """A 2x2 PNG; chunks: more (type, body) chunks before the picture data."""
    raw = pixels if pixels is not None else b"\0\x80\x80\x80\x80\x80\x80" * 2
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + b"".join(png_chunk(t, b) for t, b in chunks) + png_chunk(b"IDAT", zlib.compress(raw))
            + png_chunk(b"IEND", b""))


def jpeg_segment(marker: int, body: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(body) + 2) + body


def build_jpeg(exif: bytes = b"", comment: bytes = b"", scans: int = 1) -> bytes:
    """A JPEG's markers in order. exif: an APP1 body (a thumbnail in it has its own start and end
    markers); scans > 1 makes it progressive. The compressed data has stuffed 0xFF bytes and a
    restart marker in it, as real ones do."""
    out = b"\xff\xd8" + jpeg_segment(0xE0, b"JFIF\0\1\1\0\0\1\0\1\0\0")
    if exif:
        out += jpeg_segment(0xE1, b"Exif\0\0" + exif)
    if comment:
        out += jpeg_segment(0xFE, comment)
    out += jpeg_segment(0xDB, bytes(65)) + jpeg_segment(0xC2 if scans > 1 else 0xC0, b"\x08\0\x02\0\x02\x01\x01\x11\0")
    for _ in range(scans):
        out += (jpeg_segment(0xC4, bytes(17) + b"\0") + jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
                + b"\x12\x34\xff\x00\x56" + b"\xff\xd0" + b"\x78\xff\x00\x9a")
    return out + b"\xff\xd9"


def _gif_blocks(data: bytes) -> bytes:
    return b"".join(bytes([len(data[i:i + 255])]) + data[i:i + 255] for i in range(0, len(data), 255)) + b"\0"


def build_gif(frames: int = 1, comment: bytes = b"") -> bytes:
    out = b"GIF89a" + struct.pack("<HHBBB", 2, 2, 0x80, 0, 0) + b"\0\0\0\xff\xff\xff"
    if comment:
        out += b"\x21\xfe" + _gif_blocks(comment)
    for _ in range(frames):
        out += b"\x21\xf9\x04\x00\x0a\x00\x00\x00"
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, 2, 2, 0) + b"\x02" + _gif_blocks(b"\x44\x01")
    return out + b"\x3b"


def riff(form: bytes, chunks=(), magic: bytes = b"RIFF") -> bytes:
    """A RIFF file (WAV, AVI, WebP, animated cursor) of (id, data) chunks."""
    e = ">" if magic == b"RIFX" else "<"
    body = form + b"".join(cid + struct.pack(e + "I", len(d)) + d + b"\0" * (len(d) & 1) for cid, d in chunks)
    return magic + struct.pack(e + "I", len(body)) + body


def build_wav(samples: bytes = bytes(64)) -> bytes:
    return riff(b"WAVE", [(b"fmt ", struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)), (b"data", samples)])


def build_bmp() -> bytes:
    pixels = bytes(16)
    dib = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return b"BM" + struct.pack("<IHHI", 14 + len(dib) + len(pixels), 0, 0, 14 + len(dib)) + dib + pixels


def build_ico() -> bytes:
    picture = build_png()
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 2, 2, 0, 0, 1, 32, len(picture), 22) + picture


def box(btype: bytes, body: bytes = b"") -> bytes:
    """One box of an ISO media file (MP4, MOV, HEIC ...)."""
    return struct.pack(">I", 8 + len(body)) + btype + body


def build_mp4(brand: bytes = b"isom", compatible=(b"isom", b"mp41"), mdat: bytes = bytes(64)) -> bytes:
    return (box(b"ftyp", brand + b"\0\0\2\0" + b"".join(compatible)) + box(b"moov", box(b"mvhd", bytes(100)))
            + box(b"mdat", mdat))


def _ebml(eid: bytes, body: bytes) -> bytes:
    return eid + b"\x01" + len(body).to_bytes(7, "big") + body     # an 8-byte size


def build_mkv(doctype: bytes = b"webm") -> bytes:
    header = _ebml(b"\x1a\x45\xdf\xa3", b"\x42\x82" + bytes([0x80 | len(doctype)]) + doctype)
    return header + _ebml(b"\x18\x53\x80\x67", _ebml(b"\x15\x49\xa9\x66", bytes(16)))


def ogg_page(payload: bytes, serial: int = 1, seq: int = 0, flags: int = 0) -> bytes:
    lacing = bytes([255] * (len(payload) // 255) + [len(payload) % 255])
    return (b"OggS\0" + bytes([flags]) + struct.pack("<qIII", 0, serial, seq, 0) + bytes([len(lacing)])
            + lacing + payload)


def build_ogg() -> bytes:
    return ogg_page(b"\x01vorbis" + bytes(22), flags=2) + ogg_page(bytes(300), seq=1, flags=4)


def mp3_frames(count: int = 4) -> bytes:
    """MPEG-1 layer III frames, 128 kbit/s at 44.1 kHz: 417 bytes each."""
    return (b"\xff\xfb\x90\x00" + bytes(413)) * count


def id3_tag(body: bytes = b"TIT2\0\0\0\x05\0\0\x00Song") -> bytes:
    n = len(body)
    return b"ID3\x03\x00\x00" + bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F]) + body


def build_asf() -> bytes:
    header = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c") + struct.pack("<QIBB", 30, 0, 1, 2)
    data = bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c") + struct.pack("<Q", 24 + 26) + bytes(26)
    return header + data


def build_flv() -> bytes:
    tag = b"\x09" + (5).to_bytes(3, "big") + bytes(7) + bytes(5)
    return b"FLV\x01\x05\0\0\0\x09" + bytes(4) + tag + struct.pack(">I", len(tag))


def build_swf(kind: bytes = b"CWS") -> bytes:
    body = b"\x78\x00\x05\x5f\x00\x00\x0f\xa0\x00\x00\x18\x01\x00" + bytes(40) + b"\x40\x00\x00\x00"
    size = struct.pack("<I", 8 + len(body))
    if kind == b"FWS":
        return b"FWS\x0a" + size + body
    if kind == b"ZWS":
        import lzma
        packed = lzma.compress(body, lzma.FORMAT_ALONE)
        return b"ZWS\x0d" + size + struct.pack("<I", len(packed) - 13) + packed[:5] + packed[13:]
    return b"CWS\x0a" + size + zlib.compress(body)


def build_font(magic: bytes = b"\0\1\0\0", base: int = 0) -> bytes:
    """A TrueType (or with OTTO an OpenType) font: the table directory, then its tables. base: where
    the font starts in its file (in a collection, table offsets count from the file's start)."""
    tables = [(b"OS/2", bytes(96)), (b"cmap", bytes(20)), (b"head", bytes(54)), (b"name", bytes(6))]
    n = len(tables)
    search = 16 * (1 << (n.bit_length() - 1))
    out = magic + struct.pack(">HHHH", n, search, n.bit_length() - 1, n * 16 - search)
    at, body = 12 + 16 * n, b""
    for tag, data in tables:
        out += struct.pack(">4sIII", tag, 0, base + at + len(body), len(data))
        body += data + bytes(-len(data) % 4)
    return out + body


def build_pfb() -> bytes:
    text = b"%!PS-AdobeFont-1.0: Test 001\n/FontName /Test def\ncurrentfile eexec\n"
    binary = bytes(range(256)) * 2
    return (b"\x80\x01" + struct.pack("<I", len(text)) + text + b"\x80\x02" + struct.pack("<I", len(binary))
            + binary + b"\x80\x03")


# ---------------------------------------------------------------- encrypted Office documents
#
# Encrypted as Office does it (MS-OFFCRYPTO, MS-XLS 2.2.10). Checked against msoffcrypto-tool and
# LibreOffice, which open what these write; tests/office_samples.py holds files those tools wrote.

OFFICE_SPINS = 1000     # hash rounds of the test documents' password keys (Office uses 100,000)
XLS_PLAIN_RECORDS = {0x0809, 0x002F, 0x0194, 0x0195, 0x00E1, 0x0196, 0x0138}   # never encrypted


def _random(seed: bytes):
    """Repeatable random bytes: n -> bytes."""
    state = [hashlib.sha256(seed).digest(), 0]

    def take(n: int) -> bytes:
        out = b""
        while len(out) < n:
            state[1] += 1
            out += hashlib.sha256(state[0] + state[1].to_bytes(4, "little")).digest()
        return out[:n]
    return take


def _office_hash(password: str, salt: bytes, spins: int, hash_new) -> bytes:
    h = hash_new(salt + password.encode("utf-16-le")).digest()
    for i in range(spins):
        h = hash_new(struct.pack("<I", i) + h).digest()
    return h


def _pad16(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 16)


def _iv16(value: bytes) -> bytes:
    return (value + b"\x36" * 16)[:16]


def agile_info(package: bytes, password: str, *, hash_name: str = "SHA512", key_bits: int = 256,
               spins: int = OFFICE_SPINS, salt_size: int = 16, before: bytes = b"", seed: bytes = b"") -> tuple:
    """The EncryptionInfo and EncryptedPackage streams of Agile encryption (2.3.4.10), with the
    data integrity HMAC (2.3.4.14). before: XML put ahead of the settings (decoys, comments)."""
    import hmac

    from zscan.ciphers import aes_cbc_encrypt
    hash_new = getattr(hashlib, hash_name.lower().replace("-", ""))
    size, n = hash_new().digest_size, key_bits // 8
    rnd = _random(seed + package + password.encode() + hash_name.encode())
    key_salt, pw_salt, secret, verifier, hmac_key = rnd(salt_size), rnd(salt_size), rnd(n), rnd(salt_size), rnd(size)
    h = _office_hash(password, pw_salt, spins, hash_new)

    def wrapped(block: str, data: bytes) -> bytes:
        k = (hash_new(h + bytes.fromhex(block)).digest() + b"\x36" * n)[:n]
        return aes_cbc_encrypt(k, _iv16(pw_salt), _pad16(data))
    body = b"".join(aes_cbc_encrypt(secret, _iv16(hash_new(key_salt + struct.pack("<I", i)).digest()),
                                    _pad16(package[at:at + 4096]))
                    for i, at in enumerate(range(0, len(package), 4096)))
    encrypted = struct.pack("<Q", len(package)) + body
    hmac_value = hmac.new(hmac_key, encrypted, hash_new).digest()

    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode()

    def integrity(block: str, data: bytes) -> str:
        return b64(aes_cbc_encrypt(secret, _iv16(hash_new(key_salt + bytes.fromhex(block)).digest()), _pad16(data)))
    common = (f'saltSize="{salt_size}" blockSize="16" keyBits="{key_bits}" hashSize="{size}" cipherAlgorithm="AES" '
              f'cipherChaining="ChainingModeCBC" hashAlgorithm="{hash_name}"')
    xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<encryption '
           'xmlns="http://schemas.microsoft.com/office/2006/encryption" '
           'xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password" '
           'xmlns:c="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">').encode() + before + (
        f'<keyData {common} saltValue="{b64(key_salt)}"/>'
        f'<dataIntegrity encryptedHmacKey="{integrity("5fb2ad010cb9e1f6", hmac_key)}" '
        f'encryptedHmacValue="{integrity("a0677f02b22c8433", hmac_value)}"/>'
        '<keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
        f'<p:encryptedKey spinCount="{spins}" {common} saltValue="{b64(pw_salt)}" '
        f'encryptedVerifierHashInput="{b64(wrapped("fea7d2763b4b9e79", verifier))}" '
        f'encryptedVerifierHashValue="{b64(wrapped("d7aa0f6d3061344e", hash_new(verifier).digest()))}" '
        f'encryptedKeyValue="{b64(wrapped("146e0be7abacd0d6", secret))}"/>'
        '</keyEncryptor></keyEncryptors></encryption>').encode()
    return struct.pack("<HHI", 4, 4, 0x40) + xml, encrypted


def standard_info(package: bytes, password: str, *, key_bits: int = 128, seed: bytes = b"") -> tuple:
    """The EncryptionInfo and EncryptedPackage streams of Standard encryption (2.3.4.5): AES-ECB, a
    SHA-1 key of 50,000 rounds, as Office 2007 and LibreOffice write it."""
    from zscan.ciphers import aes_ecb_encrypt
    rnd = _random(seed + package + password.encode() + b"standard")
    salt, verifier = rnd(16), rnd(16)
    h = hashlib.sha1(_office_hash(password, salt, 50_000, hashlib.sha1) + bytes(4)).digest().ljust(64, b"\0")
    key = (hashlib.sha1(bytes(b ^ 0x36 for b in h)).digest()
           + hashlib.sha1(bytes(b ^ 0x5C for b in h)).digest())[:key_bits // 8]
    csp = "Microsoft Enhanced RSA and AES Cryptographic Provider".encode("utf-16-le") + b"\0\0"
    alg = {128: 0x660E, 192: 0x660F, 256: 0x6610}[key_bits]
    header = struct.pack("<8I", 0x24, 0, alg, 0x8004, key_bits, 0x18, 0, 0) + csp
    info = (struct.pack("<HHII", 4, 2, 0x24, len(header)) + header + struct.pack("<I", 16) + salt
            + aes_ecb_encrypt(key, verifier) + struct.pack("<I", 20)
            + aes_ecb_encrypt(key, hashlib.sha1(verifier).digest().ljust(32, b"\0")))
    return info, struct.pack("<Q", len(package)) + aes_ecb_encrypt(key, _pad16(package))


def encrypt_office(package: bytes, password: str, method: str = "agile", **kw) -> bytes:
    """An Office 2007+ document (package: its zip) encrypted with password: an OLE file with the
    streams EncryptionInfo and EncryptedPackage. method: "agile" or "standard"; kw as for
    agile_info or standard_info."""
    info, encrypted = (standard_info if method == "standard" else agile_info)(package, password, **kw)
    return build_cfb({"EncryptionInfo": info, "EncryptedPackage": encrypted})


def encrypt_workbook(stream: bytes, password: str, method: str = "rc4", key_bits: int = 128) -> bytes:
    """A BIFF8 Workbook stream encrypted as Excel 97-2003 does it: a FilePass record after BOF, then
    each record's data RC4-encrypted with the key stream at its place in the stream, the key changing
    every 1024 bytes (record headers, the records that are never encrypted and the stream position
    BoundSheet8 starts with stay as they are). method: "rc4" (MD5 key, MS-OFFCRYPTO 2.3.6) or
    "cryptoapi" (SHA-1 key of key_bits, 2.3.5)."""
    from zscan.ciphers import rc4
    rnd = _random(stream + password.encode() + method.encode())
    salt, verifier = rnd(16), rnd(16)
    if method == "rc4":
        base = hashlib.md5((hashlib.md5(password.encode("utf-16-le")).digest()[:5] + salt) * 16).digest()[:5]

        def key(block: int) -> bytes:
            return hashlib.md5(base + struct.pack("<I", block)).digest()
        settings = struct.pack("<HHH", 1, 1, 1) + salt + rc4(key(0), verifier + hashlib.md5(verifier).digest())
    else:
        n = key_bits // 8
        h0 = hashlib.sha1(salt + password.encode("utf-16-le")).digest()

        def key(block: int) -> bytes:
            k = hashlib.sha1(h0 + struct.pack("<I", block)).digest()[:n]
            return k + bytes(11) if n == 5 else k
        check = rc4(key(0), verifier + hashlib.sha1(verifier).digest())
        csp = "Microsoft Enhanced Cryptographic Provider v1.0".encode("utf-16-le") + b"\0\0"
        header = struct.pack("<8I", 0x04, 0, 0x6801, 0x8004, key_bits, 1, 0, 0) + csp
        settings = (struct.pack("<HHHII", 1, 4, 2, 0x04, len(header)) + header + struct.pack("<I", 16) + salt
                    + check[:16] + struct.pack("<I", 20) + check[16:])
    bof = 4 + struct.unpack_from("<H", stream, 2)[0]
    plain = stream[:bof] + biff_record(0x002F, settings) + stream[bof:]
    flat = b"".join(rc4(key(b), plain[at:at + 1024]) for b, at in enumerate(range(0, len(plain), 1024)))
    out, pos = bytearray(plain), 0
    while pos + 4 <= len(plain):
        rtype, size = struct.unpack_from("<HH", plain, pos)
        start, end = pos + 4 + (4 if rtype == 0x0085 else 0), min(pos + 4 + size, len(plain))
        if rtype not in XLS_PLAIN_RECORDS and start < end:
            out[start:end] = flat[start:end]
        pos += 4 + size
    return bytes(out)


def encrypted_doc() -> bytes:
    """A Word 97-2003 document marked encrypted (FibBase.fEncrypted)."""
    fib = b"\xec\xa5" + struct.pack("<HHHHH", 0xC1, 0, 0x409, 0, 0x0100)
    return build_cfb({"WordDocument": fib.ljust(4096, b"\0"), "1Table": b"\0" * 512})


def encrypted_ppt(token: bool = True, summary: bool = False) -> bytes:
    """A PowerPoint 97-2003 presentation marked encrypted: by its CurrentUserAtom's header token, or
    by an EncryptedSummary stream."""
    atom = struct.pack("<HHI", 0, 0x0FF6, 20) + struct.pack("<I", 20) + (
        b"\xdf\xc4\xd1\xf3" if token else b"\x5f\xc0\x91\xe3") + b"\0" * 16
    tree = {"PowerPoint Document": b"\0" * 512, "Current User": atom}
    if summary:
        tree["EncryptedSummary"] = b"\0" * 64
    return build_cfb(tree)


# ---------------------------------------------------------------- Word fields (DDE)

WORD_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def field_runs(*instruction, result: str = "", dirty: bool = False, prefix: str = "w") -> str:
    """WordprocessingML for a field written as runs: begin, the instruction (each string its own
    w:instrText; one starting with "<" is put in as it is, a nested field say), separate, result, end."""
    p, d = prefix, f' {prefix}:dirty="true"' if dirty else ""
    out = f'<{p}:r><{p}:fldChar {p}:fldCharType="begin"{d}/></{p}:r>'
    for part in instruction:
        out += part if part.startswith("<") else (
            f'<{p}:r><{p}:instrText xml:space="preserve">{_xml_escape(part)}</{p}:instrText></{p}:r>')
    out += f'<{p}:r><{p}:fldChar {p}:fldCharType="separate"/></{p}:r>'
    if result:
        out += f"<{p}:r><{p}:t>{_xml_escape(result)}</{p}:t></{p}:r>"
    return out + f'<{p}:r><{p}:fldChar {p}:fldCharType="end"/></{p}:r>'


def field_simple(instruction: str, result: str = "") -> str:
    inner = f"<w:r><w:t>{_xml_escape(result)}</w:t></w:r>" if result else ""
    return f'<w:fldSimple w:instr="{_xml_escape(instruction)}">{inner}</w:fldSimple>'


def word_body(body: str, prefix: str = "w") -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><{prefix}:document xmlns:{prefix}="{W_NS}">'
            f"<{prefix}:body><{prefix}:p>{body}</{prefix}:p></{prefix}:body></{prefix}:document>").encode()


def build_docx(body: str = "", parts: dict | None = None, main: str = "word/document.xml",
               types: dict | None = None, prefix: str = "w") -> bytes:
    """A .docx whose main document (named main) holds body, WordprocessingML for one paragraph.
    types maps more part names to their content types, as [Content_Types].xml declares them."""
    return build_ooxml({"_rels/.rels": rels(("officeDocument", main, False)), main: word_body(body, prefix), **(parts or {})},
                       {main: WORD_MAIN, **(types or {})})


def build_word97(*pieces, table: str = "1Table", encrypted: bool = False, prc: bytes = b"",
                 order: list | None = None, nfib: int = 0xC1, fc_clx: int = 16, clx: bytes | None = None,
                 stream: str | None = None, pairs: int = 0x5D) -> bytes:
    """A Word 97-2003 document (MS-DOC): a FIB, the text, and a piece table in the table stream.
    Each piece is text, or (text, wide): 8-bit pieces are kept at fc / 2 with fCompressed set, wide
    ones in UTF-16. order lists where each piece goes in the stream (Word's fast saves append), and
    prc is formatting put before the piece table. Field characters (0x13 0x14 0x15) in the text
    make fields. For damaged documents: nfib, where the FIB says the piece table is (fc_clx), the
    piece table itself (clx), the name the table stream is written under (stream), and how many
    offsets the FIB says it has (pairs)."""
    pieces = [(p, False) if isinstance(p, str) else p for p in pieces]
    flags = (0x0200 if table == "1Table" else 0) | (0x0100 if encrypted else 0)
    fib = struct.pack("<HHHHHHHIBBHHII", 0xA5EC, nfib, 0, 0x409, 0, flags, 0xBF, 0, 0, 0, 0, 0, 0, 0)
    fib += struct.pack("<H", 14) + bytes(28) + struct.pack("<H", 22) + bytes(88) + struct.pack("<H", pairs)
    rgfclcb = bytearray(0x5D * 8)
    body, fcs = bytearray(), [0] * len(pieces)
    base = 1024
    for i in (order or range(len(pieces))):
        text, wide = pieces[i]
        while len(body) % 2:
            body += b"\0"
        if wide:
            fcs[i] = base + len(body)
            body += text.encode("utf-16-le")
        else:
            fcs[i] = ((base + len(body)) * 2) | 0x40000000
            body += text.encode("cp1252")
    cps = [0]
    for text, _wide in pieces:
        cps.append(cps[-1] + len(text))
    plc = struct.pack(f"<{len(cps)}I", *cps) + b"".join(struct.pack("<HIH", 0, fc, 0) for fc in fcs)
    if clx is None:
        clx = (b"\x01" + struct.pack("<h", len(prc)) + prc if prc else b"") + b"\x02" + struct.pack("<I", len(plc)) + plc
    struct.pack_into("<II", rgfclcb, 33 * 8, fc_clx, len(clx))      # fcClx, lcbClx
    fib += bytes(rgfclcb) + struct.pack("<H", 0)
    word = fib.ljust(base, b"\0") + bytes(body)
    return build_cfb({"WordDocument": word.ljust(4096, b"\0"), stream or table: (b"\0" * 16 + clx).ljust(512, b"\0")})


# ---------------------------------------------------------------- Excel workbooks

SHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_SHEET_TYPES = "application/vnd.openxmlformats-officedocument.spreadsheetml."
_REL_TYPES = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
_MS_REL_TYPES = "http://schemas.microsoft.com/office/2006/relationships/"
START_CODES = {"Auto_Open": 1, "Auto_Close": 2, "Auto_Activate": 10, "Auto_Deactivate": 11}    # built-in names in .xls


def biff12_record(kind: int, body: bytes = b"") -> bytes:
    """A record of an .xlsb part (MS-XLSB 2.1.4): its type and its size, 7 bits to a byte, and its body."""
    out, n = bytes([kind]) if kind < 0x80 else bytes([kind & 0x7F | 0x80, kind >> 7]), len(body)
    while n >= 0x80:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n]) + body


def wide_string(text: str | None) -> bytes:
    """An XLWideString, or a null one for None."""
    return b"\xff\xff\xff\xff" if text is None else struct.pack("<I", len(text)) + text.encode("utf-16-le")


def xlsx_link(service: str, topic: str, prefix: str = "") -> bytes:
    """An external link part with a DDE link, as Excel writes it (service and topic are XML text)."""
    p = prefix and prefix + ":"
    return (f'<?xml version="1.0" encoding="UTF-8"?><{p}externalLink xmlns{prefix and ":" + prefix}="{SHEET_NS}"><{p}ddeLink '
            f'ddeService="{service}" ddeTopic="{topic}"><{p}ddeItems><{p}ddeItem name="A1" advise="1"/></{p}ddeItems>'
            f"</{p}ddeLink></{p}externalLink>").encode()


def xlsb_link(service: str, topic: str, kind: int = 1) -> bytes:
    """The same in an .xlsb: BrtBeginSupBook, whose kind is 0 for a workbook, 1 for DDE and 2 for an OLE link."""
    return (biff12_record(0x168, struct.pack("<H", kind) + wide_string(service) + wide_string(topic))
            + biff12_record(0x241, wide_string("A1")) + biff12_record(0x24C))


def _workbook_part(ext: str, sheets, names) -> bytes:
    if ext == "xlsb":
        return (biff12_record(0x83) + biff12_record(0x8F)
                + b"".join(biff12_record(0x9C, struct.pack("<II", state, i) + wide_string(f"rId{i}") + wide_string(name))
                           for i, (name, state, _) in enumerate(sheets, 1)) + biff12_record(0x90)
                + b"".join(biff12_record(0x27, struct.pack("<IBI", 0x20 if n in START_CODES else 0, 0, 0xFFFFFFFF)
                                         + wide_string(n) + bytes(12)) for n in names) + biff12_record(0x84))
    state = ("", ' state="hidden"', ' state="veryHidden"')
    return (f'<?xml version="1.0"?><workbook xmlns="{SHEET_NS}" xmlns:r="{_REL_TYPES[:-1]}"><sheets>'
            + "".join(f'<sheet name="{name}" sheetId="{i}"{state[hide]} r:id="rId{i}"/>' for i, (name, hide, _) in enumerate(sheets, 1))
            + "</sheets><definedNames>" + "".join(f'<definedName name="{"_xlnm." if n in START_CODES else ""}{n}">Macro1!$A$1'
                                                  "</definedName>" for n in names) + "</definedNames></workbook>").encode()


def _biff_name(name: str, version: int) -> bytes:
    """A Lbl record (defined name): Excel's own names are kept as a code."""
    code = START_CODES.get(name)
    text = bytes([code]) if code else name.encode("latin-1")
    head = struct.pack("<HBBHHHBBBB", 0x20 if code else 0, 0, len(text), 0, 0, 0, 0, 0, 0, 0)
    return biff_record(0x0018, head + (b"\0" if version == 0x600 else b"") + text)


def biff_link(service: str, topic: str, version: int = 0x600, ole: bool = False) -> bytes:
    """A DDE link (or, when ole, a linked object) in an .xls: the record that names it and one item."""
    text = f"{service}\x03{topic}"
    if version == 0x600:
        wide = not text.isascii()
        link = biff_record(0x01AE, struct.pack("<HHB", 0, len(text), wide) + text.encode("utf-16-le" if wide else "ascii"))
    else:
        link = biff_record(0x0017, bytes([len(text)]) + text.encode("cp1252"))
    return link + biff_record(0x0023, struct.pack("<HIBB", 0x7FF0 if ole else 0x7FE2, 0, 2, 0) + b"A1")


def biff_workbook(sheets, names=(), links=(), version: int = 0x600, more: bytes = b"", inside: bytes = b"") -> bytes:
    """A Workbook stream (BIFF8), or a Book stream when version is 0x500 (Excel 5.0/95), with the records
    `more` added to its first part. Each sheet has its own part, whose place its record in the list gives,
    and there the records `inside`."""
    kinds = {"worksheet": 0, "macrosheet": 1, "intlmacrosheet": 1}
    head = biff_record(0x0809, struct.pack("<HHHHII", version, 5, 0, 0, 0, 0)[:16 if version == 0x600 else 8])
    head += b"".join(_biff_name(n, version) for n in names) + b"".join(biff_link(*link, version) for link in links) + more
    size = len(head) + sum(4 + (8 if version == 0x600 else 7) + len(name) for name, _, _ in sheets) + 4
    out, parts = head, b""
    for name, state, kind in sheets:
        body = struct.pack("<IBBB", size + len(parts), state, kinds[kind], len(name))
        out += biff_record(0x0085, body + (b"\0" if version == 0x600 else b"") + name.encode("latin-1"))
        parts += (biff_record(0x0809, struct.pack("<HHHH", version, 0x40 if kinds[kind] else 0x10, 0, 0)) + inside
                  + biff_record(0x000A, b""))
    return out + biff_record(0x000A, b"") + parts


def build_workbook(ext: str, sheets=(("Sheet1", 0, "worksheet"),), names=(), links=()) -> bytes:
    """The same workbook in each of Excel's formats: "xlsx", "xlsm", "xlsb", "xls" (Excel 97-2003) and "xls5"
    (.xls, Excel 5.0/95). sheets are (name, state, kind): state 0 is visible, 1 hidden, 2 very hidden, and
    kind is "worksheet", "macrosheet" or "intlmacrosheet". names are defined names, links DDE links
    (service, topic)."""
    if ext in ("xls", "xls5"):
        version, stream = (0x600, "Workbook") if ext == "xls" else (0x500, "Book")
        return build_cfb({stream: biff_workbook(sheets, names, links, version).ljust(4096, b"\0")})
    binary = ext == "xlsb"
    suffix = "bin" if binary else "xml"
    main = {"xlsb": "application/vnd.ms-excel.sheet.binary.macroEnabled.main", "xlsx": _SHEET_TYPES + "sheet.main+xml",
            "xlsm": "application/vnd.ms-excel.sheet.macroEnabled.main+xml"}[ext]
    parts, types, targets = {}, {}, []
    for i, (_, _, kind) in enumerate(sheets, 1):
        folder = "worksheets" if kind == "worksheet" else "macrosheets"
        name = f"{folder}/{'intl' if kind.startswith('intl') else ''}sheet{i}.{suffix}"
        parts["xl/" + name] = b"" if binary else f'<?xml version="1.0"?><{kind} xmlns="{SHEET_NS}"/>'.encode()
        types["xl/" + name] = (f"application/vnd.ms-excel.{kind}{'' if binary else '+xml'}" if kind != "worksheet" or binary
                               else _SHEET_TYPES + "worksheet+xml")
        rel = _REL_TYPES + kind if kind == "worksheet" else _MS_REL_TYPES + {"macrosheet": "xlMacrosheet"}.get(kind, "xlIntlMacrosheet")
        targets.append((rel, name))
    for i, (service, topic) in enumerate(links, 1):
        name = f"externalLinks/externalLink{i}.{suffix}"
        parts["xl/" + name] = xlsb_link(service, topic) if binary else xlsx_link(service, topic)
        types["xl/" + name] = "application/vnd.ms-excel.externalLink" if binary else _SHEET_TYPES + "externalLink+xml"
        targets.append((_REL_TYPES + "externalLink", name))
    relationships = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                     + "".join(f'<Relationship Id="rId{i}" Type="{t}" Target="{n}"/>' for i, (t, n) in enumerate(targets, 1))
                     + "</Relationships>").encode()
    return make_zip({"[Content_Types].xml": content_types(types if binary else {f"xl/workbook.{suffix}": main, **types},
                                                          {"bin": main} if binary else None),
                     f"xl/workbook.{suffix}": _workbook_part(ext, sheets, names),
                     f"xl/_rels/workbook.{suffix}.rels": relationships, **parts})


def excel_2003_xml(path: str = "", formula: str = "") -> bytes:
    """An Excel 2003 XML spreadsheet ("XML Spreadsheet 2003"): the link's record, and a cell's formula."""
    book = (f'<ExcelWorkbook xmlns="urn:schemas-microsoft-com:office:excel"><SupBook>\r\n<Path>{path}</Path>'
            "<ExternName><Name>A1</Name><WantAdvise/></ExternName></SupBook></ExcelWorkbook>")
    return ('<?xml version="1.0"?>\r\n<?mso-application progid="Excel.Sheet"?>\r\n<Workbook xmlns="urn:schemas-microsoft-com:'
            'office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">' + (book if path else "")
            + '<Worksheet ss:Name="a"><Table><Row><Cell' + (f' ss:Formula="{formula}"' if formula else "")
            + '><Data ss:Type="String">x</Data></Cell></Row></Table></Worksheet></Workbook>').encode()


def sheet_xml(formula: str, prefix: str = "") -> bytes:
    """A worksheet part of an .xlsx with one formula (XML text)."""
    p = prefix and prefix + ":"
    return (f'<?xml version="1.0" encoding="UTF-8"?><{p}worksheet xmlns{prefix and ":" + prefix}="{SHEET_NS}"><{p}sheetData>'
            f'<{p}row r="1"><{p}c r="A1"><{p}f>{formula}</{p}f><{p}v>0</{p}v></{p}c></{p}row></{p}sheetData></{p}worksheet>').encode()


ODF_NS = "urn:oasis:names:tc:opendocument:xmlns:"


def ods_content(formula: str = "", application: str = "", topic: str = "") -> bytes:
    """The content.xml of an OpenDocument spreadsheet, as LibreOffice writes it: a cell's formula (XML text)
    and the DDE links listed at its end."""
    links = ('<table:dde-links><table:dde-link><office:dde-source office:dde-application="' + application + '" office:dde-topic="'
             + topic + '" office:dde-item="A1" office:automatic-update="true"/></table:dde-link></table:dde-links>')
    return (f'<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{ODF_NS}office:1.0" xmlns:table="{ODF_NS}'
            f'table:1.0" xmlns:text="{ODF_NS}text:1.0"><office:body><office:spreadsheet><table:table table:name="a"><table:table-row>'
            "<table:table-cell" + (f' table:formula="{formula}"' if formula else "") + "><text:p>x</text:p></table:table-cell>"
            "</table:table-row></table:table>" + (links if application else "")
            + "</office:spreadsheet></office:body></office:document-content>").encode()
