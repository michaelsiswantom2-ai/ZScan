"""Harmless test-sample generators. Nothing here is real malware.

Samples are built at test time so the repo itself never contains files that
trip other antivirus products.
"""
import io
import os
import struct
import tarfile
import zipfile
import zlib

# EICAR assembled from two halves so this source file is not itself flagged.
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def build_pe(sections, entry_rva=0x1000, timestamp=0x5F000000, imports=None, overlay=b"",
             certificate=None, subsystem=2):
    """Build a tiny, non-runnable PE32 image for parser tests.

    sections:    list of (name: bytes, data: bytes, characteristics: int)
    imports:     {"KERNEL32.dll": ["FunctionName", ...]}, added as an .idata section
    overlay:     bytes appended after the last section
    certificate: bytes for a certificate table (where an Authenticode signature lives) at the
                 very end; only its place in the file is real, not the signature
    subsystem:   2 for a Windows program, 1 (native) for a driver
    """
    file_align, sect_align = 0x200, 0x1000
    import_dir = (0, 0)
    if imports:
        idata_va = sect_align * (len(sections) + 1)
        idata = _idata(imports, idata_va)
        sections = list(sections) + [(b".idata", idata, 0xC0000040)]
        import_dir = (idata_va, len(idata))
    n = len(sections)
    headers_size = 0x40 + 4 + 20 + 224 + 40 * n
    headers_size = (headers_size + file_align - 1) // file_align * file_align

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    file_hdr = struct.pack("<HHIIIHH", 0x14C, n, timestamp, 0, 0, 224, 0x0102)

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

    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                      0x10B, 14, 0, 0, 0, 0, entry_rva, 0x1000, 0, 0x400000,
                      sect_align, file_align, 6, 0, 0, 0, 6, 0, 0,
                      size_of_image, headers_size, 0, subsystem, 0,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 8, *import_dir)     # data directory 1: the import table
    opt += bytes(dirs)

    hdr = bytes(dos) + b"PE\x00\x00" + file_hdr + opt + sect_hdrs
    image = bytearray(hdr.ljust(headers_size, b"\x00") + raw + overlay)
    if certificate is not None:
        image += b"\x00" * (-len(image) % 8)          # the table starts on an 8-byte boundary
        offset = len(image)
        entry = struct.pack("<IHH", 8 + len(certificate), 0x0200, 0x0002) + certificate   # WIN_CERTIFICATE
        image += entry + b"\x00" * (-len(entry) % 8)
        struct.pack_into("<II", image, 0x40 + 4 + 20 + 96 + 4 * 8, offset, len(image) - offset)
    return bytes(image)


def _idata(imports: dict, va: int) -> bytes:
    """An import directory laid out at RVA `va`: descriptors, then the lookup and address
    tables (identical), then the hint/name entries and DLL names they point at."""
    dlls = list(imports.items())
    desc_size = 20 * (len(dlls) + 1)
    thunks_size = sum(4 * (len(funcs) + 1) for _, funcs in dlls)
    names_at = desc_size + 2 * thunks_size
    names = bytearray()
    func_rvas, dll_rvas = [], []
    for _, funcs in dlls:
        rvas = []
        for f in funcs:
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
        arr = b"".join(struct.pack("<I", r) for r in rvas) + b"\0\0\0\0"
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
              with_sections=True, shoff_delta=0, etype=2):
    """Tiny, non-runnable ELF image for parser tests.

    One PT_LOAD segment covers the whole file at 0x400000 with `load_flags`
    (R=4, W=2, X=1, so 5 is the normal read+execute). Sections: null, .text,
    optionally .dynsym/.dynstr holding `imports` as undefined symbols, .shstrtab.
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


def make_tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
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
