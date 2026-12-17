"""Mac programs (Mach-O): the reader, the code signature checks and the warning signs. Every
sample is a harmless, non-runnable program skeleton built here (see samples.build_macho)."""
import os
import random
import struct

import pytest

from zscan import analysis, macho
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import (MACHO_I386, MACHO_PPC, MACHO_X86_64, build_fat, build_macho, build_pyinstaller,
                     make_zip)

DEVELOPER = "Developer ID Application: Example Ltd (ABCDE12345)"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def check(data):
    found, notes = macho.findings(data)
    return {f.title: f for f in found}, notes


def severities(data):
    return {t: f.severity for t, f in check(data)[0].items()}


def scan(scanner, tmp_path, data, name="tool"):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


# ---------------------------------------------------------------- reading


@pytest.mark.parametrize("cpu,bits,big", [(MACHO_X86_64, 64, False), (MACHO_I386, 32, False),
                                          (MACHO_PPC, 32, True)])
def test_reads_every_layout(cpu, bits, big):
    m = macho.parse(build_macho(cpu=cpu, bits=bits, big=big, sign=False, imports=["puts", "socket"]))
    assert m.bits == bits and m.imports == {"puts", "socket"}
    assert m.dylibs[0][1] == "/usr/lib/libSystem.B.dylib" and m.loader == "/usr/lib/dyld"
    assert m.entry == ("main", 0x1000) and m.signature is None


def test_detects_mac_files_but_not_java_classes():
    assert analysis.detect_type(build_macho()) == "macho"
    assert analysis.detect_type(build_macho(cpu=MACHO_I386, bits=32, sign=False)) == "macho"
    assert analysis.detect_type(build_fat([build_macho()])) == "macho-fat"
    assert analysis.detect_type(build_fat([build_macho()], wide=True)) == "macho-fat"
    java = b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"\x00" * 200      # class file, Java 21
    assert analysis.detect_type(java) != "macho-fat"
    assert not macho.is_macho(java)


def test_ordinary_program_is_clean(scanner, tmp_path):
    found, notes = check(build_macho(imports=["puts", "malloc"]))
    assert list(found) == ["Mac program (arm64)"] and notes == []
    assert found["Mac program (arm64)"].detail == "ad-hoc signed (no developer identity)"
    rep = scan(scanner, tmp_path, build_macho(imports=["puts"]))
    assert rep.file_type == "macho" and rep.verdict == "clean"


def test_signature_details_are_read():
    data = build_macho(signer=DEVELOPER, team="ABCDE12345", runtime=True,
                       entitlements={"com.apple.security.cs.disable-library-validation": True,
                                     "com.apple.security.cs.allow-jit": True})
    sig = macho.parse(data).signature
    assert (sig.team, sig.signer, sig.has_certificate, sig.adhoc) == ("ABCDE12345", DEVELOPER, True, False)
    assert sig.pages == 3 and sig.bad_pages == 0 and not sig.entitlements_changed
    found, _ = check(data)
    detail = found["Mac program (arm64)"].detail
    assert detail.startswith(f"signed by {DEVELOPER} (certificate not checked), hardened runtime")
    assert "may load libraries signed by others" in detail
    assert len(found) == 1


def test_unsigned_and_linker_signed():
    assert check(build_macho(sign=False))[0]["Mac program (arm64)"].detail == "not signed"
    detail = check(build_macho(linker_signed=True))[0]["Mac program (arm64)"].detail
    assert detail == "ad-hoc signed by the linker (no developer identity)"


def test_universal_binary(scanner, tmp_path):
    fat = build_fat([build_macho(imports=["ptrace"]), build_macho(cpu=MACHO_X86_64, entry="thread", sign=False,
                                                                  imports=["ptrace"])])
    found, _ = check(fat)
    info = found["Mac program (arm64, x86_64)"]
    assert info.detail == "arm64: ad-hoc signed (no developer identity); x86_64: not signed"
    assert [f for f in found] == ["Mac program (arm64, x86_64)", "Imports ptrace"]    # once, not per part
    rep = scan(scanner, tmp_path, fat)
    assert rep.file_type == "macho-fat" and rep.verdict == "clean"


def test_kinds_of_files():
    assert "Mac library (arm64)" in check(build_macho(filetype=6, entry=None))[0]
    assert "Mac plug-in (arm64)" in check(build_macho(filetype=8, entry=None))[0]
    # object files have nothing to say
    assert check(build_macho(filetype=1, entry=None, loader="", sign=False)) == ({}, [])


# ---------------------------------------------------------------- changed after signing


def _patch(data: bytes, at: int, new: bytes) -> bytes:
    return data[:at] + new + data[at + len(new):]


def test_patched_code_breaks_the_signature(scanner, tmp_path):
    data = _patch(build_macho(signer=DEVELOPER, team="ABCDE12345"), 0x1000, b"\x1f\x20\x03\xd5")
    found, _ = check(data)
    f = found["Changed after it was signed"]
    assert f.severity == 3 and f.detail.startswith("1 of 3 code pages no longer match")
    assert scan(scanner, tmp_path, data).verdict == "suspicious"


def test_swapped_entitlements_are_noticed():
    data = build_macho(entitlements={"com.apple.security.app-sandbox": True})
    swapped = data.replace(b"com.apple.security.app-sandbox", b"com.apple.security.app-sandbax")
    assert swapped != data
    assert severities(swapped)["Entitlements changed after signing"] == 3
    assert "Entitlements changed after signing" not in severities(data)


def test_library_added_after_signing():
    # Re-signed afterwards, so every page matches: the position of the command gives it away.
    found, _ = check(build_macho(after_signature=["@executable_path/../Frameworks/libpatch.dylib"]))
    f = found["Library added after the program was signed"]
    assert f.severity == 3 and "libpatch.dylib" in f.detail and f.group == macho.TAMPERED
    assert "Changed after it was signed" not in found


def test_tampering_signs_count_once(scanner, tmp_path):
    data = build_macho(after_signature=["@rpath/libpatch.dylib"])
    data = _patch(data, 0x1000, b"\xff" * 4)
    sev = severities(data)
    assert sev["Changed after it was signed"] == 3 and sev["Library added after the program was signed"] == 3
    assert scan(scanner, tmp_path, data).score == 15


def test_cut_off_signature():
    data = build_macho()
    sev = severities(data[:-200])
    assert sev["Code signature is damaged"] == 2


def test_encrypted_code_is_not_judged():
    data = _patch(build_macho(encrypted=True), 0x1000, b"\xff" * 4)
    found, notes = check(data)
    assert "Changed after it was signed" not in found
    assert notes == ["arm64: the code is encrypted (App Store protection) and could not be checked"]


# ---------------------------------------------------------------- where code comes from


@pytest.mark.parametrize("path,title", [
    ("/tmp/libhelper.dylib", "Loads a library from a temporary or shared folder"),
    ("/private/var/tmp/x.dylib", "Loads a library from a temporary or shared folder"),
    ("/Users/Shared/.lib/x.dylib", "Loads a library from a temporary or shared folder"),
    ("/Library/Application Support/.cache/x.dylib", "Loads a library from a hidden folder"),
])
def test_libraries_from_risky_folders(path, title):
    assert severities(build_macho(dylibs=["/usr/lib/libSystem.B.dylib", path]))[title] == 3


@pytest.mark.parametrize("path", ["@rpath/libfoo.dylib", "@executable_path/../Frameworks/Foo.framework/Foo",
                                  "/usr/local/lib/libssl.3.dylib", "/opt/homebrew/lib/libz.dylib",
                                  "/Users/dev/.pyenv/versions/3.12.1/lib/libpython3.12.dylib"])
def test_ordinary_library_paths(path):
    assert len(check(build_macho(dylibs=["/usr/lib/libSystem.B.dylib", path]))[0]) == 1


def test_search_paths_and_loader():
    assert severities(build_macho(rpaths=["@loader_path/..", "/tmp/.x"]))[
        "Looks for libraries in a temporary or shared folder"] == 2
    assert severities(build_macho(dyld_env=["DYLD_LIBRARY_PATH=/usr/lib:/Users/Shared/lib"]))[
        "Looks for libraries in a temporary or shared folder"] == 2
    assert severities(build_macho(rpaths=["/opt/app/.libs"]))["Looks for libraries in a hidden folder"] == 2
    assert severities(build_macho(loader="/tmp/dyld"))["Uses an unusual program loader"] == 3
    assert severities(build_macho(loader=""))["Program does without the system's loader"] == 2


# ---------------------------------------------------------------- memory, code and imports


def test_writable_executable_memory_and_odd_entry(scanner, tmp_path):
    sev = severities(build_macho(segments=[("__RWX", 7, b"\x90" * 64)], entry_at=0x3000))
    assert sev["Memory segment is writable and executable"] == 3
    assert sev["Entry point is outside the code"] == 3
    assert severities(build_macho(flags=0x00220085))["Program asks for an executable stack"] == 2
    # a thread command gives an address, not a file offset
    sev = severities(build_macho(cpu=MACHO_X86_64, entry="thread", entry_at=0x7FFF0000, sign=False))
    assert sev["Entry point is outside the code"] == 3
    assert "Entry point is outside the code" not in severities(build_macho(cpu=MACHO_X86_64, entry="thread"))


def test_packed_code(scanner, tmp_path):
    data = build_macho(text=os.urandom(16384), loader="", segments=[("__RWX", 7, b"\0" * 64)])
    sev = severities(data)
    assert sev["High-entropy code section '__text'"] == 3
    rep = scan(scanner, tmp_path, data)
    assert rep.verdict == "suspicious" and rep.score == 15       # packing signs count once
    # compressed data next to the code is not packed code
    assert len(check(build_macho(sections=[("__const", os.urandom(16384))]))[0]) == 1
    # Dense ARM vector code (media and crypto libraries) reaches 7.2; x86 code does not.
    rng = random.Random(7)
    dense = bytes(rng.randrange(162) for _ in range(65536))         # entropy about 7.34
    assert "High-entropy code section '__text'" not in severities(build_macho(text=dense))
    assert "High-entropy code section '__text'" in severities(build_macho(text=dense, cpu=MACHO_X86_64))


def test_upx_rule_covers_mac_programs(scanner, tmp_path):
    fake = build_macho(sign=False) + b"UPX!" + b"$Id: UPX 4.2.4 Copyright (C) 1996-2024 the UPX Team. $"
    assert "YARA: UPX_Packed" in [f.title for f in scan(scanner, tmp_path, fake).findings]


def test_injection_imports():
    sev = severities(build_macho(imports=["task_for_pid", "mach_vm_allocate", "mach_vm_write",
                                          "thread_create_running"]))
    assert sev["Imports suggest process injection"] == 3
    assert severities(build_macho(imports=["task_for_pid", "mach_vm_write"]))[
        "Imports suggest process injection"] == 2
    # a debugger says so in its entitlements
    found, _ = check(build_macho(imports=["task_for_pid", "mach_vm_write", "thread_set_state"],
                                 entitlements={"com.apple.security.cs.debugger": True}))
    assert found["Imports suggest process injection"].severity == 2
    assert "says it is a debugger" in found["Imports suggest process injection"].detail
    assert "Imports suggest process injection" not in severities(build_macho(imports=["task_for_pid"]))


def test_other_import_hints():
    sev = severities(build_macho(imports=["NSCreateObjectFileImageFromMemory", "NSLinkModule"]))
    assert sev["Imports functions that run program code straight from memory"] == 3
    shell = ["socket", "connect", "dup2", "execve"]
    sev = severities(build_macho(imports=shell + ["ptrace", "AuthorizationExecuteWithPrivileges"]))
    assert sev["Imports suggest reverse-shell behavior"] == 2 and sev["Imports ptrace"] == 2
    assert sev["Runs programs as root after asking for a password"] == 2
    # big tools that use the network and start programs (cmake, Node.js) import these too
    big = shell + [f"func{i}" for i in range(80)]
    assert "Imports suggest reverse-shell behavior" not in severities(build_macho(imports=big))


def test_go_runtime_imports_are_not_hints():
    """Go's runtime imports socket, dup2, execve and ptrace for any program that uses the network and
    starts other programs, so for Go programs they say nothing."""
    imports = ["socket", "connect", "dup2", "execve", "ptrace"]
    sev = severities(build_macho(imports=imports, sections=[("__go_buildinfo", b"\xff Go buildinf:")]))
    assert "Imports suggest reverse-shell behavior" not in sev and "Imports ptrace" not in sev


# ---------------------------------------------------------------- entitlements


def test_apple_only_entitlements():
    ents = {"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"], "com.apple.rootless.install": True}
    found, _ = check(build_macho(entitlements=ents))
    f = found["Claims permissions only Apple's own programs get"]
    assert f.severity == 3 and "com.apple.private.tcc.allow" in f.detail
    assert "Claims permissions only Apple's own programs get" in severities(
        build_macho(entitlements=ents, signer=DEVELOPER, team="ABCDE12345"))
    # Apple's own programs: a certificate and no team ID
    assert "Claims permissions only Apple's own programs get" not in severities(
        build_macho(entitlements=ents, signer="Software Signing"))


def test_unreadable_entitlements_do_not_break_the_check():
    data = build_macho(entitlements={"com.apple.security.app-sandbox": True})
    broken = data.replace(b"<plist", b"<plisx")
    found, _ = check(broken)
    assert "Mac program (arm64)" in found and "Entitlements changed after signing" in found


# ---------------------------------------------------------------- inside other files


def test_mac_program_inside_a_zip(scanner, tmp_path):
    app = build_macho(dylibs=["/usr/lib/libSystem.B.dylib", "/tmp/.hidden/libx.dylib"])
    rep = scan(scanner, tmp_path, make_zip({"Tool.app/Contents/MacOS/Tool": app}), "tool.zip")
    child = rep.children[0]
    assert child.file_type == "macho"
    assert "Loads a library from a temporary or shared folder" in [f.title for f in child.findings]


def test_pyinstaller_bundle_in_a_mac_program(scanner, tmp_path):
    data = build_pyinstaller([("hello", "s", b"print('hello')\n", True)], stub=build_macho(sign=False))
    rep = scan(scanner, tmp_path, data)
    assert rep.file_type == "macho"
    assert "Python program bundled by PyInstaller" in [f.title for f in rep.findings]
    assert rep.children


def test_mac_stealer_strings(scanner, tmp_path):
    script = (b"#!/bin/bash\nosascript -e 'display dialog \"macOS needs your password to continue.\" "
              b"default answer \"\" with title \"System Settings\" with icon caution with hidden answer'\n"
              b"dscl /Local/Default -authonly \"$USER\" \"$pw\"\n"
              b"security find-generic-password -ga \"Chrome\" | awk '{print $2}'\n")
    titles = {f.title: f.severity for f in scan(scanner, tmp_path, script, "update.sh").findings}
    assert titles["AppleScript dialog that asks for a password"] == 3
    assert titles["Checks a Mac account password (dscl -authonly)"] == 3
    assert titles["Reads a browser's key from the Mac keychain"] == 3
    other = b"spctl --master-disable\nxattr -d com.apple.quarantine /Applications/Tool.app\n"
    titles = {f.title: f.severity for f in scan(scanner, tmp_path, other, "fix.sh").findings}
    assert titles["Turns off Gatekeeper, the Mac's app check"] == 3
    assert titles["Removes the Mac's download quarantine mark"] == 2


# ---------------------------------------------------------------- hostile files


def test_damaged_universal_header():
    thin = build_macho()
    fat = bytearray(build_fat([thin, build_macho(cpu=MACHO_X86_64, sign=False)]))
    struct.pack_into(">I", fat, 8 + 20 + 8, 0x7FFFFFFF)     # second part's offset: past the end
    found, _ = check(bytes(fat))
    assert found["Damaged universal binary header"].detail == "a part lies outside the file"
    assert "Mac program (arm64)" in found
    fat = bytearray(build_fat([thin]))
    fat[0x4000:0x4004] = b"JUNK"
    assert "Part of the universal binary is not a Mac program" in check(bytes(fat))[0]


def test_impossible_load_commands():
    data = bytearray(build_macho(sign=False))
    struct.pack_into("<I", data, 16, 500)              # ncmds
    assert "Damaged Mach-O header" in check(bytes(data))[0]
    struct.pack_into("<I", data, 20, 0x7FFFFFF0)       # sizeofcmds
    found, _ = check(bytes(data))
    assert found["Damaged Mach-O header"].detail == "the load commands run past the end of the file"


@pytest.mark.parametrize("seed", range(4))
def test_mutated_files_never_crash(seed):
    rng = random.Random(seed)
    good = [build_macho(signer=DEVELOPER, team="ABCDE12345", imports=["puts", "socket"],
                        entitlements={"com.apple.security.app-sandbox": True}, rpaths=["@loader_path"]),
            build_fat([build_macho(), build_macho(cpu=MACHO_X86_64, entry="thread", sign=False)])]
    for _ in range(400):
        data = bytearray(rng.choice(good))
        for _ in range(rng.randint(1, 8)):
            at = rng.randrange(min(len(data), 0x1000 if rng.random() < 0.7 else len(data)))
            data[at] = rng.randrange(256)
        if rng.random() < 0.2:
            data = data[:rng.randrange(1, len(data))]
        found, notes = macho.findings(bytes(data))
        assert all(1 <= f.severity <= 5 for f in found)


def test_truncated_files(scanner, tmp_path):
    good = build_macho(imports=["socket"])
    for cut in (4, 20, 31, 32, 60, 200, 4000, len(good) - 10):
        rep = scan(scanner, tmp_path, good[:cut])
        assert rep.verdict in ("clean", "suspicious", "malicious")
