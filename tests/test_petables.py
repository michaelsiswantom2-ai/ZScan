"""The names a Windows program imports and exports, read from tables that can be damaged or made to be slow."""
import struct

import pytest

pefile = pytest.importorskip("pefile")

from samples import CODE_RX, build_pe  # noqa: E402
from test_shared_data import within  # noqa: E402

from zscan import analysis, petables  # noqa: E402

TEXT = (b".text", b"\x90" * 300 + b"\xc3", CODE_RX)
INJECTION = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
IMPORTS = 0x40 + 4 + 20 + 96 + 8            # the place of the import directory in a 32-bit sample


def program(imports=None, bits=32, **more):
    return build_pe([TEXT], imports=imports, bits=bits, **more)


def imported(data):
    return petables.imported(pefile.PE(data=data, fast_load=True), data)


def exported(data):
    return petables.exported(pefile.PE(data=data, fast_load=True), data)


def titles(data):
    return [f.title for f in analysis.pe_findings(data)]


def place(data, rva):
    """Where a 32-bit sample has the byte that is at this address: in its last section."""
    count = struct.unpack_from("<H", data, 0x46)[0]
    _size, va, _raw_size, raw = struct.unpack_from("<4I", data, 0x40 + 4 + 20 + 224 + 40 * (count - 1) + 8)
    return raw + rva - va


@pytest.mark.parametrize("bits", [32, 64])
def test_names_and_numbers(bits):
    data = program({"KERNEL32.dll": ["CreateFileW", "?f@@YAXXZ"], "WS2_32.dll": [115, 9999], "MFC42.DLL": [1168, "x"]}, bits)
    assert imported(data) == {"CreateFileW", "?f@@YAXXZ", "WSAStartup", "ord9999", "mfc42.dll#1168", "x"}
    assert exported(program(exports=["b", "a", "xlAutoOpen"], dll=True, bits=bits)) == {"a", "b", "xlAutoOpen"}
    assert imported(program(bits=bits)) == exported(program(bits=bits)) == set()


def test_functions_known_only_by_their_number_are_an_import_table():
    assert "No import table" in titles(program())
    assert "No import table" not in titles(program({"MFC42.DLL": [1168, 1169]}))


def test_a_program_without_the_first_of_the_two_lists():
    """Old Borland tools leave it out; Windows then reads the names from the list it fills in."""
    data = bytearray(program({"a.dll": ["one", "two"], "b.dll": ["three"]}))
    at = place(data, struct.unpack_from("<I", data, IMPORTS)[0])
    for wrong in (0, 0x7FFFFFF0):
        struct.pack_into("<I", data, at, wrong)
        assert imported(bytes(data)) == {"one", "two", "three"}


@pytest.mark.parametrize("many", [9_000, 60_000])
def test_names_behind_very_many_others(many):
    filler = [f"Function{n}" for n in range(many)]
    assert "Imports suggest process injection" in titles(program({"a.dll": filler, "KERNEL32.dll": INJECTION}))
    addin = program({"a.dll": ["f"]}, exports=[*filler, "xlAutoOpen"], dll=True)
    assert "Excel add-in (XLL): Excel runs its code when the file is opened" in titles(addin)


def test_many_sections_and_many_names():
    filler = [f"Function{n}" for n in range(8000)]
    data = build_pe([TEXT] + [(b".s", b"\x90", CODE_RX)] * 1500, imports={"a.dll": [*filler, *INJECTION]})
    with within(1.5):
        assert "Imports suggest process injection" in titles(data)


def test_exports_that_are_all_forwarded_to_the_same_long_name():
    data = bytearray(program(exports=[f"f{n}" for n in range(1000)], dll=True) + b"A" * (1 << 20))
    header = 0x40 + 4 + 20 + 224 + 40
    _size, va, raw_size, raw = struct.unpack_from("<4I", data, header + 8)
    struct.pack_into("<I", data, header + 8, raw_size + (1 << 20))
    struct.pack_into("<I", data, header + 16, raw_size + (1 << 20))
    struct.pack_into("<II", data, IMPORTS - 8, va, raw_size + (1 << 20))
    functions = struct.unpack_from("<I", data, raw + 28)[0]
    struct.pack_into("<1000I", data, place(data, functions), *(va + raw_size + n for n in range(1000)))
    with within(1, 60):
        assert "No import table" in titles(bytes(data))
        assert len(exported(bytes(data))) == 1000


def test_very_many_files_that_share_one_list_of_names():
    """30,000 entries for a.dll, b.dll, ... that all have the same 5,000 long names."""
    names = [f"{n:05}" + "x" * 400 for n in range(5000)]
    data = bytearray(program({"a.dll": names}))
    rva = struct.unpack_from("<I", data, IMPORTS)[0]
    entry = data[place(data, rva):][:20]
    header = 0x40 + 4 + 20 + 224 + 40
    _size, va, raw_size, raw = struct.unpack_from("<4I", data, header + 8)
    entries = b"".join(bytes(entry[:12]) + struct.pack("<I", struct.unpack_from("<I", entry, 12)[0] + n % 6) + bytes(entry[16:])
                       for n in range(30_000))
    data += entries
    struct.pack_into("<I", data, header + 8, raw_size + len(entries))
    struct.pack_into("<I", data, header + 16, raw_size + len(entries))
    struct.pack_into("<I", data, IMPORTS, va + raw_size)
    with within(1.5, 60):
        assert imported(bytes(data)) == set(names)


def test_damaged_tables():
    whole = program({"KERNEL32.dll": INJECTION}, exports=["xlAutoOpen"], dll=True)
    for n in range(0x40 + 4 + 20 + 224, len(whole), 7):
        cut = whole[:n]
        assert isinstance(titles(cut), list)
    for at in range(len(whole) - 0x400, len(whole) - 8, 4):
        for value in (0xFFFFFFFF, 0x80000000, 0x1000, len(whole) - 1):
            data = bytearray(whole)
            struct.pack_into("<I", data, at, value)
            assert "PE analysis failed" not in titles(bytes(data))


def test_names_that_cannot_be_names_are_left_out():
    data = program({"KERNEL32.dll": ["Good", "with space", "wéird", "n" * 600]})
    assert imported(data) == {"Good", "n" * 512}
