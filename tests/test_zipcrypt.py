"""Opening password-protected zip members (zipcrypt.py): against zips that 7-Zip, Info-ZIP and
bsdtar made, and against ones made here with each method, compression and check; wrong passwords,
damage, and the limits on what trying passwords may cost."""
import io
import struct
import zipfile

import pytest

from zscan import zipcrypt
from zscan.archives import Budget, Limits, iter_members
from zscan.links import Link

import zip_samples
from samples import encrypt_zip

LIMIT = 1 << 20


def budget(*passwords, **limits) -> Budget:
    b = Budget(Limits(**limits))
    b.passwords = passwords
    return b


def members(data: bytes) -> list[zipfile.ZipInfo]:
    return zipfile.ZipFile(io.BytesIO(data)).infolist()


def open_all(data: bytes, b: Budget) -> dict:
    return {info.filename: zipcrypt.open_member(data, info, b, LIMIT) for info in members(data)}


@pytest.mark.parametrize("name", sorted(zip_samples.ZIPS))
def test_zips_that_real_tools_made(backend, name):
    data = zip_samples.ZIPS[name]
    password = "Pässwörd 7" if "utf8" in name else "secret"
    assert open_all(data, budget("wrong", password)) == {"hello.js": (zip_samples.HELLO, password),
                                                         "note.txt": (zip_samples.NOTE, password)}
    # Close is not enough: case, a space, or another password.
    b = budget("Secret", "secret ", "pässwörd 7", "12345")
    assert open_all(data, b) == {"hello.js": None, "note.txt": None}
    assert b.misses == 2


FILES = {"a.txt": b"the quick brown fox jumps over the lazy dog\n" * 40, "b.bin": bytes(range(256)) * 9, "c": b"x"}
METHODS = ["classic", "aes128", "aes192", "aes256"]
COMPRESSION = {"stored": zipfile.ZIP_STORED, "deflated": zipfile.ZIP_DEFLATED, "bzip2": zipfile.ZIP_BZIP2}


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("compression", COMPRESSION)
@pytest.mark.parametrize("descriptor", [False, True], ids=["", "descriptor"])
def test_each_method_compression_and_check(backend, method, compression, descriptor):
    data = encrypt_zip(FILES, "s3cret!", method, COMPRESSION[compression], descriptor=descriptor)
    assert open_all(data, budget("s3cret!")) == {k: (v, "s3cret!") for k, v in FILES.items()}
    assert open_all(data, budget("s3cret", "S3CRET!")) == dict.fromkeys(FILES)


@pytest.mark.parametrize("ae", [1, 2])
def test_ae1_checks_the_crc_and_ae2_has_none(ae):
    data = bytearray(encrypt_zip({"a.txt": b"hello there " * 20}, "pw1", "aes256", ae=ae))
    assert open_all(bytes(data), budget("pw1"))["a.txt"] == (b"hello there " * 20, "pw1")
    # A wrong CRC in the central directory: AE-1 must not match it; AE-2 doesn't use it.
    at = data.index(b"PK\x01\x02")
    data[at + 16:at + 20] = struct.pack("<I", 0x12345678)
    got = open_all(bytes(data), budget("pw1"))["a.txt"]
    assert got is None if ae == 1 else got == (b"hello there " * 20, "pw1")


def test_tampered_aes_data_fails_its_authentication():
    data = bytearray(encrypt_zip({"a.txt": b"hello there " * 20}, "pw1", "aes128"))
    data[60] ^= 1                                       # inside the encrypted data
    assert open_all(bytes(data), budget("pw1"))["a.txt"] is None


def test_classic_content_must_match_its_crc():
    # The 12-byte check passes for the right password; if the content is damaged, the CRC tells.
    data = bytearray(encrypt_zip({"a.txt": b"hello there " * 20}, "pw1", "classic", zipfile.ZIP_STORED))
    data[30 + 5 + 12 + 3] ^= 1                          # header, name, the 12 bytes, then content
    assert open_all(bytes(data), budget("pw1"))["a.txt"] is None


@pytest.mark.parametrize("method", ["classic", "aes256"])
def test_a_link(method):
    """Its contents are the target, and so they are locked."""
    data = bytearray(encrypt_zip({"a": b"../b"}, "pw1", method))
    at = data.index(b"PK\x01\x02")
    data[at + 5], data[at + 38:at + 42] = 3, struct.pack("<I", 0o120777 << 16)      # made on Unix, and marked as a link
    assert [(m.data, m.link, m.note) for m in iter_members(bytes(data), "zip", budget("pw1"))] == [
        (b"../b", Link("a", "../b"), None)]
    assert [(m.data, m.link, m.note) for m in iter_members(bytes(data), "zip", budget("pw2"))] == [
        (None, None, "password-protected")]


@pytest.mark.parametrize("method", ["classic", "aes256"])
@pytest.mark.parametrize("encoding", ["utf-8", "cp1252", "cp437"])
def test_passwords_in_the_code_pages_zip_tools_use(method, encoding):
    data = encrypt_zip({"a.txt": b"content"}, "Grüße".encode(encoding), method)
    assert open_all(data, budget("Grüße"))["a.txt"] == (b"content", "Grüße")


def test_the_password_that_worked_is_tried_first():
    data = encrypt_zip({"a": b"1", "b": b"2"}, "right", "aes256")
    b = budget("wrong", "other", "right")
    open_all(data, b)
    assert b.passwords == ("right", "wrong", "other")


def test_too_large_unknown_and_unreadable_members_are_not_opened():
    data = encrypt_zip({"a.txt": b"A" * 5000}, "pw1", "aes256")
    info = members(data)[0]
    assert zipcrypt.open_member(data, info, budget("pw1"), 4999) is None      # unpacks past the limit
    assert zipcrypt.open_member(data, info, budget("pw1"), 5000) == (b"A" * 5000, "pw1")
    assert zipcrypt.open_member(data[:60], info, budget("pw1"), LIMIT) is None   # cut off
    end = 30 + len("a.txt") + len(info.extra) + info.compress_size     # where the member's data ends
    assert zipcrypt._stored(data[:end - 1], info) is None and zipcrypt._stored(data[:end], info) is not None
    classic = encrypt_zip({"a.txt": b"A" * 5000}, "pw1", "classic", zipfile.ZIP_STORED)
    assert zipcrypt.open_member(classic, members(classic)[0], budget("pw1"), 4999) is None
    assert zipcrypt.open_member(classic, members(classic)[0], budget("pw1"), 5000) == (b"A" * 5000, "pw1")
    assert zipcrypt.open_member(data, info, budget(), LIMIT) is None           # no passwords
    # Compressed with LZMA (14): not read here.
    lzma = data.replace(struct.pack("<2sBH", b"AE", 3, 8), struct.pack("<2sBH", b"AE", 3, 14))
    assert zipcrypt.open_member(lzma, members(lzma)[0], budget("pw1"), LIMIT) is None
    # PKWARE's own strong encryption (flag 0x40).
    strong = bytearray(encrypt_zip({"a.txt": b"A" * 50}, "pw1", "classic"))
    strong[6] |= 0x40
    at = strong.index(b"PK\x01\x02")
    strong[at + 8] |= 0x40
    assert zipcrypt.open_member(bytes(strong), members(bytes(strong))[0], budget("pw1"), LIMIT) is None


@pytest.mark.parametrize("method", ["classic", "aes256"])
def test_decrypting_stops_at_the_budget(method):
    data = encrypt_zip({"a": b"A" * 3000, "b": b"B" * 3000}, "pw1", method, zipfile.ZIP_STORED)
    b = budget("pw1", max_decrypt_bytes=4000)
    assert open_all(data, b) == {"a": (b"A" * 3000, "pw1"), "b": None}
    assert b.decrypted == 3000


@pytest.mark.parametrize("method", ["classic", "aes256"])
def test_wrong_passwords_cost_no_decrypting(method, monkeypatch):
    """A wrong password fails a check on the first bytes (the classic method) or a 2-byte check
    value (AES) before anything is decrypted or authenticated."""
    import hmac
    data = encrypt_zip({"a": b"A" * 3000}, "pw1", method)
    macs = []
    monkeypatch.setattr(zipcrypt.hmac, "new", lambda *a: macs.append(a) or hmac.HMAC(*a))
    b = budget(*(f"guess{i}" for i in range(8)))
    open_all(data, b)
    assert b.decrypted == 0 and b.misses == 1 and not macs
    assert open_all(data, budget("pw1"))["a"] == (b"A" * 3000, "pw1")
    assert len(macs) == (method != "classic")


def test_after_many_members_no_password_opens_the_rest_are_not_tried(monkeypatch):
    monkeypatch.setattr(zipcrypt, "MAX_MISSES", 3)
    data = encrypt_zip({f"m{i}": b"x" for i in range(4)}, "other", "classic")
    right = encrypt_zip({"last": b"y"}, "pw1", "classic")
    b = budget("pw1")
    assert set(open_all(data, b).values()) == {None}
    assert b.misses == 3
    assert open_all(right, b) == {"last": None}         # the file's budget for misses is spent


def test_iter_members_opens_with_the_budgets_passwords():
    data = encrypt_zip({"a.js": b"WScript.Echo 1", "b.txt": b"plain words"}, "pw1", "aes256")
    got = list(iter_members(data, "zip", budget("pw1")))
    assert [(m.name, m.data, m.encrypted, m.password) for m in got] == [
        ("a.js", b"WScript.Echo 1", True, "pw1"), ("b.txt", b"plain words", True, "pw1")]
    locked = list(iter_members(data, "zip", budget("nope")))
    assert [(m.name, m.data, m.note) for m in locked] == [("a.js", None, "password-protected"),
                                                          ("b.txt", None, "password-protected")]
    # A member too large to scan is not decrypted at all.
    large = budget("pw1", max_member_bytes=12)
    assert [m.note for m in iter_members(data, "zip", large)] == ["password-protected", None]
    second = members(data)[1]
    assert large.decrypted == second.compress_size - 16 - 2 - 10 and large.misses == 0    # its data alone
    # What it opens counts against the archive size budget like any member.
    full = budget("pw1", max_total_bytes=20)
    assert [(m.data, m.note) for m in iter_members(data, "zip", full)] == [
        (b"WScript.Echo 1", None), (None, "archive size budget used up, skipped")]
