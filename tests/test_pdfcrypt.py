"""The decryption behind encrypted PDFs: RC4 and AES against the standards' test vectors, in plain
Python and through the cryptography package (when installed), and the PDF password checks against
documents that qpdf encrypted (an implementation independent of zscan's)."""
import base64
import hashlib
import random

import pytest

from zscan import pdf, pdfcrypt
from zscan.archives import Budget, Limits

from qpdf_samples import QPDF_ENCRYPTED, QPDF_SOURCE_ATTACHMENT, QPDF_SOURCE_SCRIPT


@pytest.fixture(params=["plain", "fast"])
def backend(request, monkeypatch):
    """Each test twice: in plain Python, and with the cryptography package doing the work."""
    if request.param == "plain":
        monkeypatch.setattr(pdfcrypt, "_backend", ())
    else:
        pytest.importorskip("cryptography")
        monkeypatch.setattr(pdfcrypt, "_backend", None)        # loaded again on first use
    return request.param


def qpdf(name: str) -> bytes:
    return base64.b64decode("".join(QPDF_ENCRYPTED[name]))


# ---------------------------------------------------------------- RC4 and AES

FIPS_197 = [    # appendix C: one block, 128, 192 and 256-bit keys
    ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")]
SP800_38A_PLAIN = ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                   "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
SP800_38A_CBC = [   # F.2.1 to F.2.6
    ("2b7e151628aed2a6abf7158809cf4f3c",
     "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"),
    ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
     "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd"),
    ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b")]


@pytest.mark.parametrize("key, cipher", FIPS_197, ids=["128", "192", "256"])
def test_aes_block(backend, key, cipher):
    key, plain = bytes.fromhex(key), bytes.fromhex("00112233445566778899aabbccddeeff")
    assert pdfcrypt.aes_cbc_encrypt(key, bytes(16), plain).hex() == cipher
    assert pdfcrypt.aes_cbc_decrypt(key, bytes(16), bytes.fromhex(cipher)) == plain


@pytest.mark.parametrize("key, cipher", SP800_38A_CBC, ids=["128", "192", "256"])
def test_aes_cbc(backend, key, cipher):
    key, iv, plain = bytes.fromhex(key), bytes(range(16)), bytes.fromhex(SP800_38A_PLAIN)
    assert pdfcrypt.aes_cbc_encrypt(key, iv, plain).hex() == cipher
    assert pdfcrypt.aes_cbc_decrypt(key, iv, bytes.fromhex(cipher)) == plain


def test_rc4(backend):    # RFC 6229, the first 32 bytes of the key stream
    assert pdfcrypt.rc4(bytes.fromhex("0102030405"), bytes(32)).hex() == (
        "b2396305f03dc027ccc3524a0a1118a86982944f18fc82d589c403a47a0d0919")
    assert pdfcrypt.rc4(bytes(range(1, 17)), bytes(32)).hex() == (
        "9ac7cc9a609d1ef7b2932899cde41b975248c4959014126a6e8a84f11d1a9e1c")
    assert pdfcrypt.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"


@pytest.mark.parametrize("blocks", [1, 2, 1023, 1024, 1025, 2048, 3001])
def test_plain_aes_decrypts_whole_buffers_in_chunks(monkeypatch, blocks):
    """Plain-Python decryption works on 16 KiB at a time, all blocks at once: what it gives back
    across the chunks is what the block-by-block encryption put in."""
    monkeypatch.setattr(pdfcrypt, "_backend", ())
    rnd = random.Random(blocks)
    for size in (16, 24, 32):
        key, iv, data = rnd.randbytes(size), rnd.randbytes(16), rnd.randbytes(16 * blocks)
        assert pdfcrypt.aes_cbc_decrypt(key, iv, pdfcrypt.aes_cbc_encrypt(key, iv, data)) == data


def test_plain_python_and_cryptography_agree(monkeypatch):
    pytest.importorskip("cryptography")
    rnd = random.Random(11)
    for _ in range(40):
        key, iv = rnd.randbytes(rnd.choice([16, 32])), rnd.randbytes(16)
        data = rnd.randbytes(16 * rnd.randint(1, 1500))
        stream_key, text = rnd.randbytes(rnd.randint(5, 16)), rnd.randbytes(rnd.randint(1, 3000))
        monkeypatch.setattr(pdfcrypt, "_backend", None)
        fast = (pdfcrypt.aes_cbc_decrypt(key, iv, data), pdfcrypt.aes_cbc_encrypt(key, iv, data[:2048]),
                pdfcrypt.rc4(stream_key, text))
        monkeypatch.setattr(pdfcrypt, "_backend", ())
        assert (pdfcrypt.aes_cbc_decrypt(key, iv, data), pdfcrypt.aes_cbc_encrypt(key, iv, data[:2048]),
                pdfcrypt.rc4(stream_key, text)) == fast


def test_aes_strings_lose_their_padding_only_at_the_end(backend):
    key, iv = bytes(range(16)), bytes(16)
    stored = iv + pdfcrypt.aes_cbc_encrypt(key, iv, b"0123456789abcdef" + bytes([16]) * 16)
    assert pdfcrypt.aes_open(key, stored) == b"0123456789abcdef"
    assert pdfcrypt.aes_open(key, stored, whole=False) == b"0123456789abcdef" + bytes([16]) * 16
    assert pdfcrypt.aes_open(key, stored[:16]) == b""
    assert pdfcrypt.aes_open(key, stored[:40]) == b"0123456789abcdef"[:16]    # a damaged last block is left out


# ---------------------------------------------------------------- the password checks

# The /U and /O strings of the qpdf documents. Revision 6 hashes the password with SHA-2 and AES
# in a loop whose length depends on the data, so getting these right takes getting all of it right.
R6_USER = bytes.fromhex("d98225eab505fa69db2462a826f0637001b11d21a087885aef45d558ba092b28"
                        "b39523d083a613a340683dc02b3cf121")
R6_EMPTY_OWNER = (bytes.fromhex("1581a0d4940e863372dae737d70ffe72a9f371e4edaa0105ca4a913ed46be9f1"
                                "2a41d7335d377c0a0d287c2eb9317a58"),
                  bytes.fromhex("39dcabef6fa085dee4b351c3f9789732c4c064cdc4501b869cddf4e26fbde4c0"
                                "1b36a309e9ab5b21044f0beb0a18f62b"))


def test_revision_6_password_hash(backend):
    assert pdfcrypt._hash_r6(b"", R6_USER[32:40]) == R6_USER[:32]           # the empty user password
    assert pdfcrypt._hash_r6(b"x", R6_USER[32:40]) != R6_USER[:32]
    u, o = R6_EMPTY_OWNER
    assert pdfcrypt._hash_r6(b"", o[32:40], u) == o[:32]                    # the empty owner password
    assert pdfcrypt._hash_r6(b"", u[32:40]) != u[:32]                       # ... not the user's


@pytest.mark.parametrize("name, revision", [("r2", 2), ("r3", 3), ("r4", 4), ("r5", 5), ("r6", 6), ("r6-owner", 6)])
def test_documents_qpdf_encrypted(backend, name, revision):
    doc = pdf.Pdf(qpdf(name))
    parts = dict((m.name, m.data if m.data is not None else m.note) for m in doc.members(Budget(Limits())))
    assert doc.encrypted and not doc.locked and doc.crypt.revision == revision
    assert parts["invoice.exe"] == QPDF_SOURCE_ATTACHMENT
    assert QPDF_SOURCE_SCRIPT.encode() in parts["javascript.js"]
    assert {f.title for f in doc.findings("x.pdf", [])} == {"PDF runs JavaScript automatically",
                                                            "PDF attachment is a program or installer"}


def opener(settings: dict, first_id=b""):
    return pdfcrypt.open_document(settings, first_id, lambda v: v)


@pytest.mark.parametrize("settings, reason", [
    ("not a dictionary", "damaged settings"),
    ({"V": 2, "R": 3}, "damaged settings"),                                               # no /Filter
    ({"Filter": "Adobe.PubSec", "V": 4, "R": 4}, "only for the holders of certain certificates"),
    ({"Filter": "FileOpen", "V": 2, "R": 3}, "unknown method /FileOpen"),
    ({"Filter": "Standard", "V": 7, "R": 7, "P": -4, "O": bytes(48), "U": bytes(48)}, "unknown method (revision 7)"),
    ({"Filter": "Standard", "V": 2, "R": 3, "P": -4, "O": b"\0", "U": b"\0"}, "damaged settings"),
    ({"Filter": "Standard", "V": 2, "R": 3, "P": "all", "O": bytes(32), "U": bytes(32)}, "damaged settings"),
    ({"Filter": "Standard", "V": 2, "R": 3, "P": -4, "O": bytes(32), "U": bytes(32)}, "needs a password"),
    ({"Filter": "Standard", "V": 5, "R": 6, "P": -4, "O": bytes(48), "U": bytes(48), "UE": bytes(32)}, "needs a password"),
    ({"Filter": "Standard", "V": 5, "R": 6, "P": -4, "O": bytes(48), "U": bytes(48)}, "damaged settings"),
])
def test_why_a_document_does_not_open(backend, settings, reason):
    with pytest.raises(pdfcrypt.Locked) as e:
        opener(settings)
    assert str(e.value) == reason


def test_key_lengths_in_bits_or_bytes():
    assert [pdfcrypt._key_bytes(x, 5) for x in (40, 128, 256, 5, 16, 48, 7, 17, None, "128")] == [
        5, 16, 16, 5, 16, 6, 7, 5, 5, 5]


def test_object_keys():
    """Algorithm 1: each object's key is its number and generation hashed with the file key."""
    d = pdfcrypt.Decryptor(4, bytes(range(16)), pdfcrypt.AES128, pdfcrypt.AES128, pdfcrypt.AES128, True, {})
    assert d._object_key(7, 0, pdfcrypt.AES128) == hashlib.md5(bytes(range(16)) + b"\x07\0\0\0\0sAlT").digest()
    assert d._object_key(7, 0, pdfcrypt.RC4) == hashlib.md5(bytes(range(16)) + b"\x07\0\0\0\0").digest()
    short = pdfcrypt.Decryptor(2, b"12345", pdfcrypt.RC4, pdfcrypt.RC4, pdfcrypt.RC4, True, {})
    assert short._object_key(0x123456, 0x789A, pdfcrypt.RC4) == hashlib.md5(b"12345\x56\x34\x12\x9a\x78").digest()[:10]
    assert d.method("Identity") == d.method(None) == d.method("Missing") == pdfcrypt.IDENTITY
