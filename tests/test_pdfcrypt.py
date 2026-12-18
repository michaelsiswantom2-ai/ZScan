"""The PDF password checks, against documents that qpdf encrypted (an implementation independent of
zscan's), in plain Python and through the cryptography package (when installed)."""
import base64
import hashlib

import pytest

from zscan import pdf, pdfcrypt
from zscan.archives import Budget, Limits

from qpdf_samples import QPDF_ENCRYPTED, QPDF_SOURCE_ATTACHMENT, QPDF_SOURCE_SCRIPT


def qpdf(name: str) -> bytes:
    return base64.b64decode("".join(QPDF_ENCRYPTED[name]))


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
