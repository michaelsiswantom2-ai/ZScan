"""RC4 and AES against the standards' test vectors, in plain Python and through the cryptography
package (when installed); plain Python works on whole buffers, so also across its chunks."""
import random

import pytest

from zscan import ciphers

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
    assert ciphers.aes_cbc_encrypt(key, bytes(16), plain).hex() == cipher
    assert ciphers.aes_cbc_decrypt(key, bytes(16), bytes.fromhex(cipher)) == plain


@pytest.mark.parametrize("key, cipher", SP800_38A_CBC, ids=["128", "192", "256"])
def test_aes_cbc(backend, key, cipher):
    key, iv, plain = bytes.fromhex(key), bytes(range(16)), bytes.fromhex(SP800_38A_PLAIN)
    assert ciphers.aes_cbc_encrypt(key, iv, plain).hex() == cipher
    assert ciphers.aes_cbc_decrypt(key, iv, bytes.fromhex(cipher)) == plain


def test_rc4(backend):    # RFC 6229, the first 32 bytes of the key stream
    assert ciphers.rc4(bytes.fromhex("0102030405"), bytes(32)).hex() == (
        "b2396305f03dc027ccc3524a0a1118a86982944f18fc82d589c403a47a0d0919")
    assert ciphers.rc4(bytes(range(1, 17)), bytes(32)).hex() == (
        "9ac7cc9a609d1ef7b2932899cde41b975248c4959014126a6e8a84f11d1a9e1c")
    assert ciphers.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"


@pytest.mark.parametrize("blocks", [1, 2, 1023, 1024, 1025, 2048, 3001])
def test_plain_aes_decrypts_whole_buffers_in_chunks(monkeypatch, blocks):
    """Plain-Python decryption works on 16 KiB at a time, all blocks at once: what it gives back
    across the chunks is what the block-by-block encryption put in."""
    monkeypatch.setattr(ciphers, "_backend", ())
    rnd = random.Random(blocks)
    for size in (16, 24, 32):
        key, iv, data = rnd.randbytes(size), rnd.randbytes(16), rnd.randbytes(16 * blocks)
        assert ciphers.aes_cbc_decrypt(key, iv, ciphers.aes_cbc_encrypt(key, iv, data)) == data


def test_plain_python_and_cryptography_agree(monkeypatch):
    pytest.importorskip("cryptography")
    rnd = random.Random(11)
    for _ in range(40):
        key, iv = rnd.randbytes(rnd.choice([16, 32])), rnd.randbytes(16)
        data = rnd.randbytes(16 * rnd.randint(1, 1500))
        stream_key, text = rnd.randbytes(rnd.randint(5, 16)), rnd.randbytes(rnd.randint(1, 3000))
        monkeypatch.setattr(ciphers, "_backend", None)
        fast = (ciphers.aes_cbc_decrypt(key, iv, data), ciphers.aes_cbc_encrypt(key, iv, data[:2048]),
                ciphers.rc4(stream_key, text))
        monkeypatch.setattr(ciphers, "_backend", ())
        assert (ciphers.aes_cbc_decrypt(key, iv, data), ciphers.aes_cbc_encrypt(key, iv, data[:2048]),
                ciphers.rc4(stream_key, text)) == fast


SP800_38A_ECB = [   # F.1.1, F.1.3 and F.1.5
    ("2b7e151628aed2a6abf7158809cf4f3c",
     "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"),
    ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
     "bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eefef7afd2270e2e60adce0ba2face6444e9a4b41ba738d6c72fb16691603c18e0e"),
    ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7")]


@pytest.mark.parametrize("key, cipher", SP800_38A_ECB, ids=["128", "192", "256"])
def test_aes_ecb(backend, key, cipher):
    key, plain = bytes.fromhex(key), bytes.fromhex(SP800_38A_PLAIN)
    assert ciphers.aes_ecb_encrypt(key, plain).hex() == cipher
    assert ciphers.aes_ecb_decrypt(key, bytes.fromhex(cipher)) == plain


@pytest.mark.parametrize("blocks", [1, 1023, 1024, 1025, 3001])
def test_plain_aes_encrypts_whole_buffers_in_chunks(monkeypatch, blocks):
    """Plain-Python ECB encryption works on all blocks of a chunk at once: block by block (CBC with
    a zero IV encrypts the first block alone) gives the same."""
    monkeypatch.setattr(ciphers, "_backend", ())
    rnd = random.Random(blocks)
    for size in (16, 24, 32):
        key, data = rnd.randbytes(size), rnd.randbytes(16 * blocks)
        wide = ciphers.aes_ecb_encrypt(key, data)
        picks = sorted({0, blocks - 1, blocks // 2, min(blocks - 1, 1024)})
        assert all(wide[16 * i:16 * i + 16] == ciphers.aes_cbc_encrypt(key, bytes(16), data[16 * i:16 * i + 16])
                   for i in picks)
        assert ciphers.aes_ecb_decrypt(key, wide) == data
