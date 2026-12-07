#!/usr/bin/env python3
"""
Unit tests for Cryptographic Hash & Key Derivation Utility.
Verifies behavior against NIST FIPS 180-4, RFC 4231, and RFC 6070/7914 standard test vectors.
"""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import crypto_util


class TestNISTHashVectors(unittest.TestCase):
    """Standard NIST FIPS 180-4 test vectors for SHA-256 and SHA-512."""

    def test_sha256_empty_string(self):
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(crypto_util.hash_text("", "sha256"), expected)

    def test_sha256_abc(self):
        expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(crypto_util.hash_text("abc", "sha256"), expected)

    def test_sha256_448bit_message(self):
        msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        self.assertEqual(crypto_util.hash_text(msg, "sha256"), expected)

    def test_sha512_empty_string(self):
        expected = (
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
        self.assertEqual(crypto_util.hash_text("", "sha512"), expected)

    def test_sha512_abc(self):
        expected = (
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
        self.assertEqual(crypto_util.hash_text("abc", "sha512"), expected)

    def test_sha512_896bit_message(self):
        msg = (
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )
        expected = (
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        )
        self.assertEqual(crypto_util.hash_text(msg, "sha512"), expected)


class TestPBKDF2AndSalt(unittest.TestCase):
    """PBKDF2-HMAC-SHA256 standard vectors and CSPRNG salt checks."""

    def test_pbkdf2_hmac_sha256_rfc_vectors(self):
        # Standard RFC 6070 / RFC 7914 style test vectors for PBKDF2-HMAC-SHA256
        vec_1 = crypto_util.derive_key_pbkdf2(
            password="password", salt=b"salt", algorithm="sha256", iterations=1, dklen=32
        )
        self.assertEqual(vec_1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")

        vec_4096 = crypto_util.derive_key_pbkdf2(
            password="password", salt=b"salt", algorithm="sha256", iterations=4096, dklen=32
        )
        self.assertEqual(vec_4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")

    def test_salt_uses_secrets_and_is_unique(self):
        with patch("crypto_util.secrets.token_bytes", wraps=crypto_util.secrets.token_bytes) as mock_tb:
            s1 = crypto_util.generate_salt(16)
            s2 = crypto_util.generate_salt(16)
            self.assertEqual(mock_tb.call_count, 2)
        self.assertEqual(len(s1), 16)
        self.assertNotEqual(s1, s2)

    def test_salt_rejects_too_short(self):
        with self.assertRaises(ValueError):
            crypto_util.generate_salt(4)


class TestHMACVectors(unittest.TestCase):
    """RFC 4231 HMAC-SHA256 and HMAC-SHA512 test vectors."""

    def test_hmac_sha256_rfc4231_case2(self):
        expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        computed = crypto_util.compute_hmac_bytes(
            b"what do ya want for nothing?", secret_key="Jefe", algorithm="sha256"
        )
        self.assertEqual(computed, expected)
        self.assertTrue(crypto_util.verify_digest(computed, expected.upper()))

    def test_hmac_sha512_rfc4231_case2(self):
        expected = (
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
            "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        )
        computed = crypto_util.compute_hmac_bytes(
            b"what do ya want for nothing?", secret_key="Jefe", algorithm="sha512"
        )
        self.assertEqual(computed, expected)

    def test_hmac_detects_tampering(self):
        tag = crypto_util.compute_hmac_bytes(b"original payload", "supersecret", "sha256")
        tampered_tag = crypto_util.compute_hmac_bytes(b"modified payload", "supersecret", "sha256")
        self.assertFalse(crypto_util.verify_digest(tampered_tag, tag))


class TestFileHashingAndCLI(unittest.TestCase):
    """File streaming hash, corruption detection, and CLI end-to-end checks."""

    def test_file_hash_and_corruption_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "artifact.bin"
            sample.write_bytes(b"abc")
            digest, size = crypto_util.hash_file(sample, "sha256")
            self.assertEqual(size, 3)
            self.assertEqual(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

            # Verify valid checksum via CLI
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = crypto_util.main(["verify", "--file", str(sample), "--checksum", digest])
            self.assertEqual(rc_ok, 0)
            self.assertIn("MATCH (Integrity Verified)", buf_ok.getvalue())

            # Corrupt 1 byte and verify detection
            sample.write_bytes(b"abd")
            buf_bad = io.StringIO()
            with redirect_stdout(buf_bad):
                rc_bad = crypto_util.main(["verify", "--file", str(sample), "--checksum", digest])
            self.assertEqual(rc_bad, 2)
            self.assertIn("MISMATCH (Corruption/Tampering Detected)", buf_bad.getvalue())

    def test_cli_hmac_verify(self):
        tag = crypto_util.compute_hmac_bytes(b"hello", "secret123", "sha256")
        buf_ok = io.StringIO()
        with redirect_stdout(buf_ok):
            rc_ok = crypto_util.main(["hmac", "--text", "hello", "--key", "secret123", "--verify", tag])
        self.assertEqual(rc_ok, 0)
        self.assertIn("VALID (Authentic & Unmodified)", buf_ok.getvalue())

        buf_bad = io.StringIO()
        with redirect_stdout(buf_bad):
            rc_bad = crypto_util.main(["hmac", "--text", "hello", "--key", "wrongkey", "--verify", tag])
        self.assertEqual(rc_bad, 2)
        self.assertIn("INVALID (Tampered or Wrong Key)", buf_bad.getvalue())


if __name__ == "__main__":
    unittest.main()
