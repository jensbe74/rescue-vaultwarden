"""Tests fuer rescue_vaultwarden.crypto.

Unabhaengige Gegenproben: FIPS-197- und RFC-9106-Testvektoren sowie (falls vorhanden) OpenSSL.
Aufruf:  python -m unittest discover -s tests -v
"""

import hashlib
import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rescue_vaultwarden import crypto  # noqa: E402


def find_openssl():
    p = shutil.which("openssl")
    if p:
        return p
    for c in (r"C:\Program Files\Git\ucrt64\bin\openssl.exe", r"C:\Program Files\Git\usr\bin\openssl.exe",
              r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if os.path.exists(c):
            return c
    return None


OPENSSL = find_openssl()


def openssl_cbc_encrypt(key: bytes, iv: bytes, plain: bytes) -> bytes:
    r = subprocess.run([OPENSSL, "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                       input=plain, capture_output=True, check=True)
    return r.stdout


class AesTests(unittest.TestCase):
    def setUp(self):
        crypto.set_pure_python(True)

    def tearDown(self):
        crypto.set_pure_python(False)

    def test_fips197_c3(self):
        key = bytes(range(32))
        ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = crypto._expand_key(key)
        self.assertEqual(crypto._decrypt_block(rks, ct), bytes.fromhex("00112233445566778899aabbccddeeff"))

    @unittest.skipIf(OPENSSL is None, "openssl nicht gefunden")
    def test_cbc_against_openssl(self):
        for n in (0, 1, 15, 16, 17, 31, 32, 100, 1000, 4097):
            key, iv, plain = os.urandom(32), os.urandom(16), os.urandom(n)
            ct = openssl_cbc_encrypt(key, iv, plain)
            self.assertEqual(crypto.aes256_cbc_decrypt(key, iv, ct), plain, "Laenge %d" % n)

    def test_bad_padding_detected(self):
        key, iv = os.urandom(32), os.urandom(16)
        with self.assertRaises(crypto.CryptoError):
            crypto.aes256_cbc_decrypt(key, iv, os.urandom(32))


class Argon2Tests(unittest.TestCase):
    def test_rfc9106_argon2id_vector(self):
        # RFC 9106 Abschnitt 5.3: p=4, m=32 KiB, t=3, Version 0x13, T=32
        tag = crypto.argon2id_pure(bytes([1]) * 32, bytes([2]) * 16, 3, 32, 4, 32,
                                   secret=bytes([3]) * 8, ad=bytes([4]) * 12)
        self.assertEqual(tag.hex(), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")

    @unittest.skipIf(OPENSSL is None, "openssl nicht gefunden")
    def test_against_openssl_argon2id(self):
        cases = [(b"password", b"somesaltsomesalt", 3, 64, 4), (b"p\xc3\xa4ss w\xc3\xb6rd", b"0123456789abcdef", 2, 128, 2),
                 (b"x", b"saltsaltsalt1234", 1, 16, 1), (b"pw", hashlib.sha256(b"a@b.de").digest(), 3, 256, 4)]
        for pw, salt, t, m, p in cases:
            r = subprocess.run([OPENSSL, "kdf", "-keylen", "32", "-binary",
                                "-kdfopt", "hexpass:" + pw.hex(),
                                "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", "iter:%d" % t,
                                "-kdfopt", "memcost:%d" % m, "-kdfopt", "lanes:%d" % p,
                                "-kdfopt", "threads:1", "ARGON2ID"], capture_output=True)
            if r.returncode != 0:
                self.skipTest("openssl kdf ARGON2ID nicht nutzbar: %s" % r.stderr.decode(errors="replace")[:200])
            self.assertEqual(crypto.argon2id_pure(pw, salt, t, m, p, 32), r.stdout, (t, m, p))


class KeyTests(unittest.TestCase):
    def test_hkdf_expand_rfc5869_case1(self):
        # RFC 5869 A.1: PRK -> OKM (nur Expand-Teil)
        prk = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = crypto.hkdf_expand(prk, info, 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_hkdf_extract_and_full_rfc5869_case1(self):
        ikm = bytes([0x0B]) * 22
        salt = bytes(range(13))
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        self.assertEqual(
            crypto.hkdf_extract(salt, ikm).hex(),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        )
        self.assertEqual(
            crypto.hkdf(ikm, salt, info, 42).hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )

    @unittest.skipIf(OPENSSL is None, "openssl nicht gefunden")
    def test_derive_send_key_against_openssl(self):
        km = os.urandom(16)
        r = subprocess.run(
            [OPENSSL, "kdf", "-keylen", "64", "-binary", "-kdfopt", "digest:SHA256",
             "-kdfopt", "hexkey:" + km.hex(), "-kdfopt", "salt:bitwarden-send",
             "-kdfopt", "info:send", "HKDF"],
            capture_output=True,
        )
        if r.returncode != 0:
            self.skipTest("openssl kdf HKDF nicht nutzbar: %s" % r.stderr.decode(errors="replace")[:200])
        enc, mac = crypto.derive_send_key(km)
        self.assertEqual(enc + mac, r.stdout)

    def test_derive_send_key_empty_fails(self):
        with self.assertRaises(crypto.CryptoError):
            crypto.derive_send_key(b"")

    def test_unknown_enctype_message(self):
        with self.assertRaises(crypto.UnsupportedError):
            crypto.EncString.parse("7.abc")


if __name__ == "__main__":
    unittest.main()
