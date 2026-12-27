"""Kryptografie fuer rescue-vaultwarden, nur Python-Standardbibliothek.

Enthalten:
  * AES-256-CBC-Entschluesselung in reinem Python (FIPS-197), optional beschleunigt durch das Paket
    "cryptography", falls installiert
  * Argon2id (RFC 9106) in reinem Python, optional beschleunigt durch "argon2-cffi" oder "cryptography"
  * PBKDF2-HMAC-SHA256 und HKDF-Expand ueber hashlib/hmac
  * Bitwarden-EncString-Format (Typ 0, 1, 2) mit MAC-Pruefung

Das Verfahren entspricht dem Bitwarden Security Whitepaper:
  Master-Schluessel = KDF(Master-Passwort, E-Mail klein/getrimmt)   [PBKDF2-SHA256 oder Argon2id]
  gestreckt per HKDF-Expand(SHA-256, info="enc"/"mac")  -> 32 + 32 Byte
  users.akey (EncString) -> Nutzerschluessel (64 Byte), ciphers.key -> Eintragsschluessel
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import sys
from array import array

# ----------------------------------------------------------------------------------------------
# Fehler
# ----------------------------------------------------------------------------------------------


class CryptoError(Exception):
    """Allgemeiner Fehler bei der Entschluesselung."""


class MacError(CryptoError):
    """MAC stimmt nicht (falscher Schluessel oder veraenderte Daten)."""


class UnsupportedError(CryptoError):
    """Verfahren/Format wird von dieser Version nicht unterstuetzt."""


# ----------------------------------------------------------------------------------------------
# Optionale Beschleuniger (nie Pflicht)
# ----------------------------------------------------------------------------------------------

_FORCE_PURE = bool(os.environ.get("RESCUE_PURE_PYTHON"))
_aes_accel = None
_argon_accel = None  # ("argon2-cffi" | "cryptography", callable)


def set_pure_python(flag: bool) -> None:
    """Beschleuniger abschalten (fuer Tests und Vergleiche)."""
    global _FORCE_PURE
    _FORCE_PURE = bool(flag)


def _load_aes_accel():
    global _aes_accel
    if _aes_accel is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            _aes_accel = (Cipher, algorithms, modes)
        except Exception:  # noqa: BLE001 - jeder Importfehler heisst: nicht verfuegbar
            _aes_accel = False
    return _aes_accel


def _load_argon_accel():
    global _argon_accel
    if _argon_accel is None:
        _argon_accel = False
        try:
            from argon2.low_level import Type, hash_secret_raw

            def _f(password, salt, t, m, p, length):
                return hash_secret_raw(
                    secret=password, salt=salt, time_cost=t, memory_cost=m, parallelism=p,
                    hash_len=length, type=Type.ID, version=19,
                )

            _argon_accel = ("argon2-cffi", _f)
        except Exception:  # noqa: BLE001
            try:
                from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

                def _g(password, salt, t, m, p, length):
                    return Argon2id(
                        salt=salt, length=length, iterations=t, lanes=p, memory_cost=m
                    ).derive(password)

                _argon_accel = ("cryptography", _g)
            except Exception:  # noqa: BLE001
                _argon_accel = False
    return _argon_accel


def accelerators() -> dict:
    """Welche Beschleuniger sind aktiv? (fuer Anzeige)"""
    if _FORCE_PURE:
        return {"aes": "reines Python", "argon2": "reines Python"}
    a = _load_aes_accel()
    g = _load_argon_accel()
    return {
        "aes": "cryptography" if a else "reines Python",
        "argon2": g[0] if g else "reines Python",
    }


# ----------------------------------------------------------------------------------------------
# AES-256 (nur Entschluesselung), reines Python
# ----------------------------------------------------------------------------------------------


def _build_aes_tables():
    def xtime(a: int) -> int:
        a <<= 1
        return (a ^ 0x11B) if a & 0x100 else a

    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):  # Erzeuger 3
        exp[i] = x
        log[x] = i
        x ^= xtime(x)
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    def inv(a: int) -> int:
        return 0 if a == 0 else exp[255 - log[a]]

    def rotl8(v: int, n: int) -> int:
        return ((v << n) | (v >> (8 - n))) & 0xFF

    sbox = [0] * 256
    for a in range(256):
        b = inv(a)
        sbox[a] = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63
    inv_sbox = [0] * 256
    for a in range(256):
        inv_sbox[sbox[a]] = a

    def mul(a: int, k: int) -> int:
        return 0 if a == 0 else exp[log[a] + log[k]]

    mul9 = [mul(a, 9) for a in range(256)]
    mul11 = [mul(a, 11) for a in range(256)]
    mul13 = [mul(a, 13) for a in range(256)]
    mul14 = [mul(a, 14) for a in range(256)]
    return sbox, inv_sbox, mul9, mul11, mul13, mul14


_SBOX, _INV_SBOX, _M9, _M11, _M13, _M14 = _build_aes_tables()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_KEY_SCHEDULE_CACHE: dict = {}


def _expand_key(key: bytes):
    """AES-256-Schluesselexpansion -> 15 Rundenschluessel zu je 16 Byte."""
    cached = _KEY_SCHEDULE_CACHE.get(key)
    if cached is not None:
        return cached
    if len(key) != 32:
        raise CryptoError("AES-256 braucht einen 32-Byte-Schluessel (hat %d)" % len(key))
    nk, nr = 8, 14
    w = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    rks = [sum(w[4 * r: 4 * r + 4], []) for r in range(nr + 1)]
    if len(_KEY_SCHEDULE_CACHE) > 4096:
        _KEY_SCHEDULE_CACHE.clear()
    _KEY_SCHEDULE_CACHE[key] = rks
    return rks


# Index-Umordnung fuer InvShiftRows (Zustand spaltenweise: Index = 4*Spalte + Zeile)
_INV_SHIFT = [0] * 16
for _c in range(4):
    for _r in range(4):
        _INV_SHIFT[_c * 4 + _r] = ((_c + _r) % 4) * 4 + _r


def _decrypt_block(rks, block: bytes) -> bytes:
    rk = rks[14]
    s = [b ^ k for b, k in zip(block, rk)]
    inv_shift = _INV_SHIFT
    inv_sbox = _INV_SBOX
    m9, m11, m13, m14 = _M9, _M11, _M13, _M14
    for rnd in range(13, 0, -1):
        t = [0] * 16
        for i in range(16):
            t[inv_shift[i]] = s[i]
        rk = rks[rnd]
        t = [inv_sbox[b] ^ k for b, k in zip(t, rk)]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            out[c] = m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3]
            out[c + 1] = m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3]
            out[c + 2] = m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3]
            out[c + 3] = m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]
        s = out
    t = [0] * 16
    for i in range(16):
        t[inv_shift[i]] = s[i]
    rk = rks[0]
    return bytes(inv_sbox[b] ^ k for b, k in zip(t, rk))


def aes256_cbc_decrypt_raw(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-256-CBC entschluesseln, OHNE Padding zu entfernen."""
    if len(iv) != 16:
        raise CryptoError("IV muss 16 Byte lang sein")
    if len(data) == 0 or len(data) % 16 != 0:
        raise CryptoError("Chiffretext hat keine gueltige Laenge")
    if not _FORCE_PURE:
        acc = _load_aes_accel()
        if acc:
            Cipher, algorithms, modes = acc
            dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            return dec.update(data) + dec.finalize()
    rks = _expand_key(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        blk = data[off: off + 16]
        plain = _decrypt_block(rks, blk)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = blk
    return bytes(out)


def aes256_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-256-CBC entschluesseln und PKCS#7-Padding pruefen/entfernen."""
    raw = aes256_cbc_decrypt_raw(key, iv, data)
    pad = raw[-1]
    if pad < 1 or pad > 16 or raw[-pad:] != bytes([pad]) * pad:
        raise CryptoError("Ungueltiges Padding (falscher Schluessel oder defekte Daten)")
    return raw[:-pad]


# ----------------------------------------------------------------------------------------------
# Argon2id (RFC 9106), reines Python
# ----------------------------------------------------------------------------------------------

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF
_GB_ORDER = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
             (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
_COL_IDX = [[2 * i + 16 * j + k for j in range(8) for k in (0, 1)] for i in range(8)]


def _perm(v):
    """Permutation P (Blake2b-Runde, modifiziert) ueber 16 Woerter, in place."""
    for a, b, c, d in _GB_ORDER:
        va, vb, vc, vd = v[a], v[b], v[c], v[d]
        va = (va + vb + 2 * (va & _M32) * (vb & _M32)) & _M64
        vd ^= va
        vd = ((vd >> 32) | (vd << 32)) & _M64
        vc = (vc + vd + 2 * (vc & _M32) * (vd & _M32)) & _M64
        vb ^= vc
        vb = ((vb >> 24) | (vb << 40)) & _M64
        va = (va + vb + 2 * (va & _M32) * (vb & _M32)) & _M64
        vd ^= va
        vd = ((vd >> 16) | (vd << 48)) & _M64
        vc = (vc + vd + 2 * (vc & _M32) * (vd & _M32)) & _M64
        vb ^= vc
        vb = ((vb >> 63) | (vb << 1)) & _M64
        v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _compress(x, y):
    """Kompressionsfunktion G(X, Y) ueber 128 64-Bit-Woerter."""
    r = [a ^ b for a, b in zip(x, y)]
    q = r[:]
    for i in range(8):
        row = q[16 * i: 16 * i + 16]
        _perm(row)
        q[16 * i: 16 * i + 16] = row
    for i in range(8):
        idx = _COL_IDX[i]
        col = [q[j] for j in idx]
        _perm(col)
        for j, val in zip(idx, col):
            q[j] = val
    return [a ^ b for a, b in zip(q, r)]


def _blake2b(data: bytes, n: int) -> bytes:
    return hashlib.blake2b(data, digest_size=n).digest()


def _hprime(data: bytes, t: int) -> bytes:
    """Variable-Length-Hash H' aus RFC 9106 Abschnitt 3.3."""
    prefix = struct.pack("<I", t)
    if t <= 64:
        return _blake2b(prefix + data, t)
    r = -(-t // 32) - 2
    v = _blake2b(prefix + data, 64)
    out = [v[:32]]
    for _ in range(2, r + 1):
        v = _blake2b(v, 64)
        out.append(v[:32])
    v = _blake2b(v, t - 32 * r)
    out.append(v)
    return b"".join(out)


def argon2id_pure(password: bytes, salt: bytes, time_cost: int, memory_kib: int, parallelism: int,
                  length: int = 32, secret: bytes = b"", ad: bytes = b"", progress=None) -> bytes:
    """Argon2id Version 0x13 in reinem Python. Fuer 64 MiB / 3 Durchlaeufe dauert das Minuten."""
    if sys.byteorder != "little":
        raise UnsupportedError("Reines Argon2 setzt eine Little-Endian-Maschine voraus")
    p, m, t = parallelism, memory_kib, time_cost
    if p < 1 or t < 1 or m < 8 * p or length < 4:
        raise CryptoError("Ungueltige Argon2-Parameter")
    h0 = _blake2b(
        struct.pack("<IIIIII", p, length, m, t, 0x13, 2)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<I", len(secret)) + secret
        + struct.pack("<I", len(ad)) + ad,
        64,
    )
    mp = 4 * p * (m // (4 * p))  # tatsaechlich genutzter Speicher in KiB (Bloecke)
    q = mp // p  # Spalten je Spur
    seg = q // 4
    mem = array("Q")
    mem.frombytes(bytes(1024 * mp))
    for lane in range(p):
        for col in (0, 1):
            blk = _hprime(h0 + struct.pack("<II", col, lane), 1024)
            off = (lane * q + col) * 128
            mem[off: off + 128] = array("Q", struct.unpack("<128Q", blk))
    zero = [0] * 128
    total = t * 4 * p
    done = 0
    for r in range(t):
        for s in range(4):
            for lane in range(p):
                start = 2 if (r == 0 and s == 0) else 0
                indep = r == 0 and s < 2
                addr = None
                addr_k = -1
                for i in range(start, seg):
                    col = s * seg + i
                    cur = (lane * q + col) * 128
                    prev_col = col - 1 if col > 0 else q - 1
                    prev = (lane * q + prev_col) * 128
                    if indep:
                        k = i // 128
                        if k != addr_k:
                            z = [0] * 128
                            z[0], z[1], z[2], z[3], z[4], z[5], z[6] = r, lane, s, mp, t, 2, k + 1
                            addr = _compress(zero, _compress(zero, z))
                            addr_k = k
                        rnd = addr[i % 128]
                    else:
                        rnd = mem[prev]
                    j1 = rnd & _M32
                    j2 = rnd >> 32
                    ref_lane = lane if (r == 0 and s == 0) else j2 % p
                    same = ref_lane == lane
                    if r == 0:
                        if s == 0:
                            area = i - 1
                        elif same:
                            area = s * seg + i - 1
                        else:
                            area = s * seg - (1 if i == 0 else 0)
                    else:
                        area = (q - seg + i - 1) if same else (q - seg - (1 if i == 0 else 0))
                    x = (j1 * j1) >> 32
                    y = (area * x) >> 32
                    zpos = area - 1 - y
                    startpos = 0 if r == 0 else (0 if s == 3 else (s + 1) * seg)
                    ref_col = (startpos + zpos) % q
                    ref = (ref_lane * q + ref_col) * 128
                    new = _compress(mem[prev: prev + 128], mem[ref: ref + 128])
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, mem[cur: cur + 128])]
                    mem[cur: cur + 128] = array("Q", new)
                done += 1
                if progress:
                    progress(done / total)
    final = [0] * 128
    for lane in range(p):
        off = (lane * q + q - 1) * 128
        final = [a ^ b for a, b in zip(final, mem[off: off + 128])]
    return _hprime(struct.pack("<128Q", *final), length)


def argon2id(password: bytes, salt: bytes, time_cost: int, memory_kib: int, parallelism: int,
             length: int = 32, progress=None) -> bytes:
    """Argon2id mit Beschleuniger, falls vorhanden, sonst reines Python."""
    if not _FORCE_PURE:
        acc = _load_argon_accel()
        if acc:
            try:
                return acc[1](password, salt, time_cost, memory_kib, parallelism, length)
            except Exception:  # noqa: BLE001 - dann eben langsam, aber sicher
                pass
    return argon2id_pure(password, salt, time_cost, memory_kib, parallelism, length, progress=progress)


# ----------------------------------------------------------------------------------------------
# Bitwarden: Schluesselableitung und EncString
# ----------------------------------------------------------------------------------------------

KDF_PBKDF2 = 0
KDF_ARGON2ID = 1


def normalize_email(email: str) -> str:
    return email.strip().lower()


def derive_master_key(password: str, email: str, kdf_type: int, iterations: int,
                      memory_mib: int | None = None, parallelism: int | None = None,
                      progress=None) -> bytes:
    """Master-Schluessel (32 Byte). Salz: E-Mail (PBKDF2) bzw. SHA-256(E-Mail) (Argon2id)."""
    em = normalize_email(email).encode("utf-8")
    pw = password.encode("utf-8")
    if kdf_type == KDF_PBKDF2:
        if iterations < 1:
            raise CryptoError("PBKDF2-Iterationen fehlen")
        return hashlib.pbkdf2_hmac("sha256", pw, em, iterations, 32)
    if kdf_type == KDF_ARGON2ID:
        if not iterations or not memory_mib or not parallelism:
            raise CryptoError("Argon2id braucht Iterationen, Speicher (MiB) und Parallelitaet")
        return argon2id(pw, hashlib.sha256(em).digest(), iterations, memory_mib * 1024, parallelism,
                        32, progress=progress)
    raise UnsupportedError("Unbekannter KDF-Typ %r (bekannt: 0 = PBKDF2, 1 = Argon2id)" % (kdf_type,))


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract (RFC 5869) mit SHA-256."""
    return hmac.new(salt or (b"\x00" * 32), ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-Expand (RFC 5869) mit SHA-256."""
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """Vollstaendiges HKDF (Extract + Expand, RFC 5869) mit SHA-256."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def derive_send_key(key_material: bytes):
    """Bitwarden-Send-Schluessel (makeSendKey): HKDF-SHA256(key_material, 'bitwarden-send', 'send', 64)."""
    if not key_material:
        raise CryptoError("Send-Schluesselmaterial ist leer")
    raw = hkdf(key_material, b"bitwarden-send", b"send", 64)
    return raw[:32], raw[32:]


def stretch_master_key(master_key: bytes):
    """Gestreckter Master-Schluessel: (Verschluesselungsschluessel, MAC-Schluessel)."""
    return hkdf_expand(master_key, b"enc", 32), hkdf_expand(master_key, b"mac", 32)


def client_password_hash(master_key: bytes, password: str) -> str:
    """Hash, den der Client an den Server schickt (Base64)."""
    raw = hashlib.pbkdf2_hmac("sha256", master_key, password.encode("utf-8"), 1, 32)
    return base64.b64encode(raw).decode("ascii")


def verify_server_hash(master_key: bytes, password: str, salt: bytes, iterations: int,
                       stored: bytes) -> bool:
    """Wie Vaultwarden: PBKDF2(client_hash_b64, users.salt, users.password_iterations) == password_hash."""
    h = hashlib.pbkdf2_hmac("sha256", client_password_hash(master_key, password).encode("ascii"),
                            salt, iterations, len(stored))
    return hmac.compare_digest(h, stored)


class EncString:
    """Bitwarden-EncString: '<typ>.<iv>|<chiffretext>|<mac>' (Base64-Teile)."""

    __slots__ = ("type", "iv", "ct", "mac")

    def __init__(self, etype: int, iv: bytes, ct: bytes, mac):
        self.type, self.iv, self.ct, self.mac = etype, iv, ct, mac

    @classmethod
    def parse(cls, value: str) -> "EncString":
        head, dot, rest = value.partition(".")
        if dot and head.isdigit():
            etype = int(head)
        else:  # alte Schreibweise ohne Typ
            etype, rest = None, value
        parts = rest.split("|")
        if etype is None:
            etype = 2 if len(parts) == 3 else 0
        if etype in (0, 1, 2):
            want = 2 if etype == 0 else 3
            if len(parts) != want:
                raise CryptoError("EncString hat nicht die erwartete Form")
            try:
                iv = base64.b64decode(parts[0])
                ct = base64.b64decode(parts[1])
                mac = base64.b64decode(parts[2]) if want == 3 else None
            except Exception as exc:  # noqa: BLE001
                raise CryptoError("EncString ist kein gueltiges Base64") from exc
            return cls(etype, iv, ct, mac)
        raise UnsupportedError(
            "EncString-Typ %d wird von dieser Version nicht unterstuetzt "
            "(0-2 = AES, 3-6 = RSA fuer Organisationen, 7 und hoeher = neue Formate). "
            "Bitte rescue-vaultwarden aktualisieren." % etype
        )


def decrypt_enc_bytes(value: str, enc_key: bytes, mac_key) -> bytes:
    es = EncString.parse(value)
    if es.type == 1:
        raise UnsupportedError("AES-128 (EncString-Typ 1) wird nicht unterstuetzt")
    if es.type == 2:
        if mac_key is None:
            raise MacError("MAC-Schluessel fehlt")
        calc = hmac.new(mac_key, es.iv + es.ct, hashlib.sha256).digest()
        if not hmac.compare_digest(calc, es.mac):
            raise MacError("MAC-Pruefung fehlgeschlagen")
    return aes256_cbc_decrypt(enc_key, es.iv, es.ct)


def decrypt_enc_text(value: str, enc_key: bytes, mac_key) -> str:
    return decrypt_enc_bytes(value, enc_key, mac_key).decode("utf-8")


def unwrap_key(value: str, enc_key: bytes, mac_key):
    """Schluessel entschluesseln, der selbst als EncString abgelegt ist (users.akey, ciphers.key, ...)."""
    raw = decrypt_enc_bytes(value, enc_key, mac_key)
    if len(raw) == 64:
        return raw[:32], raw[32:]
    if len(raw) == 32:
        return raw, None
    raise CryptoError("Entschluesselter Schluessel hat unerwartete Laenge (%d Byte)" % len(raw))


def unwrap_send_key(value: str, enc_key: bytes, mac_key):
    """Send-Schluessel (sends.akey) entschluesseln und per HKDF (bitwarden-send / send) ableiten."""
    raw = decrypt_enc_bytes(value, enc_key, mac_key)
    return derive_send_key(raw)


def decrypt_attachment(blob: bytes, enc_key: bytes, mac_key) -> bytes:
    """Angehaengte Datei: Byte 0 = Typ (2), dann IV (16), MAC (32), Chiffretext."""
    if len(blob) < 1 + 16 + 32 + 16:
        raise CryptoError("Anhang ist zu kurz")
    if blob[0] != 2:
        raise UnsupportedError("Anhang-Format (Typ %d) wird nicht unterstuetzt" % blob[0])
    iv, mac, ct = blob[1:17], blob[17:49], blob[49:]
    if mac_key is None:
        raise MacError("MAC-Schluessel fehlt")
    if not hmac.compare_digest(hmac.new(mac_key, iv + ct, hashlib.sha256).digest(), mac):
        raise MacError("MAC-Pruefung des Anhangs fehlgeschlagen")
    return aes256_cbc_decrypt(enc_key, iv, ct)
