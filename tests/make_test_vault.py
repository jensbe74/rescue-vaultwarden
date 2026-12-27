"""Erzeugt einen Test-Tresor mit ERFUNDENEN Daten im Aufbau einer Vaultwarden-Datenbank.

Die AES-Verschluesselung laeuft ueber OpenSSL (unabhaengig vom Entschluesseler in rescue_vaultwarden),
alles andere ueber hashlib/hmac. Es werden nur Testdaten verwendet, keine echten Zugangsdaten.
"""

import base64
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile

from test_crypto import OPENSSL

EMAIL = "Test.Person@example.invalid"
PASSWORD = "Test-Paßwort äöü 123!"  # absichtlich mit Sonderzeichen
USER_UUID = "00000000-0000-0000-0000-000000000001"
SEND_FILE_PLAIN = "Geheimer Send-Dateiinhalt äöü 123\n".encode("utf-8") * 40


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def aes_cbc_encrypt(key, iv, plain):
    r = subprocess.run([OPENSSL, "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                       input=plain, capture_output=True, check=True)
    return r.stdout


def enc_string(plain, key):
    """key = (enc32, mac32). Gibt '2.iv|ct|mac' zurueck."""
    if isinstance(plain, str):
        plain = plain.encode("utf-8")
    iv = os.urandom(16)
    ct = aes_cbc_encrypt(key[0], iv, plain)
    mac = hmac.new(key[1], iv + ct, hashlib.sha256).digest()
    return "2.%s|%s|%s" % (b64(iv), b64(ct), b64(mac))


def hkdf_expand(prk, info):
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def send_key_from_material(km: bytes):
    """Unabhaengige HKDF-SHA256-Ableitung (salt='bitwarden-send', info='send', 64 Byte)."""
    prk = hmac.new(b"bitwarden-send", km, hashlib.sha256).digest()
    t1 = hmac.new(prk, b"send\x01", hashlib.sha256).digest()
    t2 = hmac.new(prk, t1 + b"send\x02", hashlib.sha256).digest()
    return t1, t2


def master_key(password, email, kdf):
    em = email.strip().lower().encode()
    if kdf["type"] == 0:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), em, kdf["iter"], 32)
    r = subprocess.run([OPENSSL, "kdf", "-keylen", "32", "-binary", "-kdfopt", "hexpass:" + password.encode().hex(),
                        "-kdfopt", "hexsalt:" + hashlib.sha256(em).digest().hex(), "-kdfopt", "iter:%d" % kdf["iter"],
                        "-kdfopt", "memcost:%d" % (kdf["mem"] * 1024), "-kdfopt", "lanes:%d" % kdf["par"],
                        "-kdfopt", "threads:1", "ARGON2ID"], capture_output=True, check=True)
    return r.stdout


SCHEMA = """
create table users (uuid text primary key, created_at text, updated_at text, email text, name text,
  password_hash blob, salt blob, password_iterations integer, akey text, client_kdf_type integer,
  client_kdf_iter integer, client_kdf_memory integer, client_kdf_parallelism integer);
create table ciphers (uuid text primary key, created_at text, updated_at text, user_uuid text, organization_uuid text,
  atype integer, name text, notes text, fields text, data text, password_history text, deleted_at text,
  reprompt integer, key text);
create table folders (uuid text primary key, created_at text, updated_at text, user_uuid text, name text);
create table folders_ciphers (cipher_uuid text, folder_uuid text);
create table favorites (user_uuid text, cipher_uuid text);
create table attachments (id text primary key, cipher_uuid text, file_name text, file_size integer, akey text);
create table sends (uuid text primary key, user_uuid text, organization_uuid text, name text not null, notes text,
  atype integer not null, data text not null, akey text not null, password_hash blob, password_salt blob,
  password_iter integer, max_access_count integer, access_count integer not null, creation_date text not null,
  revision_date text not null, expiration_date text, deletion_date text not null, disabled integer not null,
  hide_email integer);
"""


def build(directory, kdf=None, password=PASSWORD, email=EMAIL, akey_override=None, wal=False):
    """Legt directory/db.sqlite3 und directory/attachments/... an. Gibt die erwarteten Klartexte zurueck."""
    kdf = kdf or {"type": 0, "iter": 5000}
    os.makedirs(directory, exist_ok=True)
    db = os.path.join(directory, "db.sqlite3")
    if os.path.exists(db):
        os.remove(db)
    mk = master_key(password, email, kdf)
    stretched = (hkdf_expand(mk, b"enc"), hkdf_expand(mk, b"mac"))
    user_key_raw = os.urandom(64)
    user_key = (user_key_raw[:32], user_key_raw[32:])
    akey = akey_override or enc_string(user_key_raw, stretched)
    salt = os.urandom(64)
    client_hash = b64(hashlib.pbkdf2_hmac("sha256", mk, password.encode(), 1, 32))
    stored = hashlib.pbkdf2_hmac("sha256", client_hash.encode(), salt, 1000, 32)
    conn = sqlite3.connect(db)
    if wal:
        conn.execute("pragma journal_mode=wal")
        conn.execute("pragma wal_autocheckpoint=0")
    conn.executescript(SCHEMA)
    conn.execute("insert into users values (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (USER_UUID, "2026-01-01 10:00:00", "2026-01-01 10:00:00", email, "Test", stored, salt, 1000, akey,
                  kdf["type"], kdf["iter"], kdf.get("mem"), kdf.get("par")))
    expected = {}
    ek = lambda: os.urandom(64)  # noqa: E731

    def add(uuid, atype, name, notes=None, data=None, fields=None, key=None, deleted=None, folder=None, fav=False,
            history=None):
        use = user_key
        wrapped = None
        if key == "item":
            raw = ek()
            use = (raw[:32], raw[32:])
            wrapped = enc_string(raw, user_key)
        conn.execute("insert into ciphers values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (uuid, "2026-02-01 10:00:00", "2026-03-01 11:00:00", USER_UUID, None, atype, enc_string(name, use),
                      enc_string(notes, use) if notes else None,
                      json.dumps(fields(use)) if fields else None, json.dumps(data(use)) if data else None,
                      json.dumps(history(use)) if history else None, deleted, 0, wrapped))
        if folder:
            conn.execute("insert into folders_ciphers values (?,?)", (uuid, folder))
        if fav:
            conn.execute("insert into favorites values (?,?)", (USER_UUID, uuid))
        return use

    conn.execute("insert into folders values (?,?,?,?,?)",
                 ("f-1", "2026-01-02 00:00:00", "2026-01-02 00:00:00", USER_UUID, enc_string("Bank & Finanzen", user_key)))

    # 1: Login mit eigenem Eintragsschluessel, camelCase, Felder, Favorit, Ordner, Passwort-Historie, Passkey (FIDO2)
    add("c-login-1", 1, "Beispiel Bank – Müller & Söhne 日本", notes="Zeile 1\nZeile 2",
        data=lambda k: {"username": enc_string("max.muster", k), "password": enc_string("S3cret!ä#\"'", k),
                        "totp": enc_string("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", k),
                        "uris": [{"uri": enc_string("https://bank.example.invalid/login", k), "match": None},
                                 {"uri": enc_string("https://bank2.example.invalid", k), "match": 1}],
                        "fido2Credentials": [{
                            "credentialId": enc_string("cred-id-bank-001", k),
                            "keyType": enc_string("public-key", k),
                            "keyAlgorithm": enc_string("ECDSA", k),
                            "keyCurve": enc_string("P-256", k),
                            "keyValue": enc_string("FAKE-PKCS8-PRIVATE-KEY-BANK", k),
                            "rpId": enc_string("bank.example.invalid", k),
                            "userHandle": enc_string("dXNlci1oYW5kbGUtMQ", k),
                            "userName": enc_string("max.passkey", k),
                            "counter": enc_string("7", k),
                            "rpName": enc_string("Beispiel Bank Passkey", k),
                            "userDisplayName": enc_string("Max Mustermann", k),
                            "discoverable": enc_string("true", k),
                            "creationDate": "2026-05-01T08:30:00.000Z",
                        }]},
        fields=lambda k: [{"name": enc_string("PIN", k), "value": enc_string("4711", k), "type": 1},
                          {"name": enc_string("Kundennr", k), "value": enc_string("12345", k), "type": 0}],
        key="item", folder="f-1", fav=True,
        history=lambda k: [{"password": enc_string("alt-passwort", k), "lastUsedDate": "2025-01-01T00:00:00.000Z"}])
    # 2: Login ohne Eintragsschluessel, PascalCase-Schluessel (aeltere Vaultwarden-Versionen), inkl. PascalCase-FIDO2
    add("c-login-2", 1, "Altes Format",
        data=lambda k: {"Username": enc_string("alt", k), "Password": enc_string("alt-pw", k),
                        "Uris": [{"Uri": enc_string("https://alt.example.invalid", k), "Match": None}], "Totp": None,
                        "Fido2Credentials": [{
                            "CredentialId": enc_string("cred-id-alt-002", k),
                            "KeyType": enc_string("public-key", k),
                            "KeyAlgorithm": enc_string("ECDSA", k),
                            "KeyCurve": enc_string("P-256", k),
                            "KeyValue": enc_string("FAKE-PKCS8-PRIVATE-KEY-ALT", k),
                            "RpId": enc_string("alt.example.invalid", k),
                            "UserHandle": enc_string("dXNlci1oYW5kbGUtMg", k),
                            "UserName": enc_string("alt.passkey", k),
                            "Counter": enc_string("0", k),
                            "RpName": enc_string("Alt App", k),
                            "UserDisplayName": None,
                            "Discoverable": enc_string("false", k),
                            "CreationDate": "2026-04-15T12:00:00.000Z",
                        }]})
    # 3: Notiz
    add("c-note", 2, "Meine Notiz", notes="Geheime Notiz", data=lambda k: {"type": 0})
    # 4: Karte
    add("c-card", 3, "Visa Test",
        data=lambda k: {"cardholderName": enc_string("Max Muster", k), "brand": enc_string("Visa", k),
                        "number": enc_string("4111111111111111", k), "expMonth": enc_string("12", k),
                        "expYear": enc_string("2030", k), "code": enc_string("123", k)}, key="item")
    # 5: SSH-Schluessel (Typ 5)
    add("c-ssh", 5, "Server-Schluessel",
        data=lambda k: {"privateKey": enc_string("-----BEGIN TEST KEY-----\nabc\n-----END TEST KEY-----", k),
                        "publicKey": enc_string("ssh-ed25519 AAAATEST test", k),
                        "keyFingerprint": enc_string("SHA256:testtest", k)})
    # 6: geloeschter Eintrag
    add("c-trash", 1, "Im Papierkorb", data=lambda k: {"username": enc_string("weg", k), "password": enc_string("weg", k)},
        deleted="2026-04-01 12:00:00")
    # 7: Eintrag mit Anhang (Anhang hat eigenen Schluessel)
    use = add("c-att", 1, "Mit Anhang", data=lambda k: {"username": enc_string("u", k), "password": enc_string("p", k)},
              key="item")
    att_plain = os.urandom(5000) + "Anhangsinhalt äöü".encode()
    ak = ek()
    ak_pair = (ak[:32], ak[32:])
    iv = os.urandom(16)
    ct = aes_cbc_encrypt(ak_pair[0], iv, att_plain)
    mac = hmac.new(ak_pair[1], iv + ct, hashlib.sha256).digest()
    att_dir = os.path.join(directory, "attachments", "c-att")
    os.makedirs(att_dir, exist_ok=True)
    with open(os.path.join(att_dir, "att-1"), "wb") as fh:
        fh.write(b"\x02" + iv + mac + ct)
    conn.execute("insert into attachments values (?,?,?,?,?)",
                 ("att-1", "c-att", enc_string("vertrag.pdf", use), len(att_plain), enc_string(ak, use)))
    # 8: kaputter Eintrag (mit fremdem Schluessel verschluesselt) -> darf nur eine Warnung ergeben
    foreign = (os.urandom(32), os.urandom(32))
    conn.execute("insert into ciphers values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 ("c-broken", "2026-02-01 10:00:00", "2026-03-01 11:00:00", USER_UUID, None, 2,
                  enc_string("fremd", foreign), None, None, None, None, None, 0, None))
    # Sends: 1) Text-Send (versteckt + Passwort-Flag), 2) Datei-Send (PascalCase + echte verschluesselte Datei), 3) defekter Send
    km_text = os.urandom(16)
    sk_text = send_key_from_material(km_text)
    conn.execute(
        "insert into sends values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("s-text-1", USER_UUID, None, enc_string("Geheimer Text-Send", sk_text),
         enc_string("Private Send-Notiz", sk_text), 0,
         json.dumps({"text": enc_string("Streng geheimer Einmaltext äöü!", sk_text), "hidden": True}),
         enc_string(km_text, user_key), b"dummy-hash", b"dummy-salt", 100000, 5, 2,
         "2026-05-01 10:00:00", "2026-05-02 10:00:00", "2026-06-01 10:00:00", "2026-06-08 10:00:00", 0, 1),
    )
    km_file = os.urandom(16)
    sk_file = send_key_from_material(km_file)
    siv = os.urandom(16)
    sct = aes_cbc_encrypt(sk_file[0], siv, SEND_FILE_PLAIN)
    smac = hmac.new(sk_file[1], siv + sct, hashlib.sha256).digest()
    send_dir = os.path.join(directory, "sends", "s-file-1")
    os.makedirs(send_dir, exist_ok=True)
    with open(os.path.join(send_dir, "file-1"), "wb") as fh:
        fh.write(b"\x02" + siv + smac + sct)
    conn.execute(
        "insert into sends values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("s-file-1", USER_UUID, None, enc_string("Übergabe Datei-Send", sk_file), None, 1,
         json.dumps({"Id": "file-1", "FileName": enc_string("dokument.txt", sk_file),
                     "Size": len(SEND_FILE_PLAIN), "SizeName": "1.4 KB"}),
         enc_string(km_file, user_key), None, None, None, None, 0,
         "2026-05-03 09:00:00", "2026-05-03 09:00:00", None, "2026-06-10 09:00:00", 1, 0),
    )
    conn.execute(
        "insert into sends values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("s-broken", USER_UUID, None, enc_string("kaputt", foreign), None, 0,
         json.dumps({"text": enc_string("x", foreign), "hidden": False}),
         enc_string(os.urandom(16), foreign), None, None, None, None, 0,
         "2026-05-04 09:00:00", "2026-05-04 09:00:00", None, "2026-06-10 09:00:00", 0, 0),
    )
    conn.commit()
    if wal:
        return conn, db, att_plain, user_key
    conn.close()
    return att_plain, user_key


def make_tar(directory, tar_path):
    with tarfile.open(tar_path, "w") as tar:
        tar.add(os.path.join(directory, "db.sqlite3"), arcname="db.sqlite3")
        tar.add(os.path.join(directory, "attachments"), arcname="attachments")
        sends_dir = os.path.join(directory, "sends")
        if os.path.isdir(sends_dir):
            tar.add(sends_dir, arcname="sends")


def copy_with_wal(db, dest_dir):
    os.makedirs(dest_dir, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db + suffix):
            shutil.copyfile(db + suffix, os.path.join(dest_dir, "db.sqlite3" + suffix))
