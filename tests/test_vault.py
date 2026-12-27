"""Tests fuer rescue_vaultwarden.vault mit einem selbst erzeugten Test-Tresor (erfundene Daten, OpenSSL-verschluesselt)."""

import csv
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import make_test_vault as mtv  # noqa: E402
from rescue_vaultwarden import crypto  # noqa: E402
from rescue_vaultwarden.vault import Source, Vault, VaultError, _find_age  # noqa: E402
from test_crypto import OPENSSL  # noqa: E402


@unittest.skipIf(OPENSSL is None, "openssl nicht gefunden")
class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rv-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def open(self, path, password=mtv.PASSWORD, email=None, **kw):
        src = Source(path)
        self.addCleanup(src.close)
        return Vault.open(src, password, email, **kw)

    def make(self, name="v", **kw):
        d = os.path.join(self.tmp, name)
        res = mtv.build(d, **kw)
        return d, res

    def item(self, v, uuid):
        return next(i for i in v.items if i.data["id"] == uuid)

    def test_pbkdf2_full_roundtrip(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertIn("PBKDF2", v.kdf)
        login = self.item(v, "c-login-1")
        self.assertEqual(login.name, "Beispiel Bank – Müller & Söhne 日本")
        self.assertEqual(login.username, "max.muster")
        self.assertEqual(login.password, "S3cret!ä#\"'")
        self.assertEqual(login.uris, ["https://bank.example.invalid/login", "https://bank2.example.invalid"])
        self.assertEqual(login.data["notes"], "Zeile 1\nZeile 2")
        self.assertEqual(login.data["login"]["totp"], "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual([(f["name"], f["value"], f["type"]) for f in login.data["fields"]],
                         [("PIN", "4711", 1), ("Kundennr", "12345", 0)])
        self.assertTrue(login.data["favorite"])
        self.assertEqual(v.folder_name(login), "Bank & Finanzen")
        self.assertEqual(login.data["passwordHistory"][0]["password"], "alt-passwort")
        self.assertEqual(login.data["creationDate"], "2026-02-01T10:00:00.000Z")

    def test_pascalcase_login(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        it = self.item(v, "c-login-2")
        self.assertEqual((it.username, it.password, it.uris), ("alt", "alt-pw", ["https://alt.example.invalid"]))

    def test_other_types(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertEqual(self.item(v, "c-note").data["notes"], "Geheime Notiz")
        self.assertEqual(self.item(v, "c-card").data["card"]["number"], "4111111111111111")
        self.assertEqual(self.item(v, "c-card").data["card"]["code"], "123")
        ssh = self.item(v, "c-ssh").data["sshKey"]
        self.assertEqual(ssh["publicKey"], "ssh-ed25519 AAAATEST test")
        self.assertTrue(ssh["privateKey"].startswith("-----BEGIN TEST KEY-----"))

    def test_trash_and_broken_item(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        names = [i.name for i in v.visible()]
        self.assertNotIn("Im Papierkorb", names)
        self.assertIn("Im Papierkorb", [i.name for i in v.visible(include_trash=True)])
        # kaputter Eintrag: Warnung, aber alles andere funktioniert
        self.assertTrue(any("c-broken" in p for p in v.problems))
        self.assertEqual(self.item(v, "c-broken").name, "<<nicht entschluesselbar>>")
        self.assertEqual(self.item(v, "c-login-2").password, "alt-pw")

    def test_wrong_password_and_email(self):
        d, _ = self.make()
        db = os.path.join(d, "db.sqlite3")
        with self.assertRaises(VaultError) as cm:
            self.open(db, password="falsch")
        self.assertIn("Master-Passwort", str(cm.exception))
        with self.assertRaises(VaultError):
            self.open(db, email="andere@example.invalid")

    def test_email_normalisation(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"), email="  TEST.PERSON@EXAMPLE.INVALID ")
        self.assertEqual(len(v.visible()), 7)  # 8 Eintraege, davon 1 im Papierkorb
        self.assertEqual(self.item(v, "c-login-2").username, "alt")

    def test_argon2id_vault(self):
        # kleine Parameter, damit das reine Python-Argon2 schnell genug ist (2 Durchlaeufe, 1 MiB, 2 Spuren)
        d, _ = self.make("argon", kdf={"type": 1, "iter": 2, "mem": 1, "par": 2})
        crypto.set_pure_python(True)
        self.addCleanup(crypto.set_pure_python, False)
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertIn("Argon2id", v.kdf)
        self.assertEqual(self.item(v, "c-login-1").password, "S3cret!ä#\"'")

    def test_pbkdf2_600k(self):
        d, _ = self.make("big", kdf={"type": 0, "iter": 600000})
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertEqual(self.item(v, "c-login-2").password, "alt-pw")

    def test_kdf_override(self):
        d, _ = self.make("ovr", kdf={"type": 0, "iter": 7000})
        conn_path = os.path.join(d, "db.sqlite3")
        import sqlite3
        c = sqlite3.connect(conn_path)
        c.execute("update users set client_kdf_iter = 1")  # falsche Angabe in der DB
        c.commit()
        c.close()
        with self.assertRaises(VaultError):
            self.open(conn_path)
        v = self.open(conn_path, kdf_override={"iterations": 7000})
        self.assertEqual(self.item(v, "c-login-2").username, "alt")

    def test_attachment(self):
        d, (att_plain, _) = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertEqual(len(v.attachments), 1)
        rec = v.attachments[0]
        self.assertEqual(rec["name"], "vertrag.pdf")
        self.assertEqual(v.read_attachment(rec), att_plain)

    def test_tar_source(self):
        d, (att_plain, _) = self.make()
        tar = os.path.join(self.tmp, "backup.tar")
        mtv.make_tar(d, tar)
        v = self.open(tar)
        self.assertEqual(self.item(v, "c-login-2").password, "alt-pw")
        self.assertEqual(v.read_attachment(v.attachments[0]), att_plain)
        fsend = next(s for s in v.sends if s.data["id"] == "s-file-1")
        self.assertEqual(v.read_send_file(fsend), mtv.SEND_FILE_PLAIN)

    def test_wal_file_is_used(self):
        conn, db, _, _ = mtv.build(os.path.join(self.tmp, "walsrc"), wal=True)
        try:
            self.assertTrue(os.path.exists(db + "-wal") and os.path.getsize(db + "-wal") > 0)
            dest = os.path.join(self.tmp, "walcopy")
            mtv.copy_with_wal(db, dest)
        finally:
            conn.close()
        v = self.open(os.path.join(dest, "db.sqlite3"))
        self.assertEqual(self.item(v, "c-login-2").password, "alt-pw")

    def test_exports(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        jp = os.path.join(self.tmp, "out.json")
        n = v.export_json(jp)
        with open(jp, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertFalse(data["encrypted"])
        self.assertEqual(len(data["items"]), n)
        self.assertEqual(data["folders"][0]["name"], "Bank & Finanzen")
        first = next(i for i in data["items"] if i["id"] == "c-login-1")
        self.assertEqual(first["folderId"], "f-1")
        self.assertEqual(first["login"]["username"], "max.muster")
        self.assertEqual(len(first["login"]["fido2Credentials"]), 1)
        self.assertEqual(first["login"]["fido2Credentials"][0]["rpId"], "bank.example.invalid")
        self.assertEqual(first["login"]["fido2Credentials"][0]["keyValue"], "FAKE-PKCS8-PRIVATE-KEY-BANK")
        self.assertIn("sends", data)
        st = next(s for s in data["sends"] if s["id"] == "s-text-1")
        self.assertEqual(st["text"]["text"], "Streng geheimer Einmaltext äöü!")
        self.assertTrue(st["text"]["hidden"])
        cp = os.path.join(self.tmp, "out.csv")
        v.export_csv(cp)
        with open(cp, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        r1 = next(r for r in rows if r["login_username"] == "max.muster")
        self.assertEqual(r1["folder"], "Bank & Finanzen")
        self.assertEqual(r1["login_uri"].split("\n")[0], "https://bank.example.invalid/login")
        self.assertIn("PIN: 4711", r1["fields"])
        self.assertTrue(all(r["type"] in ("login", "note") for r in rows))

    def test_search(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertEqual([i.data["id"] for i in v.search("bank2")], ["c-login-1"])
        self.assertEqual([i.data["id"] for i in v.search("MAX.MUSTER")], ["c-login-1"])
        self.assertEqual(v.search("papierkorb"), [])

    def test_unsupported_user_key_format(self):
        d, _ = self.make("new", akey_override="7.irgendeinneuesformat")
        with self.assertRaises(VaultError) as cm:
            self.open(os.path.join(d, "db.sqlite3"))
        self.assertIn("nicht unterstuetzt", str(cm.exception))

    def test_fido2_passkeys(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        pk1 = self.item(v, "c-login-1").fido2_credentials[0]
        self.assertEqual(pk1["credentialId"], "cred-id-bank-001")
        self.assertEqual(pk1["keyType"], "public-key")
        self.assertEqual(pk1["keyAlgorithm"], "ECDSA")
        self.assertEqual(pk1["keyCurve"], "P-256")
        self.assertEqual(pk1["keyValue"], "FAKE-PKCS8-PRIVATE-KEY-BANK")
        self.assertEqual(pk1["rpId"], "bank.example.invalid")
        self.assertEqual(pk1["rpName"], "Beispiel Bank Passkey")
        self.assertEqual(pk1["userHandle"], "dXNlci1oYW5kbGUtMQ")
        self.assertEqual(pk1["userName"], "max.passkey")
        self.assertEqual(pk1["userDisplayName"], "Max Mustermann")
        self.assertEqual(pk1["counter"], "7")
        self.assertEqual(pk1["discoverable"], "true")
        self.assertEqual(pk1["creationDate"], "2026-05-01T08:30:00.000Z")
        # PascalCase-FIDO2 (aelteres/alternatives Schema)
        pk2 = self.item(v, "c-login-2").fido2_credentials[0]
        self.assertEqual(pk2["credentialId"], "cred-id-alt-002")
        self.assertEqual(pk2["rpId"], "alt.example.invalid")
        self.assertEqual(pk2["discoverable"], "false")
        self.assertIsNone(pk2["userDisplayName"])
        # Suche findet Eintraege ueber Passkey-Metadaten
        self.assertEqual([i.data["id"] for i in v.search("max.passkey")], ["c-login-1"])
        self.assertEqual([i.data["id"] for i in v.search("alt app")], ["c-login-2"])

    def test_sends_text_file_and_broken(self):
        d, _ = self.make()
        v = self.open(os.path.join(d, "db.sqlite3"))
        self.assertEqual(len(v.sends), 3)
        st = next(s for s in v.sends if s.data["id"] == "s-text-1")
        self.assertTrue(st.is_text)
        self.assertEqual(st.name, "Geheimer Text-Send")
        self.assertEqual(st.text, "Streng geheimer Einmaltext äöü!")
        self.assertTrue(st.text_hidden)
        self.assertEqual(st.data["notes"], "Private Send-Notiz")
        self.assertTrue(st.data["passwordProtected"])
        self.assertTrue(st.data["hideEmail"])
        self.assertEqual(st.data["accessCount"], 2)
        self.assertEqual(st.data["maxAccessCount"], 5)
        self.assertEqual(st.data["expirationDate"], "2026-06-01T10:00:00.000Z")
        sf = next(s for s in v.sends if s.data["id"] == "s-file-1")
        self.assertTrue(sf.is_file)
        self.assertEqual(sf.name, "Übergabe Datei-Send")
        self.assertEqual(sf.file_id, "file-1")
        self.assertEqual(sf.file_name, "dokument.txt")
        self.assertEqual(sf.file_size, len(mtv.SEND_FILE_PLAIN))
        self.assertTrue(sf.data["disabled"])
        self.assertEqual(v.read_send_file(sf), mtv.SEND_FILE_PLAIN)
        # defekter Send -> Warnung, aber kein Absturz
        sb = next(s for s in v.sends if s.data["id"] == "s-broken")
        self.assertEqual(sb.name, "<<nicht entschluesselbar>>")
        self.assertTrue(any("s-broken" in p for p in v.problems))
        # Suche in Sends
        self.assertEqual([s.data["id"] for s in v.search_sends("dokument.txt")], ["s-file-1"])
        self.assertEqual([s.data["id"] for s in v.search_sends("private send-notiz")], ["s-text-1"])

    def test_find_age_next_to_frozen_executable(self):
        stick = os.path.join(self.tmp, "stick")
        other = os.path.join(self.tmp, "other-cwd")
        os.makedirs(stick)
        os.makedirs(other)
        fake_age = os.path.join(stick, "age.exe" if sys.platform.startswith("win") else "age")
        with open(fake_age, "wb") as fh:
            fh.write(b"")
        fake_exe = os.path.join(stick, "rescue-vaultwarden.exe")
        with mock.patch("shutil.which", return_value=None), \
                mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch.object(sys, "executable", fake_exe), \
                mock.patch.object(sys, "argv", [os.path.join(other, "ignored")]), \
                mock.patch("os.getcwd", return_value=other):
            self.assertEqual(_find_age(), fake_age)

    def test_source_never_modifies_original(self):
        d, _ = self.make()
        db = os.path.join(d, "db.sqlite3")
        with open(db, "rb") as fh:
            before = fh.read()
        self.open(db)
        with open(db, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertEqual(sorted(os.listdir(d)), ["attachments", "db.sqlite3", "sends"])


if __name__ == "__main__":
    unittest.main()
