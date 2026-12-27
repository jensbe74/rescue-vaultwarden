"""Tests fuer die Kommandozeile (ohne echtes Terminal: getpass/input werden ersetzt)."""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import make_test_vault as mtv  # noqa: E402
from rescue_vaultwarden import cli  # noqa: E402
from test_crypto import OPENSSL  # noqa: E402


def run(argv, password, inputs=()):
    out, err = io.StringIO(), io.StringIO()
    it = iter(inputs)
    with mock.patch("getpass.getpass", return_value=password), \
            mock.patch("builtins.input", side_effect=lambda *_a: next(it)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


@unittest.skipIf(OPENSSL is None, "openssl nicht gefunden")
class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rv-cli-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d = os.path.join(self.tmp, "v")
        mtv.build(self.d)
        self.db = os.path.join(self.d, "db.sqlite3")

    def test_selftest(self):
        rc, out, _ = run(["--selftest", "--lang", "en"], "")
        self.assertEqual(rc, 0)
        self.assertIn("Result: OK", out)

    def test_batch_export_and_attachments(self):
        js, cs, ad, sd = (os.path.join(self.tmp, n) for n in ("o.json", "o.csv", "att", "sends"))
        rc, out, err = run([self.db, "--email", mtv.EMAIL, "--export-json", js, "--export-csv", cs,
                            "--save-attachments", ad, "--save-sends", sd, "--lang", "de"], mtv.PASSWORD)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.getsize(js) > 100 and os.path.getsize(cs) > 50)
        files = os.listdir(ad)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].endswith("vertrag.pdf"))
        sfiles = os.listdir(sd)
        self.assertEqual(len(sfiles), 1)
        self.assertTrue(sfiles[0].endswith("dokument.txt"))
        with open(os.path.join(sd, sfiles[0]), "rb") as fh:
            self.assertEqual(fh.read(), mtv.SEND_FILE_PLAIN)
        self.assertIn("Entschluesselt", out)
        self.assertIn("3 Sends", out)
        self.assertNotIn(mtv.PASSWORD, out + err)

    def test_wrong_password_exit_code(self):
        rc, out, err = run([self.db, "--email", mtv.EMAIL, "--export-json", os.path.join(self.tmp, "x.json")], "falsch")
        self.assertEqual(rc, 2)
        self.assertIn("Master-Passwort", err)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "x.json")))

    def test_interactive_session(self):
        sdir = os.path.join(self.tmp, "interactive-sends")
        rc, out, err = run([self.db, "--lang", "de"], mtv.PASSWORD,
                           inputs=["", "search bank2", "show 1", "show 1 -p", "attachments",
                                   "sends", "send 2", "send 2 -p", "send 3", "save-send 3 " + sdir,
                                   "problems", "bogus", "quit"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Beispiel Bank", out)
        self.assertIn("********", out)               # ohne -p maskiert
        self.assertIn("S3cret!", out)                 # mit -p sichtbar
        self.assertIn("bank.example.invalid", out)    # Passkey-RP-ID
        self.assertIn("FAKE-PKCS8-PRIVATE-KEY-BANK", out)  # Passkey-Schluessel mit -p
        self.assertIn("vertrag.pdf", out)
        self.assertIn("Geheimer Text-Send", out)
        self.assertIn("Streng geheimer Einmaltext", out)
        self.assertIn("dokument.txt", out)
        self.assertTrue(any(f.endswith("dokument.txt") for f in os.listdir(sdir)))
        self.assertIn("Suche nach 'bogus'", out)       # unbekannter Befehl = Suchbegriff

    def test_passkey_and_hidden_send_masked_without_p(self):
        rc, out, err = run([self.db, "--lang", "de"], mtv.PASSWORD,
                           inputs=["", "search bank2", "show 1", "sends geheimer", "send 1", "quit"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Passkey:", out)
        self.assertIn("bank.example.invalid", out)
        self.assertNotIn("FAKE-PKCS8-PRIVATE-KEY-BANK", out)
        self.assertIn("Geheimer Text-Send", out)
        self.assertNotIn("Streng geheimer Einmaltext", out)
        self.assertIn("send N -p", out)

    def test_paging_folders_and_bare_number(self):
        with mock.patch.object(cli.Session, "page_size", return_value=3):
            rc, out, err = run([self.db, "--lang", "de"], mtv.PASSWORD,
                               inputs=["", "list", "n", "n", "n", "p", "folders", "folder 1", "1", "folder bank", "mein bank"
                                       " konto", "quit"])
        self.assertEqual(rc, 0, err)
        self.assertIn("7 Eintraege. Einfach einen Suchbegriff", out)   # beim Start keine Gesamtliste
        self.assertIn("Seite 1/3", out)
        self.assertIn("Seite 2/3", out)
        self.assertIn("Seite 3/3", out)
        self.assertIn("Keine weitere Seite", out)                       # hinter der letzten Seite
        self.assertIn("Bank & Finanzen (1)", out)
        self.assertIn("(ohne Ordner) (6)", out)
        self.assertIn("Name:       Beispiel Bank", out)                 # Nummer allein zeigt den Eintrag
        self.assertIn("Suche nach 'mein bank konto'", out)             # mehrere Woerter ohne Befehl = Suche

    def test_main_closes_and_removes_temp(self):
        before = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("rescue-")}
        run([self.db, "--email", mtv.EMAIL, "--export-json", os.path.join(self.tmp, "t.json")], mtv.PASSWORD)
        after = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("rescue-")}
        self.assertEqual(before, after)

    def test_password_from_stdin(self):
        out, err = io.StringIO(), io.StringIO()
        js = os.path.join(self.tmp, "s.json")
        # stdin liefert UTF-8-Bytes, ist aber (wie unter Windows ueblich) als cp1252 geoeffnet
        fake = io.TextIOWrapper(io.BytesIO((mtv.PASSWORD + "\n").encode("utf-8")), encoding="cp1252")
        with mock.patch("sys.stdin", fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([self.db, "--email", mtv.EMAIL, "--password-stdin", "--export-json", js])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertTrue(os.path.getsize(js) > 100)


if __name__ == "__main__":
    unittest.main()
