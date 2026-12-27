"""Vaultwarden-Datenbank oeffnen, entschluesseln und exportieren (nur Standardbibliothek)."""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile

from . import crypto
from .crypto import CryptoError

# Zeichenfolge, die wie ein symmetrischer EncString aussieht: "2.<b64>|<b64>|<b64>"
_ENC_RE = re.compile(r"^\d\.[A-Za-z0-9+/=_-]+(\|[A-Za-z0-9+/=_-]+){1,2}$")

_FIDO2_KEYS = (
    "credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue",
    "rpId", "userHandle", "userName", "counter", "rpName",
    "userDisplayName", "discoverable", "creationDate",
)


class VaultError(Exception):
    """Fehler beim Oeffnen/Entschluesseln, Text ist fuer den Anwender gedacht."""


# ----------------------------------------------------------------------------------------------
# Quelle vorbereiten (Datenbank oder .tar aus der Sicherung)
# ----------------------------------------------------------------------------------------------


def _find_age() -> str | None:
    """Sucht 'age' / 'age.exe' im PATH, neben der .exe/.pyz (unabhaengig vom Arbeitsverzeichnis) und im CWD."""
    exe = shutil.which("age")
    if exe:
        return exe
    dirs = []
    if getattr(sys, "frozen", False):
        dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
    if sys.argv and sys.argv[0]:
        dirs.append(os.path.dirname(os.path.abspath(sys.argv[0])))
    here = os.path.dirname(os.path.abspath(__file__))
    dirs.append(os.path.abspath(os.path.join(here, "..")))
    dirs.append(os.getcwd())
    seen = set()
    for d in dirs:
        if not d or d in seen:
            continue
        seen.add(d)
        for name in ("age.exe", "age") if sys.platform.startswith("win") else ("age", "age.exe"):
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                return cand
    return None


class Source:
    """Arbeitskopie der Datenbank in einem Temp-Ordner; die Originale werden nie veraendert."""

    def __init__(self, path: str, age_key: str | None = None):
        self.tmp = tempfile.mkdtemp(prefix="rescue-")
        self.db = os.path.join(self.tmp, "db.sqlite3")
        self.attach_root = None
        self.sends_root = None
        try:
            self._prepare(path, age_key)
        except Exception:
            self.close()
            raise

    def _prepare(self, path: str, age_key: str | None) -> None:
        if not os.path.isfile(path):
            raise VaultError("Datei nicht gefunden: %s" % path)
        if path.lower().endswith(".age"):
            path = self._decrypt_age(path, age_key)
        if tarfile.is_tarfile(path):
            self._extract_tar(path)
            root = os.path.join(self.tmp, "attachments")
            self.attach_root = root if os.path.isdir(root) else None
            sroot = os.path.join(self.tmp, "sends")
            self.sends_root = sroot if os.path.isdir(sroot) else None
            if not os.path.isfile(self.db):
                raise VaultError("Im Archiv fehlt db.sqlite3.")
            return
        # normale SQLite-Datei: zusammen mit -wal/-shm in den Temp-Ordner kopieren
        with open(path, "rb") as fh:
            if fh.read(16) != b"SQLite format 3\x00":
                raise VaultError("Das ist keine SQLite-Datenbank: %s" % path)
        shutil.copyfile(path, self.db)
        for suffix in ("-wal", "-shm"):
            if os.path.isfile(path + suffix):
                shutil.copyfile(path + suffix, self.db + suffix)
        base_dir = os.path.dirname(os.path.abspath(path))
        root = os.path.join(base_dir, "attachments")
        self.attach_root = root if os.path.isdir(root) else None
        sroot = os.path.join(base_dir, "sends")
        self.sends_root = sroot if os.path.isdir(sroot) else None

    def _decrypt_age(self, path: str, age_key: str | None) -> str:
        if not age_key:
            raise VaultError("Die Datei ist mit age verschluesselt. Mit --age-key <Schluesseldatei> angeben, "
                             "oder zuerst selbst entschluesseln:  age -d -i schluessel.txt -o vaultwarden.tar %s" % path)
        exe = _find_age()
        if not exe:
            raise VaultError("Das Programm 'age' (Version 1.3 oder neuer fuer Post-Quanten-Schluessel) wurde nicht "
                             "gefunden. In den PATH legen oder direkt neben rescue-vaultwarden (.exe / .pyz) kopieren.")
        out = os.path.join(self.tmp, "archive.tar")
        import subprocess

        r = subprocess.run([exe, "-d", "-i", age_key, "-o", out, path], capture_output=True)
        if r.returncode != 0:
            raise VaultError("age konnte nicht entschluesseln: %s" % r.stderr.decode("utf-8", "replace").strip()[:300])
        return out

    def _extract_tar(self, path: str) -> None:
        with tarfile.open(path) as tar:
            for m in tar:
                name = m.name.replace("\\", "/").lstrip("./")
                parts = [p for p in name.split("/") if p]
                if not m.isreg() or not parts or ".." in parts or name.startswith("/"):
                    continue
                if not (name == "db.sqlite3" or parts[0] in ("attachments", "sends") or name == "INFO.txt"):
                    continue
                dest = os.path.join(self.tmp, *parts)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                src = tar.extractfile(m)
                if src is None:
                    continue
                with open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)

    def close(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


# ----------------------------------------------------------------------------------------------
# Hilfsfunktionen
# ----------------------------------------------------------------------------------------------


def _norm_key(k: str) -> str:
    return k[:1].lower() + k[1:]


def _norm_dict(d):
    return {_norm_key(k): v for k, v in d.items()} if isinstance(d, dict) else {}


def _iso(ts):
    if not ts:
        return None
    s = str(ts).replace(" ", "T")
    if "." not in s:
        s += ".000"
    return s if s.endswith("Z") else s + "Z"


def _cols(conn, table):
    try:
        return {r[1] for r in conn.execute("pragma table_info(%s)" % table)}
    except sqlite3.Error:
        return set()


class _Problems(list):
    def add(self, where, exc):
        self.append("%s: %s" % (where, exc))


class Item:
    """Ein entschluesselter Eintrag; .data entspricht dem Bitwarden-Exportformat."""

    def __init__(self, data: dict, key):
        self.data = data
        self.key = key  # (enc, mac) des Eintrags, fuer Anhaenge

    @property
    def deleted(self):
        return bool(self.data.get("deletedDate"))

    @property
    def name(self):
        return self.data.get("name") or ""

    @property
    def username(self):
        return (self.data.get("login") or {}).get("username") or ""

    @property
    def password(self):
        return (self.data.get("login") or {}).get("password") or ""

    @property
    def uris(self):
        return [u.get("uri") for u in ((self.data.get("login") or {}).get("uris") or []) if u.get("uri")]

    @property
    def fido2_credentials(self):
        return (self.data.get("login") or {}).get("fido2Credentials") or []

    def haystack(self) -> str:
        parts = [self.name, self.username, self.data.get("notes") or ""] + self.uris
        for pk in self.fido2_credentials:
            for k in ("rpId", "rpName", "userName", "userDisplayName"):
                if pk.get(k):
                    parts.append(str(pk[k]))
        return "\n".join(parts).lower()


class Send:
    """Ein entschluesselter Bitwarden-Send (Text oder Datei)."""

    def __init__(self, data: dict, key):
        self.data = data
        self.key = key  # (enc, mac) des Sends, fuer Datei-Sends

    @property
    def name(self):
        return self.data.get("name") or ""

    @property
    def is_text(self):
        return self.data.get("type") == 0

    @property
    def is_file(self):
        return self.data.get("type") == 1

    @property
    def text(self):
        return (self.data.get("text") or {}).get("text") or ""

    @property
    def text_hidden(self):
        return bool((self.data.get("text") or {}).get("hidden"))

    @property
    def file_id(self):
        return (self.data.get("file") or {}).get("id")

    @property
    def file_name(self):
        return (self.data.get("file") or {}).get("fileName") or ""

    @property
    def file_size(self):
        return (self.data.get("file") or {}).get("size")

    def haystack(self) -> str:
        parts = [self.name, self.data.get("notes") or "", self.file_name]
        if self.is_text and not self.text_hidden and self.text:
            parts.append(self.text)
        return "\n".join(parts).lower()


class Vault:
    def __init__(self):
        self.email = ""
        self.kdf = ""
        self.items: list = []
        self.folders: dict = {}
        self.attachments: list = []
        self.sends: list = []
        self.problems = _Problems()
        self._user_key = None
        self._attach_root = None
        self._sends_root = None

    # -- Laden ---------------------------------------------------------------------------------

    @classmethod
    def open(cls, source: Source, password: str, email: str | None = None, kdf_override: dict | None = None,
             progress=None, user_index: int = 0) -> "Vault":
        conn = sqlite3.connect(source.db)
        conn.row_factory = sqlite3.Row
        try:
            return cls._load(conn, source, password, email, kdf_override or {}, progress, user_index)
        except sqlite3.DatabaseError as exc:
            raise VaultError("Die Datenbank ist nicht lesbar oder hat ein unerwartetes Schema: %s" % exc)
        finally:
            conn.close()

    @staticmethod
    def list_users(source: Source) -> list:
        conn = sqlite3.connect(source.db)
        try:
            return [r[0] for r in conn.execute("select email from users order by created_at")]
        except sqlite3.Error as exc:
            raise VaultError("Tabelle 'users' nicht lesbar: %s" % exc)
        finally:
            conn.close()

    @classmethod
    def _load(cls, conn, source, password, email, kdf_override, progress, user_index):
        v = cls()
        urows = conn.execute("select * from users order by created_at").fetchall()
        if not urows:
            raise VaultError("Die Datenbank enthaelt kein Konto.")
        if user_index >= len(urows):
            raise VaultError("Konto Nummer %d gibt es nicht." % (user_index + 1))
        u = urows[user_index]
        ukeys = set(u.keys())
        v.email = email or u["email"]
        kdf_type = kdf_override.get("type", u["client_kdf_type"] if "client_kdf_type" in ukeys else 0)
        iters = kdf_override.get("iterations",
                                 (u["client_kdf_iter"] if "client_kdf_iter" in ukeys else None) or 100000)
        mem = kdf_override.get("memory", u["client_kdf_memory"] if "client_kdf_memory" in ukeys else None)
        par = kdf_override.get("parallelism", u["client_kdf_parallelism"] if "client_kdf_parallelism" in ukeys else None)
        kdf_type = 0 if kdf_type is None else kdf_type
        if kdf_type == crypto.KDF_ARGON2ID:
            v.kdf = "Argon2id (Iterationen %s, Speicher %s MiB, Parallelitaet %s)" % (iters, mem, par)
        else:
            v.kdf = "PBKDF2-SHA256 (%s Iterationen)" % iters
        try:
            master = crypto.derive_master_key(password, v.email, kdf_type, iters, mem, par, progress=progress)
        except crypto.UnsupportedError as exc:
            raise VaultError(str(exc))
        except crypto.CryptoError as exc:
            raise VaultError("Schluesselableitung nicht moeglich: %s" % exc)
        enc, mac = crypto.stretch_master_key(master)
        akey = u["akey"] if "akey" in ukeys else None
        if not akey:
            raise VaultError("Im Konto steht kein verschluesselter Nutzerschluessel (users.akey).")
        try:
            v._user_key = crypto.unwrap_key(akey, enc, mac)
        except crypto.MacError:
            hint = ""
            try:
                if "password_hash" in ukeys and u["password_hash"] and u["salt"] and \
                        crypto.verify_server_hash(master, password, u["salt"], u["password_iterations"], u["password_hash"]):
                    hint = (" Hinweis: Der Passwort-Hash der Datenbank stimmt, die Entschluesselung des Schluessels "
                            "aber nicht. Das Format koennte neuer sein als diese Version.")
            except Exception:  # noqa: BLE001 - nur Zusatzhinweis
                pass
            raise VaultError("Master-Passwort oder E-Mail-Adresse stimmen nicht (die E-Mail muss genau die des Kontos "
                             "sein: %s).%s" % (v.email, hint))
        except crypto.UnsupportedError as exc:
            raise VaultError(str(exc))
        except crypto.CryptoError as exc:
            raise VaultError("Nutzerschluessel konnte nicht entschluesselt werden: %s" % exc)
        v._read_all(conn, u["uuid"], source)
        return v

    def _dec(self, value, key, where):
        if value is None or value == "":
            return None
        try:
            return crypto.decrypt_enc_text(value, key[0], key[1])
        except (CryptoError, UnicodeDecodeError) as exc:
            self.problems.add(where, exc)
            return "<<nicht entschluesselbar>>"

    def _dec_tree(self, obj, key, where):
        if isinstance(obj, str):
            return self._dec(obj, key, where) if _ENC_RE.match(obj) else obj
        if isinstance(obj, list):
            return [self._dec_tree(x, key, where) for x in obj]
        if isinstance(obj, dict):
            return {_norm_key(k): self._dec_tree(val, key, where + "/" + k) for k, val in obj.items()}
        return obj

    def _read_all(self, conn, user_uuid, source):
        ukey = self._user_key
        # Ordner
        if _cols(conn, "folders"):
            for r in conn.execute("select uuid, name from folders where user_uuid = ?", (user_uuid,)):
                self.folders[r["uuid"]] = self._dec(r["name"], ukey, "Ordner") or ""
        folder_of = {}
        if _cols(conn, "folders_ciphers"):
            for r in conn.execute("select cipher_uuid, folder_uuid from folders_ciphers"):
                folder_of[r["cipher_uuid"]] = r["folder_uuid"]
        favs = set()
        if _cols(conn, "favorites"):
            for r in conn.execute("select cipher_uuid from favorites where user_uuid = ?", (user_uuid,)):
                favs.add(r[0])
        ccols = _cols(conn, "ciphers")
        rows = conn.execute("select * from ciphers where user_uuid = ?", (user_uuid,)).fetchall()
        n_org = conn.execute("select count(*) from ciphers where organization_uuid is not null").fetchone()[0] \
            if "organization_uuid" in ccols else 0
        if n_org:
            self.problems.append("Hinweis: %d Eintraege gehoeren zu Organisationen und werden nicht entschluesselt "
                                 "(RSA-Schluessel noetig, nicht unterstuetzt)." % n_org)
        for r in rows:
            self.items.append(self._build_item(r, folder_of, favs))
        self.items.sort(key=lambda it: (it.name.lower(), it.data["id"]))
        # Anhaenge
        if _cols(conn, "attachments"):
            by_id = {it.data["id"]: it for it in self.items}
            for a in conn.execute("select * from attachments"):
                it = by_id.get(a["cipher_uuid"])
                if it is None:
                    continue
                rec = {"id": a["id"], "cipher": a["cipher_uuid"], "item": it, "size": a["file_size"],
                       "akey": a["akey"], "name": None}
                rec["name"] = self._dec(a["file_name"], it.key, "Anhang-Name") or a["id"]
                self.attachments.append(rec)
        self._attach_root = source.attach_root
        self._sends_root = source.sends_root
        # Sends
        scols = _cols(conn, "sends")
        if scols:
            if "user_uuid" in scols:
                srows = conn.execute("select * from sends where user_uuid = ?", (user_uuid,)).fetchall()
            else:
                srows = conn.execute("select * from sends").fetchall()
            for r in srows:
                self.sends.append(self._build_send(r))
            self.sends.sort(key=lambda s: (s.name.lower(), s.data["id"]))

    def _build_send(self, r):
        keys = set(r.keys())
        uuid = r["uuid"]
        where = "Send %s" % uuid
        send_key = None
        if "akey" in keys and r["akey"]:
            try:
                send_key = crypto.unwrap_send_key(r["akey"], self._user_key[0], self._user_key[1])
            except CryptoError as exc:
                self.problems.add("Send-Schluessel %s" % uuid, exc)
        else:
            self.problems.append("%s: Send-Schluessel (akey) fehlt" % where)

        def dec(val, field):
            if val is None or val == "":
                return None
            if send_key is None:
                return "<<nicht entschluesselbar>>"
            return self._dec(val, send_key, where + "/" + field)

        atype = r["atype"] if "atype" in keys else (r["type"] if "type" in keys else 0)
        d = {
            "id": uuid,
            "type": atype,
            "name": dec(r["name"], "name") or "",
            "notes": dec(r["notes"], "notes") if "notes" in keys else None,
            "disabled": bool(r["disabled"]) if "disabled" in keys else False,
            "hideEmail": bool(r["hide_email"]) if "hide_email" in keys and r["hide_email"] is not None else False,
            "passwordProtected": bool(r["password_hash"]) if "password_hash" in keys else False,
            "accessCount": r["access_count"] if "access_count" in keys else 0,
            "maxAccessCount": r["max_access_count"] if "max_access_count" in keys else None,
            "creationDate": _iso(r["creation_date"] if "creation_date" in keys else None),
            "revisionDate": _iso(r["revision_date"] if "revision_date" in keys else None),
            "expirationDate": _iso(r["expiration_date"] if "expiration_date" in keys else None),
            "deletionDate": _iso(r["deletion_date"] if "deletion_date" in keys else None),
        }
        data = {}
        if "data" in keys and r["data"]:
            try:
                data = _norm_dict(json.loads(r["data"]))
            except (ValueError, TypeError):
                self.problems.append("%s: data-JSON ist defekt" % where)
        if send_key is not None:
            data = self._dec_tree(data, send_key, where + "/data")
        elif data:
            data = {k: ("<<nicht entschluesselbar>>" if isinstance(v, str) and _ENC_RE.match(v) else v)
                    for k, v in data.items()}
        if atype == 0:
            d["text"] = {
                "text": data.get("text"),
                "hidden": bool(data.get("hidden", False)),
            }
        elif atype == 1:
            d["file"] = {
                "id": data.get("id"),
                "fileName": data.get("fileName"),
                "size": data.get("size"),
                "sizeName": data.get("sizeName"),
            }
        else:
            d["unknownData"] = data
        return Send(d, send_key)

    def _build_item(self, r, folder_of, favs):
        keys = set(r.keys())
        uuid = r["uuid"]
        key = self._user_key
        if "key" in keys and r["key"]:
            try:
                key = crypto.unwrap_key(r["key"], self._user_key[0], self._user_key[1])
            except CryptoError as exc:
                self.problems.add("Eintragsschluessel %s" % uuid, exc)
        where = "Eintrag %s" % uuid
        d = {
            "id": uuid, "organizationId": None, "folderId": folder_of.get(uuid), "type": r["atype"],
            "reprompt": (r["reprompt"] if "reprompt" in keys else 0) or 0,
            "name": self._dec(r["name"], key, where + "/name") or "",
            "notes": self._dec(r["notes"], key, where + "/notes"),
            "favorite": uuid in favs, "fields": [], "collectionIds": None,
            "revisionDate": _iso(r["updated_at"] if "updated_at" in keys else None),
            "creationDate": _iso(r["created_at"] if "created_at" in keys else None),
            "deletedDate": _iso(r["deleted_at"] if "deleted_at" in keys else None),
        }
        data = {}
        if "data" in keys and r["data"]:
            try:
                data = _norm_dict(json.loads(r["data"]))
            except (ValueError, TypeError):
                self.problems.append("%s: data-JSON ist defekt" % where)
        data = self._dec_tree(data, key, where + "/data")
        if "fields" in keys and r["fields"]:
            try:
                for f in json.loads(r["fields"]) or []:
                    f = self._dec_tree(_norm_dict(f), key, where + "/fields")
                    d["fields"].append({"name": f.get("name"), "value": f.get("value"), "type": f.get("type", 0),
                                        "linkedId": f.get("linkedId")})
            except (ValueError, TypeError):
                self.problems.append("%s: fields-JSON ist defekt" % where)
        if "password_history" in keys and r["password_history"]:
            try:
                hist = []
                for h in json.loads(r["password_history"]) or []:
                    h = self._dec_tree(_norm_dict(h), key, where + "/history")
                    hist.append({"lastUsedDate": h.get("lastUsedDate"), "password": h.get("password")})
                if hist:
                    d["passwordHistory"] = hist
            except (ValueError, TypeError):
                pass
        t = d["type"]
        if t == 1:
            uris = []
            for u in data.get("uris") or []:
                u = _norm_dict(u)
                uris.append({"match": u.get("match"), "uri": u.get("uri")})
            login = {"uris": uris, "username": data.get("username"), "password": data.get("password"),
                     "totp": data.get("totp")}
            fido2 = []
            for c in data.get("fido2Credentials") or []:
                if not isinstance(c, dict):
                    continue
                c = _norm_dict(c)
                entry = {k: c.get(k) for k in _FIDO2_KEYS}
                for k, v in c.items():
                    if k not in entry:
                        entry[k] = v
                fido2.append(entry)
            if fido2:
                login["fido2Credentials"] = fido2
            d["login"] = login
        elif t == 2:
            d["secureNote"] = {"type": 0}
        elif t == 3:
            d["card"] = {k: data.get(k) for k in ("cardholderName", "brand", "number", "expMonth", "expYear", "code")}
        elif t == 4:
            d["identity"] = data
        elif t == 5:
            d["sshKey"] = {k: data.get(k) for k in ("privateKey", "publicKey", "keyFingerprint")}
        else:
            d["unknownData"] = data
        return Item(d, key)

    # -- Abfragen ------------------------------------------------------------------------------

    def visible(self, include_trash=False):
        return [i for i in self.items if include_trash or not i.deleted]

    def search(self, text: str, include_trash=False):
        t = text.lower().strip()
        return [i for i in self.visible(include_trash) if t in i.haystack()]

    def search_sends(self, text: str):
        t = text.lower().strip()
        return [s for s in self.sends if t in s.haystack()]

    def folder_name(self, item: Item) -> str:
        return self.folders.get(item.data.get("folderId"), "")

    # -- Anhaenge & Send-Dateien ---------------------------------------------------------------

    def read_attachment(self, rec) -> bytes:
        if not self._attach_root:
            raise VaultError("Ordner 'attachments' nicht gefunden (muss neben der Datenbank liegen).")
        path = os.path.join(self._attach_root, rec["cipher"], rec["id"])
        if not os.path.isfile(path):
            raise VaultError("Anhang-Datei fehlt: %s" % path)
        with open(path, "rb") as fh:
            blob = fh.read()
        try:
            akey = crypto.unwrap_key(rec["akey"], rec["item"].key[0], rec["item"].key[1]) if rec["akey"] \
                else rec["item"].key
            return crypto.decrypt_attachment(blob, akey[0], akey[1])
        except CryptoError as exc:
            raise VaultError("Anhang '%s' nicht entschluesselbar: %s" % (rec["name"], exc))

    def read_send_file(self, send: Send) -> bytes:
        if not send.is_file or not send.file_id:
            raise VaultError("Send '%s' ist kein Datei-Send." % send.name)
        if not send.key:
            raise VaultError("Send-Schluessel fuer '%s' fehlt oder konnte nicht entschluesselt werden." % send.name)
        if not self._sends_root:
            raise VaultError("Ordner 'sends' nicht gefunden (muss neben der Datenbank liegen).")
        path = os.path.join(self._sends_root, send.data["id"], send.file_id)
        if not os.path.isfile(path):
            raise VaultError("Send-Datei fehlt: %s" % path)
        with open(path, "rb") as fh:
            blob = fh.read()
        try:
            return crypto.decrypt_attachment(blob, send.key[0], send.key[1])
        except CryptoError as exc:
            raise VaultError("Send-Datei '%s' nicht entschluesselbar: %s" % (send.file_name or send.name, exc))

    # -- Export --------------------------------------------------------------------------------

    def export_json(self, path: str, include_trash=False) -> int:
        items = [i.data for i in self.visible(include_trash)]
        payload = {"encrypted": False,
                   "folders": [{"id": k, "name": n} for k, n in sorted(self.folders.items(), key=lambda kv: kv[1].lower())],
                   "items": items}
        if self.sends:
            payload["sends"] = [s.data for s in self.sends]
        _write_private(path, json.dumps(payload, indent=2, ensure_ascii=False))
        return len(items)

    def export_csv(self, path: str, include_trash=False) -> int:
        """Bitwarden-CSV (nur Logins und Notizen, so wie bei Bitwarden selbst)."""
        n = 0
        with _open_private(path) as fh:
            w = csv.writer(fh)
            w.writerow(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri",
                        "login_username", "login_password", "login_totp"])
            for it in self.visible(include_trash):
                d = it.data
                if d["type"] not in (1, 2):
                    continue
                login = d.get("login") or {}
                fields = "\n".join("%s: %s" % (f.get("name"), f.get("value")) for f in d["fields"])
                w.writerow([self.folder_name(it), 1 if d["favorite"] else "", "login" if d["type"] == 1 else "note",
                            d["name"], d["notes"] or "", fields, d["reprompt"],
                            "\n".join(it.uris) if d["type"] == 1 else "", login.get("username") or "",
                            login.get("password") or "", login.get("totp") or ""])
                n += 1
        return n


def _open_private(path):
    """Datei anlegen, unter Linux/macOS nur fuer den Besitzer lesbar (unter Windows gelten die Ordnerrechte)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", newline="")


def _write_private(path, text):
    with _open_private(path) as fh:
        fh.write(text)


def safe_filename(name: str) -> str:
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name).strip(" .")
    return name or "anhang"
