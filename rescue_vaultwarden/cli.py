"""Kommandozeile und interaktive Sitzung. Laeuft unter Windows, Linux und macOS (nur Standardbibliothek)."""

from __future__ import annotations

import argparse
import getpass
import locale
import os
import shutil
import subprocess
import sys
import threading

from . import __version__, crypto
from .vault import Source, Vault, VaultError, safe_filename

CLIP_SECONDS = 30


def _lang(arg):
    if arg in ("de", "en"):
        return arg
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return "de" if v.lower().startswith("de") else "en"
    try:
        loc = locale.getlocale()[0] or ""
    except Exception:  # noqa: BLE001
        loc = ""
    return "de" if loc.lower().startswith(("de", "german")) else "en"


LANG = "de"


def t(de: str, en: str) -> str:
    return de if LANG == "de" else en


def _setup_console():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


# ----------------------------------------------------------------------------------------------
# Zwischenablage (optional, je nach System)
# ----------------------------------------------------------------------------------------------

_clip_timer = None


def _clip_tool():
    if sys.platform.startswith("win"):
        return "win", "win32-api"
    if sys.platform == "darwin":
        return "mac", shutil.which("pbcopy")
    for name in ("wl-copy", "xclip", "xsel"):
        p = shutil.which(name)
        if p:
            return name, p
    return None, None


def _win_clip_set(text: str) -> bool:
    """Windows: Unicode-Text direkt per Win32-API setzen (clip.exe haengt ein BOM an) und die Zwischenablage-
    Chronik/Cloud-Synchronisierung ausschliessen. Leerer Text leert die Zwischenablage."""
    import ctypes
    from ctypes import wintypes

    u32 = ctypes.WinDLL("user32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    u32.OpenClipboard.argtypes = [wintypes.HWND]
    u32.OpenClipboard.restype = wintypes.BOOL
    u32.CloseClipboard.restype = wintypes.BOOL
    u32.EmptyClipboard.restype = wintypes.BOOL
    u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    u32.SetClipboardData.restype = wintypes.HANDLE
    u32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    u32.RegisterClipboardFormatW.restype = wintypes.UINT
    k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k32.GlobalAlloc.restype = wintypes.HGLOBAL
    k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalLock.restype = wintypes.LPVOID
    k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalFree.argtypes = [wintypes.HGLOBAL]

    def alloc(data: bytes):
        h = k32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
        if not h:
            return None
        ptr = k32.GlobalLock(h)
        ctypes.memmove(ptr, data, len(data))
        k32.GlobalUnlock(h)
        return h

    if not u32.OpenClipboard(None):
        return False
    try:
        u32.EmptyClipboard()
        if not text:
            return True
        h = alloc((text + "\0").encode("utf-16-le"))
        if not h or not u32.SetClipboardData(13, h):  # CF_UNICODETEXT
            if h:
                k32.GlobalFree(h)
            return False
        for name, value in (("ExcludeClipboardContentFromMonitorProcessing", 1), ("CanIncludeInClipboardHistory", 0),
                            ("CanUploadToCloudClipboard", 0)):
            fmt = u32.RegisterClipboardFormatW(name)
            hh = alloc(value.to_bytes(4, "little")) if fmt else None
            if hh and not u32.SetClipboardData(fmt, hh):
                k32.GlobalFree(hh)
        return True
    finally:
        u32.CloseClipboard()


def clip_set(text: str) -> bool:
    kind, exe = _clip_tool()
    if not exe and kind != "win":
        return False
    try:
        if kind == "win":
            return _win_clip_set(text)
        elif kind == "mac":
            subprocess.run([exe], input=text.encode("utf-8"), check=True)
        elif kind == "xclip":
            subprocess.run([exe, "-selection", "clipboard"], input=text.encode("utf-8"), check=True)
        elif kind == "xsel":
            subprocess.run([exe, "--clipboard", "--input"], input=text.encode("utf-8"), check=True)
        else:
            subprocess.run([exe], input=text.encode("utf-8"), check=True)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def clip_copy_temporarily(text: str) -> bool:
    global _clip_timer
    if not clip_set(text):
        return False
    if _clip_timer:
        _clip_timer.cancel()
    _clip_timer = threading.Timer(CLIP_SECONDS, lambda: clip_set(""))
    _clip_timer.daemon = True
    _clip_timer.start()
    return True


def clip_clear_now():
    if _clip_timer is not None and _clip_timer.is_alive():
        _clip_timer.cancel()
        clip_set("")


# ----------------------------------------------------------------------------------------------
# Selbsttest
# ----------------------------------------------------------------------------------------------


def selftest() -> int:
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  [%s] %s" % ("OK" if cond else "FEHLER", name))
        ok = ok and cond

    print(t("Selbsttest der Kryptografie (Standardtestvektoren):", "Crypto self-test (standard test vectors):"))
    was = crypto._FORCE_PURE
    crypto.set_pure_python(True)
    try:
        rks = crypto._expand_key(bytes(range(32)))
        check("AES-256 (FIPS-197 C.3)",
              crypto._decrypt_block(rks, bytes.fromhex("8ea2b7ca516745bfeafc49904b496089"))
              == bytes.fromhex("00112233445566778899aabbccddeeff"))
        tag = crypto.argon2id_pure(bytes([1]) * 32, bytes([2]) * 16, 3, 32, 4, 32, secret=bytes([3]) * 8, ad=bytes([4]) * 12)
        check("Argon2id (RFC 9106 5.3)",
              tag.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        okm = crypto.hkdf_expand(bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
                                 bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        check("HKDF-Expand (RFC 5869 A.1)",
              okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        okm_full = crypto.hkdf(bytes([0x0b]) * 22, bytes(range(13)), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        check("HKDF-SHA256 (RFC 5869 A.1)",
              okm_full.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        check("PBKDF2-SHA256 (RFC 7914 6)",
              crypto.hashlib.pbkdf2_hmac("sha256", b"passwd", b"salt", 1, 64).hex().startswith("55ac046e56e3089fec1691c22544b605"))
    finally:
        crypto.set_pure_python(was)
    print(t("Beschleuniger: ", "Accelerators: ") + ", ".join("%s=%s" % kv for kv in crypto.accelerators().items()))
    print(t("Ergebnis: ", "Result: ") + ("OK" if ok else t("FEHLER", "FAILED")))
    return 0 if ok else 1


# ----------------------------------------------------------------------------------------------
# Hilfen fuer die Sitzung
# ----------------------------------------------------------------------------------------------


def ask_password(from_stdin: bool = False) -> str:
    if from_stdin:  # fuer Skripte/Tests ohne Terminal: erste Zeile von stdin (nie als Argument uebergeben)
        try:  # stdin ist unter Windows sonst in der Codepage (cp1252 ...) gelesen: Umlaute wuerden das Passwort aendern
            sys.stdin.reconfigure(encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
        return sys.stdin.readline().rstrip("\r\n").lstrip("﻿")
    prompt = t("Master-Passwort (Eingabe unsichtbar): ", "Master password (input hidden): ")
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        raise
    except Exception:  # noqa: BLE001 - kein Terminal
        print(t("Warnung: Eingabe ist nicht verdeckt.", "Warning: input is not hidden."), file=sys.stderr)
        return input(prompt)


def _progress_factory():
    state = {"last": -1}

    def cb(frac):
        pct = int(frac * 100)
        if pct != state["last"]:
            state["last"] = pct
            sys.stderr.write("\r  Argon2id: %3d %%" % pct)
            sys.stderr.flush()
            if pct >= 100:
                sys.stderr.write("\n")
    return cb


def _clip(s, width):
    s = s.replace("\n", " ")
    return s if len(s) <= width else s[: max(width - 1, 1)] + "…"


def _mask(v):
    return "********" if v else ""


class Session:
    def __init__(self, vault: Vault, include_trash=False):
        self.v = vault
        self.trash = include_trash
        self.shown = vault.visible(include_trash)
        self.shown_sends = list(vault.sends)
        self.page = 0
        self.folder_list = []

    def page_size(self):
        lines = shutil.get_terminal_size((100, 30)).lines
        return max(10, min(lines - 7, 50))

    def list(self, items):
        """Neue Ergebnisliste setzen und die erste Seite zeigen (Nummern bleiben ueber alle Seiten gleich)."""
        self.shown = items
        self.page = 0
        self.show_page()

    def show_page(self):
        items = self.shown
        if not items:
            print(t("Keine Treffer.", "No matches."))
            return
        width = shutil.get_terminal_size((100, 30)).columns
        size = self.page_size()
        pages = -(-len(items) // size)
        self.page = min(max(self.page, 0), pages - 1)
        start = self.page * size
        end = min(start + size, len(items))
        for n in range(start, end):
            it = items[n]
            line = "%4d  %s" % (n + 1, it.name)
            if it.username:
                line += "  —  " + it.username
            print(_clip(line, width))
        msg = t("Eintraege %d-%d von %d" % (start + 1, end, len(items)), "Entries %d-%d of %d" % (start + 1, end, len(items)))
        if pages > 1:
            msg += t("  (Seite %d/%d: n = weiter, p = zurueck)" % (self.page + 1, pages),
                     "  (page %d/%d: n = next, p = previous)" % (self.page + 1, pages))
        print(msg)

    def turn(self, delta):
        if not self.shown:
            print(t("Keine Liste vorhanden. Erst suchen oder 'list' eingeben.", "No list yet. Search or type 'list' first."))
            return
        size = self.page_size()
        pages = -(-len(self.shown) // size)
        new = self.page + delta
        if new < 0 or new >= pages:
            print(t("Keine weitere Seite.", "No more pages."))
            return
        self.page = new
        self.show_page()

    def folders(self):
        counts = {}
        for it in self.v.visible(self.trash):
            fid = it.data.get("folderId")
            counts[fid] = counts.get(fid, 0) + 1
        self.folder_list = [(None, t("(ohne Ordner)", "(no folder)"), counts.get(None, 0))]
        for fid, name in sorted(self.v.folders.items(), key=lambda kv: kv[1].lower()):
            self.folder_list.append((fid, name, counts.get(fid, 0)))
        for n, (_fid, name, c) in enumerate(self.folder_list):
            print("%4d  %s (%d)" % (n, name, c))
        print(t("Mit 'folder N' (oder Teil des Namens) die Eintraege eines Ordners zeigen.",
                "Use 'folder N' (or part of the name) to list a folder's entries."))

    def folder(self, arg):
        if not self.folder_list:
            self.folders()
        sel = None
        try:
            n = int(arg)
            if 0 <= n < len(self.folder_list):
                sel = self.folder_list[n]
        except ValueError:
            hits = [f for f in self.folder_list if arg.lower() in f[1].lower()]
            if len(hits) == 1:
                sel = hits[0]
            elif hits:
                print(t("Mehrere Ordner passen: ", "Several folders match: ") + ", ".join(h[1] for h in hits))
                return
        if sel is None:
            print(t("Ordner nicht gefunden. 'folders' zeigt die Liste.", "Folder not found. 'folders' shows the list."))
            return
        self.list([it for it in self.v.visible(self.trash) if it.data.get("folderId") == sel[0]])

    def pick(self, arg):
        try:
            n = int(arg)
            if 1 <= n <= len(self.shown):
                return self.shown[n - 1]
        except (TypeError, ValueError):
            pass
        print(t("Bitte eine Nummer aus der letzten Liste angeben (list/search).",
                "Please give a number from the last list (list/search)."))
        return None

    def show(self, it, reveal):
        d = it.data
        type_names = {1: "Login", 2: t("Notiz", "Note"), 3: t("Karte", "Card"), 4: t("Identitaet", "Identity"),
                      5: "SSH-Key"}
        print("-" * 60)
        print(t("Name:       ", "Name:       ") + it.name)
        print(t("Typ:        ", "Type:       ") + type_names.get(d["type"], str(d["type"])) +
              (t("   (im Papierkorb)", "   (in trash)") if it.deleted else ""))
        if self.v.folder_name(it):
            print(t("Ordner:     ", "Folder:     ") + self.v.folder_name(it))
        login = d.get("login")
        if login:
            print(t("Benutzer:   ", "Username:   ") + (login.get("username") or ""))
            pw = login.get("password") or ""
            print(t("Passwort:   ", "Password:   ") + (pw if reveal else _mask(pw)))
            for u in it.uris:
                print("URL:        " + u)
            if login.get("totp"):
                print(t("TOTP-Geheimnis: ", "TOTP secret: ") + (login["totp"] if reveal else _mask(login["totp"])))
            fido2 = login.get("fido2Credentials") or []
            for idx, pk in enumerate(fido2, 1):
                print(("Passkey %d:" % idx) if len(fido2) > 1 else "Passkey:")
                for k, l_de, l_en, is_secret in (
                    ("rpId", "RP-ID", "RP ID", False),
                    ("rpName", "RP-Name", "RP name", False),
                    ("userName", "Benutzer", "Username", False),
                    ("userDisplayName", "Anzeigename", "Display name", False),
                    ("credentialId", "Credential-ID", "Credential ID", False),
                    ("keyType", "Schluesseltyp", "Key type", False),
                    ("keyAlgorithm", "Algorithmus", "Algorithm", False),
                    ("keyCurve", "Kurve", "Curve", False),
                    ("discoverable", "Discoverable", "Discoverable", False),
                    ("counter", "Zaehler", "Counter", False),
                    ("userHandle", "User-Handle", "User handle", False),
                    ("creationDate", "Erstellt", "Created", False),
                    ("keyValue", "Schluessel", "Key value", True),
                ):
                    val = pk.get(k)
                    if val in (None, ""):
                        continue
                    print("  %-15s %s" % (t(l_de, l_en) + ":", val if (reveal or not is_secret) else _mask(val)))
        for sect in ("card", "identity", "sshKey"):
            for k, val in (d.get(sect) or {}).items():
                if val in (None, ""):
                    continue
                secret = k in ("number", "code", "privateKey", "ssn", "passportNumber", "licenseNumber")
                print("%-11s %s" % (k + ":", val if (reveal or not secret) else _mask(val)))
        for f in d["fields"]:
            print(t("Feld ", "Field ") + "%s: %s" % (f.get("name"), f.get("value") if (reveal or f.get("type") != 1)
                                                      else _mask(f.get("value"))))
        if d.get("notes"):
            print(t("Notizen:\n", "Notes:\n") + d["notes"])
        atts = [a for a in self.v.attachments if a["item"] is it]
        for a in atts:
            print(t("Anhang:     ", "Attachment: ") + "%s (%s Byte)" % (a["name"], a["size"]))
        print("-" * 60)
        if not reveal and (login or d.get("card") or d.get("sshKey")):
            print(t("(Geheimnisse mit 'show N -p' anzeigen oder mit 'copy N' kopieren)",
                    "(reveal secrets with 'show N -p' or use 'copy N')"))

    def attachments(self):
        if not self.v.attachments:
            print(t("Keine Anhaenge.", "No attachments."))
        for n, a in enumerate(self.v.attachments, 1):
            print("%3d  %s  —  %s (%s Byte)" % (n, a["name"], a["item"].name, a["size"]))

    def save_attachment(self, rec, directory):
        os.makedirs(directory, exist_ok=True)
        data = self.v.read_attachment(rec)
        target = os.path.join(directory, safe_filename("%s__%s" % (rec["item"].name[:40], rec["name"])))
        with open(target, "wb") as fh:
            fh.write(data)
        print(t("Gespeichert: ", "Saved: ") + target)

    def sends(self, query: str = ""):
        items = self.v.search_sends(query) if query else list(self.v.sends)
        self.shown_sends = items
        if not items:
            print(t("Keine Sends.", "No Sends."))
            return
        for n, s in enumerate(items, 1):
            kind = "Text" if s.is_text else (t("Datei", "File") if s.is_file else str(s.data.get("type")))
            extra = []
            if s.is_file and s.file_name:
                extra.append(s.file_name)
            if s.data.get("disabled"):
                extra.append(t("deaktiviert", "disabled"))
            if s.data.get("passwordProtected"):
                extra.append(t("Passwort", "password"))
            suffix = ("  (%s)" % ", ".join(extra)) if extra else ""
            print("%3d  [%s]  %s%s" % (n, kind, s.name, suffix))

    def pick_send(self, arg):
        try:
            n = int(arg)
            if 1 <= n <= len(self.shown_sends):
                return self.shown_sends[n - 1]
        except (TypeError, ValueError):
            pass
        print(t("Bitte eine Send-Nummer aus 'sends' angeben.", "Please give a Send number from 'sends'."))
        return None

    def show_send(self, s, reveal: bool):
        d = s.data
        kind = "Text" if s.is_text else (t("Datei", "File") if s.is_file else str(d.get("type")))
        print("-" * 60)
        print(t("Name:       ", "Name:       ") + s.name)
        print(t("Typ:        ", "Type:       ") + "Send (%s)" % kind +
              (t("   (deaktiviert)", "   (disabled)") if d.get("disabled") else ""))
        acc = "%s" % d.get("accessCount", 0)
        if d.get("maxAccessCount") is not None:
            acc += " / %s" % d["maxAccessCount"]
        print(t("Zugriffe:   ", "Accesses:   ") + acc)
        if d.get("passwordProtected"):
            print(t("Schutz:     Passwortgeschuetzt", "Protection: Password-protected"))
        if d.get("creationDate"):
            print(t("Erstellt:   ", "Created:    ") + d["creationDate"])
        if d.get("expirationDate"):
            print(t("Ablauf:     ", "Expires:    ") + d["expirationDate"])
        if d.get("deletionDate"):
            print(t("Loeschung:  ", "Deletion:   ") + d["deletionDate"])
        if s.is_text:
            txt = s.text
            if s.text_hidden and not reveal:
                print("Text:       " + _mask(txt))
            else:
                print(t("Text:\n", "Text:\n") + txt)
        elif s.is_file:
            print(t("Datei:      ", "File:       ") + (s.file_name or ""))
            size_info = (d.get("file") or {}).get("sizeName") or (
                "%s Byte" % s.file_size if s.file_size is not None else "")
            if size_info:
                print(t("Groesse:    ", "Size:       ") + str(size_info))
            if s.file_id:
                print(t("Datei-ID:   ", "File ID:    ") + str(s.file_id))
        if d.get("notes"):
            print(t("Notizen:\n", "Notes:\n") + d["notes"])
        print("-" * 60)
        if s.is_text and s.text_hidden and not reveal:
            print(t("(Versteckten Text mit 'send N -p' anzeigen)", "(reveal hidden text with 'send N -p')"))
        elif s.is_file:
            print(t("(Datei mit 'save-send N Ordner' entschuesselt speichern)",
                    "(save decrypted file with 'save-send N folder')"))

    def save_send(self, s, directory):
        os.makedirs(directory, exist_ok=True)
        data = self.v.read_send_file(s)
        fname = s.file_name or s.file_id or "send"
        target = os.path.join(directory, safe_filename("%s__%s" % (s.name[:40], fname)))
        with open(target, "wb") as fh:
            fh.write(data)
        print(t("Gespeichert: ", "Saved: ") + target)

    def run(self):
        total = len(self.shown)
        print(t("\n%d Eintraege. Einfach einen Suchbegriff eintippen (z. B. amazon), oder:" % total,
                "\n%d entries. Just type a search word (e.g. amazon), or:" % total))
        print(t("  list (alle, seitenweise: n/p) | folders | folder N | show N [-p] | copy N | user N",
                "  list (all, paged: n/p) | folders | folder N | show N [-p] | copy N | user N"))
        print(t("  export-json Datei | export-csv Datei | attachments | save N Ordner | sends | send N [-p] | save-send N Ordner",
                "  export-json file | export-csv file | attachments | save N folder | sends | send N [-p] | save-send N folder"))
        print("  problems | help | quit")
        while True:
            try:
                line = input("\nrescue> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            rest = rest.strip()
            cmd = cmd.lower()
            try:
                if cmd in ("quit", "exit", "q"):
                    return
                elif cmd in ("help", "?", "h"):
                    print(t("(Text)       ein Suchbegriff ohne Befehl sucht direkt; eine Nummer zeigt den Eintrag\n"
                            "list [Text]  alle Eintraege seitenweise (optional gefiltert); n = weiter, p = zurueck\n"
                            "search Text  sucht in Name, Benutzer, URL, Notizen\n"
                            "folders      Ordner mit Anzahl;  folder N|Name  Eintraege eines Ordners\n"
                            "show N [-p]  Eintrag anzeigen (-p: Geheimnisse sichtbar)\n"
                            "copy N       Passwort in die Zwischenablage (wird nach %d s geleert)\n"
                            "user N       Benutzername in die Zwischenablage\n"
                            "export-json F / export-csv F   UNVERSCHLUESSELTE Datei schreiben\n"
                            "attachments  Anhaenge auflisten;  save N Ordner  Anhang N speichern\n"
                            "sends [Text] Sends auflisten;  send N [-p]  Send anzeigen;  save-send N Ordner\n"
                            "problems     Warnungen der Entschluesselung\nquit         beenden" % CLIP_SECONDS,
                            "(text)       a search word without a command searches; a number shows that entry\n"
                            "list [text]  all entries, paged (optionally filtered); n = next, p = previous\n"
                            "search text  search name, user, URL, notes\n"
                            "folders      folders with counts;  folder N|name  entries of a folder\n"
                            "show N [-p]  show entry (-p: reveal secrets)\ncopy N       copy password (cleared after %d s)\n"
                            "user N       copy username\nexport-json F / export-csv F   write UNENCRYPTED file\n"
                            "attachments  list attachments;  save N folder  save attachment N\n"
                            "sends [text] list Sends;  send N [-p]  show Send;  save-send N folder\n"
                            "problems     decryption warnings\nquit         exit" % CLIP_SECONDS))
                elif cmd == "list":
                    items = self.v.search(rest, self.trash) if rest else self.v.visible(self.trash)
                    self.list(items)
                elif cmd in ("search", "s", "find"):
                    if not rest:
                        print(t("Suchbegriff fehlt.", "Search text missing."))
                    else:
                        self.list(self.v.search(rest, self.trash))
                elif cmd in ("next", "n"):
                    self.turn(+1)
                elif cmd in ("prev", "previous", "p"):
                    self.turn(-1)
                elif cmd == "folders":
                    self.folders()
                elif cmd == "folder":
                    if not rest:
                        self.folders()
                    else:
                        self.folder(rest)
                elif cmd == "show":
                    parts = rest.split()
                    reveal = "-p" in parts
                    parts = [p for p in parts if p != "-p"]
                    it = self.pick(parts[0] if parts else None)
                    if it:
                        self.show(it, reveal)
                elif cmd in ("copy", "user"):
                    it = self.pick(rest)
                    if it:
                        val = it.password if cmd == "copy" else it.username
                        if not val:
                            print(t("Nichts zu kopieren.", "Nothing to copy."))
                        elif clip_copy_temporarily(val):
                            print(t("Kopiert, wird in %d s geleert." % CLIP_SECONDS,
                                    "Copied, will be cleared in %d s." % CLIP_SECONDS))
                        else:
                            print(t("Keine Zwischenablage gefunden. Mit 'show N -p' anzeigen.",
                                    "No clipboard tool found. Use 'show N -p'."))
                elif cmd in ("export-json", "export-csv"):
                    if not rest:
                        print(t("Dateiname fehlt.", "File name missing."))
                        continue
                    n = self.v.export_json(rest, self.trash) if cmd == "export-json" else self.v.export_csv(rest, self.trash)
                    print(t("%d Eintraege geschrieben nach %s\nACHTUNG: Die Datei ist UNVERSCHLUESSELT. "
                            "Nach dem Import sicher loeschen." % (n, rest),
                            "%d entries written to %s\nWARNING: the file is UNENCRYPTED. Delete it securely after import."
                            % (n, rest)))
                elif cmd in ("attachments", "att"):
                    self.attachments()
                elif cmd == "save":
                    a, _, folder = rest.partition(" ")
                    try:
                        rec = self.v.attachments[int(a) - 1]
                    except (ValueError, IndexError):
                        print(t("Bitte eine Anhang-Nummer aus 'attachments' angeben.", "Give an attachment number."))
                        continue
                    self.save_attachment(rec, folder.strip() or ".")
                elif cmd == "sends":
                    self.sends(rest)
                elif cmd == "send":
                    parts = rest.split()
                    reveal = "-p" in parts
                    parts = [p for p in parts if p != "-p"]
                    s = self.pick_send(parts[0] if parts else None)
                    if s:
                        self.show_send(s, reveal)
                elif cmd == "save-send":
                    a, _, folder = rest.partition(" ")
                    s = self.pick_send(a)
                    if s:
                        self.save_send(s, folder.strip() or ".")
                elif cmd == "problems":
                    if not self.v.problems:
                        print(t("Keine Probleme.", "No problems."))
                    for p in self.v.problems[:50]:
                        print(" - " + p)
                elif line.isdigit():  # nur eine Nummer: Eintrag aus der letzten Liste zeigen
                    it = self.pick(line)
                    if it:
                        self.show(it, False)
                else:  # kein bekannter Befehl: als Suchbegriff verstehen
                    print(t("Suche nach '%s' ('help' zeigt die Befehle):" % line, "Searching for '%s' ('help' lists commands):" % line))
                    self.list(self.v.search(line, self.trash))
            except VaultError as exc:
                print(t("Fehler: ", "Error: ") + str(exc))


# ----------------------------------------------------------------------------------------------
# Hauptprogramm
# ----------------------------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(
        prog="rescue-vaultwarden",
        description=t("Vaultwarden-Datenbank offline mit dem Master-Passwort entschluesseln (ohne Server).",
                      "Decrypt a Vaultwarden database offline with the master password (no server needed)."))
    p.add_argument("source", nargs="?", help=t("db.sqlite3, .tar aus der Sicherung oder .tar.age",
                                                "db.sqlite3, .tar from the backup or .tar.age"))
    p.add_argument("--email", help=t("E-Mail des Kontos (Standard: aus der Datenbank)", "account e-mail (default: from database)"))
    p.add_argument("--user-index", type=int, default=1, help=t("Konto Nummer N bei mehreren Konten (Standard 1)", "account number N"))
    p.add_argument("--age-key", help=t("age-Schluesseldatei (nur fuer .age-Dateien)", "age identity file (for .age files only)"))
    p.add_argument("--export-json", metavar="DATEI", help=t("Bitwarden-JSON (unverschluesselt) schreiben und beenden", "write unencrypted Bitwarden JSON and exit"))
    p.add_argument("--export-csv", metavar="DATEI", help=t("Bitwarden-CSV (unverschluesselt) schreiben und beenden", "write unencrypted Bitwarden CSV and exit"))
    p.add_argument("--save-attachments", metavar="ORDNER", help=t("alle Anhaenge entschluesselt speichern und beenden", "save all attachments decrypted and exit"))
    p.add_argument("--save-sends", metavar="ORDNER", help=t("alle Datei-Sends entschluesselt speichern und beenden", "save all file Sends decrypted and exit"))
    p.add_argument("--password-stdin", action="store_true",
                   help=t("Master-Passwort aus der ersten Zeile von stdin lesen (fuer Skripte, UTF-8)",
                          "read the master password from the first line of stdin (for scripts, UTF-8)"))
    p.add_argument("--include-trash", action="store_true", help=t("Papierkorb mit einbeziehen", "include trash"))
    p.add_argument("--kdf", choices=("pbkdf2", "argon2id"), help=t("KDF ueberschreiben (falls in der Datenbank falsch/fehlend)", "override KDF"))
    p.add_argument("--kdf-iterations", type=int)
    p.add_argument("--kdf-memory", type=int, help="MiB")
    p.add_argument("--kdf-parallelism", type=int)
    p.add_argument("--pure-python", action="store_true", help=t("Beschleuniger nicht verwenden", "do not use accelerators"))
    p.add_argument("--selftest", action="store_true", help=t("Kryptografie mit Testvektoren pruefen", "verify crypto with test vectors"))
    p.add_argument("--lang", choices=("de", "en"))
    p.add_argument("--version", action="version", version="rescue-vaultwarden " + __version__)
    return p


def main(argv=None) -> int:
    global LANG
    _setup_console()
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", choices=("de", "en"))
    known, _ = pre.parse_known_args(argv)
    LANG = _lang(known.lang)
    args = build_parser().parse_args(argv)
    if args.pure_python:
        crypto.set_pure_python(True)
    if args.selftest:
        return selftest()
    path = args.source
    if not path:
        try:
            path = input(t("Pfad zur Datenbank (Datei hierher ziehen oder eintippen): ",
                           "Path to the database file (drag the file here or type it): ")).strip().strip('"').strip("'")
        except (EOFError, KeyboardInterrupt):
            return 1
    kdf_override = {}
    if args.kdf:
        kdf_override["type"] = 1 if args.kdf == "argon2id" else 0
    for k, a in (("iterations", args.kdf_iterations), ("memory", args.kdf_memory), ("parallelism", args.kdf_parallelism)):
        if a:
            kdf_override[k] = a
    src = None
    try:
        src = Source(path, args.age_key)
        users = Vault.list_users(src)
        idx = max(args.user_index, 1) - 1
        email = args.email or (users[idx] if idx < len(users) else None)
        if len(users) > 1 and not args.email and args.user_index == 1:
            print(t("Die Datenbank enthaelt %d Konten: " % len(users), "The database holds %d accounts: " % len(users)) +
                  ", ".join(users) + t("  (Auswahl mit --user-index N)", "  (choose with --user-index N)"))
        if not args.email and email and not args.password_stdin:
            ans = input(t("E-Mail des Kontos [%s]: " % email, "Account e-mail [%s]: " % email)).strip()
            email = ans or email
        pw = ask_password(args.password_stdin)
        if not pw:
            print(t("Kein Passwort eingegeben.", "No password entered."))
            return 1
        print(t("Leite den Schluessel ab (KDF) ...", "Deriving the key (KDF) ..."))
        v = Vault.open(src, pw, email, kdf_override, progress=_progress_factory(), user_index=idx)
        del pw
        sends_de = (", %d Sends" % len(v.sends)) if v.sends else ""
        sends_en = (", %d Sends" % len(v.sends)) if v.sends else ""
        print(t("Entschluesselt: %s  |  %s  |  %d Eintraege, %d Ordner, %d Anhaenge%s" %
                (v.email, v.kdf, len(v.visible(args.include_trash)), len(v.folders), len(v.attachments), sends_de),
                "Decrypted: %s  |  %s  |  %d entries, %d folders, %d attachments%s" %
                (v.email, v.kdf, len(v.visible(args.include_trash)), len(v.folders), len(v.attachments), sends_en)))
        if v.problems:
            print(t("%d Warnungen (Befehl 'problems'), z. B.: %s" % (len(v.problems), v.problems[0]),
                    "%d warnings ('problems' command), e.g.: %s" % (len(v.problems), v.problems[0])))
        batch = args.export_json or args.export_csv or args.save_attachments or args.save_sends
        if args.export_json:
            n = v.export_json(args.export_json, args.include_trash)
            print(t("%d Eintraege -> %s (UNVERSCHLUESSELT)" % (n, args.export_json), "%d entries -> %s (UNENCRYPTED)" % (n, args.export_json)))
        if args.export_csv:
            n = v.export_csv(args.export_csv, args.include_trash)
            print(t("%d Eintraege -> %s (UNVERSCHLUESSELT)" % (n, args.export_csv), "%d entries -> %s (UNENCRYPTED)" % (n, args.export_csv)))
        if args.save_attachments:
            s = Session(v, args.include_trash)
            for rec in v.attachments:
                s.save_attachment(rec, args.save_attachments)
        if args.save_sends:
            s = Session(v, args.include_trash)
            for snd in v.sends:
                if snd.is_file:
                    s.save_send(snd, args.save_sends)
        if not batch:
            Session(v, args.include_trash).run()
        return 0
    except VaultError as exc:
        print(t("Fehler: ", "Error: ") + str(exc), file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print()
        return 130
    finally:
        clip_clear_now()
        if src:
            src.close()
