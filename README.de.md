# rescue-vaultwarden

[English](README.md) | **Deutsch**

Notfallwerkzeug: Eine **Vaultwarden-Datenbank (`db.sqlite3`) offline mit dem Master-Passwort entschlüsseln**, ohne Server,
ohne Netzwerk, ohne Docker. Läuft mit **reinem Python (nur Standardbibliothek)** unter Windows, Linux und macOS.
Entwickelt und getestet mit Python 3.13 (Windows 11 und Debian); der Code ist auf Python ab 3.8 ausgelegt,
**ältere Versionen sind nicht getestet**.

Das Master-Passwort wird nur im Arbeitsspeicher verwendet, nie gespeichert oder protokolliert. Das Werkzeug
verändert die Originaldatei nie (es arbeitet auf einer Kopie im Temp-Ordner, die am Ende gelöscht wird).

## Schnellstart

```text
python rescue-vaultwarden.pyz db.sqlite3
```

oder direkt aus dem Quellcode (ohne Bauen): `python -m rescue_vaultwarden db.sqlite3`

Das Programm fragt die E-Mail-Adresse des Kontos (Vorschlag aus der Datenbank) und das Master-Passwort (verdeckt) ab.
Danach öffnet sich eine interaktive Befehlszeile (Sprache richtet sich nach dem System oder per `--lang de|en`):

| Befehl | Wirkung |
|---|---|
| *(Suchbegriff)* | ein Wort oder mehrere Wörter ohne Befehl suchen direkt (Name, Benutzer, URL, Notizen, Passkey-Metadaten); eine einzelne Nummer zeigt den Eintrag |
| `list [Text]` | alle Einträge, **seitenweise**; `n` = weiter, `p` = zurück (Nummern bleiben über alle Seiten gleich) |
| `search Text` | wie oben, auch für Wörter, die ein Befehlsname sind (z. B. `search user`) |
| `folders`, `folder N` oder `folder Name` | Ordner mit Anzahl anzeigen / Einträge eines Ordners |
| `show N [-p]` | Eintrag N aus der letzten Liste anzeigen, `-p` zeigt Geheimnisse (inkl. Passkey-`keyValue` & SSH-`privateKey`) |
| `copy N` / `user N` | Passwort / Benutzername in die Zwischenablage (nach 30 s geleert) |
| `export-json Datei` / `export-csv Datei` | **unverschlüsselte** Datei im Bitwarden-Format (zum Import in einen neuen Tresor) |
| `attachments`, `save N Ordner` | Anhänge auflisten / entschlüsselt speichern |
| `sends [Text]`, `send N [-p]`, `save-send N Ordner` | Sends auflisten / anzeigen (`-p` für versteckten Text) / Datei-Send entschlüsselt speichern |
| `problems` | Warnungen der Entschlüsselung |

Ohne Rückfragen (z. B. für Skripte): `--export-json Datei`, `--export-csv Datei`, `--save-attachments Ordner`, `--save-sends Ordner`.
`--include-trash` nimmt den Papierkorb mit, `--lang de|en` stellt die Sprache ein, `--selftest` prüft die
Kryptografie mit Standard-Testvektoren (zeigt auch, ob ein Beschleuniger genutzt wird).

## Notfall-Ablauf (Beispiel)

1. Ein Backup-Archiv (z. B. `vaultwarden-backup.tar.age` oder `.tar`) aus deinem Backup-Speicher holen.
2. Falls mit [age](https://age-encryption.org/) verschlüsselt (age ≥ 1.3 wegen Post-Quanten-Schlüsseln), zuerst mit deinem privaten age-Schlüssel entschlüsseln:
   ```text
   age -d -i schluessel.txt -o vaultwarden.tar vaultwarden-backup.tar.age
   ```
   Oder direkt im Werkzeug:
   ```text
   python rescue-vaultwarden.pyz vaultwarden-backup.tar.age --age-key schluessel.txt
   # bzw. unter Windows:
   rescue-vaultwarden.exe vaultwarden-backup.tar.age --age-key schluessel.txt
   ```
   Dafür muss `age` / `age.exe` (≥ 1.3) im `PATH`, **direkt neben `rescue-vaultwarden.exe` / `rescue-vaultwarden.pyz`** oder im aktuellen Arbeitsverzeichnis liegen (die `.exe` enthält `age` nicht selbst).
3. `python rescue-vaultwarden.pyz vaultwarden.tar` — das `.tar` enthält `db.sqlite3` sowie ggf. `attachments/` und `sends/`.
   Eine einzelne `db.sqlite3` geht auch; liegen `db.sqlite3-wal`/`-shm`, `attachments/` oder `sends/` daneben, werden sie automatisch mitgenutzt.
4. Master-Passwort eingeben. 2FA ist für die Offline-Entschlüsselung nicht nötig.
5. Daten ansehen oder als JSON/CSV in einen neuen Vaultwarden/Bitwarden importieren; danach alle unverschlüsselten Exportdateien sicher löschen.

## Unterstützt

* Schlüsselableitung **PBKDF2-SHA256** und **Argon2id** (der KDF kommt aus der Datenbank; mit `--kdf`, `--kdf-iterations`,
  `--kdf-memory`, `--kdf-parallelism` überschreibbar). Salz: E-Mail klein geschrieben und getrimmt (Argon2id: SHA-256 davon).
* Logins (inkl. **Passkeys / FIDO2-Metadaten** und `keyValue`), Notizen, Karten, Identitäten, **SSH-Schlüssel (Typ 5)**, eigene Felder, Passwort-Verlauf, Ordner, Favoriten, Papierkorb
* **Sends** (Text- und Datei-Sends inkl. Entschlüsselung von Dateien aus `sends/` sowie Export in `export-json`)
* Einträge mit eigenem Eintragsschlüssel (`ciphers.key`), Anhänge (eigener Schlüssel je Anhang)
* Eingabe: `db.sqlite3` (mit WAL/SHM), `.tar` der Sicherung, `.tar.age`
* Unbekannte neuere Formate erzeugen eine klare Fehlermeldung statt falscher Ausgabe (EncString-Typ 7 und höher).

## Nicht unterstützt

* Organisations-Tresore (RSA-Schlüssel), Bitwarden-„Emergency Access“
* Verschlüsselte Exporte (es werden nur unverschlüsselte Exporte geschrieben, mit Warnung)
* Wenn Bitwarden die Schlüsselverwaltung grundlegend ändert (z. B. neue Schlüsselformate), muss das Werkzeug angepasst werden.

## Geschwindigkeit, Beschleuniger

AES und Argon2id sind in reinem Python eingebaut. Das ist langsamer als nativer Code, aber für den Notfall völlig ausreichend:
Argon2id mit den Bitwarden-Standardwerten (64 MiB, 3 Durchläufe, 4 Spuren) dauert auf einem aktuellen Desktop-PC rund 30 Sekunden,
PBKDF2 mit 600 000 Iterationen unter einer Sekunde. Sind die Pakete `cryptography` (AES, Argon2id) oder `argon2-cffi` (Argon2id)
installiert, werden sie automatisch genutzt. `--pure-python` (oder `RESCUE_PURE_PYTHON=1`) schaltet das ab.

## Sicherheitshinweise

* Das Master-Passwort wird nur über die verdeckte Eingabe gelesen (nie als Argument, nie aus einer Datei).
* Exporte (`export-json`, `export-csv`, `save`, `save-send`) enthalten Klartext. Unter Linux/macOS werden Exportdateien mit Rechten `600` angelegt,
  unter Windows gelten die Ordnerrechte. Nach dem Import sicher löschen.
* Zwischenablage: wird nach 30 s geleert (Windows: direkt per Win32-API, mit Flags zum Ausschluss von Chronik und Cloud-Sync;
  Linux: `wl-copy`, `xclip` oder `xsel`; macOS: `pbcopy`). Das Leeren löscht auch etwas, das du in der Zwischenzeit selbst kopiert hast.
* Der Quellcode ist klein und lesbar, das Werkzeug öffnet keine Netzwerkverbindungen. Prüfe ihn, bevor du dein Master-Passwort einträgst.

## Bauen und Tests

```text
python build.py                                # erzeugt dist/rescue-vaultwarden.pyz und .sha256
python -m unittest discover -s tests -v        # 37 Tests
```

Die Tests brauchen `openssl` (zum unabhängigen Verschlüsseln der synthetischen Testdaten und für Argon2id-/HKDF-Vergleiche;
Git für Windows bringt eines mit). Geprüft wird gegen FIPS-197-, RFC-9106- und RFC-5869-Testvektoren, OpenSSL (AES-CBC, Argon2id, HKDF)
sowie einen selbst erzeugten Test-Tresor mit erfundenen Daten (beide KDFs, Einträge mit/ohne eigenem Schlüssel, camelCase/PascalCase,
FIDO2-Passkeys, SSH-Schlüssel, Text-/Datei-Sends, Anhang, `.tar`, WAL, falsches Passwort, defekte Einträge).

Mit einer realen Vaultwarden-Datenbank (PBKDF2, 600 000 Iterationen) erfolgreich verifiziert. Argon2id ist mit Test-Tresoren und
OpenSSL-Gegenproben geprüft. Nicht getestet: unter macOS, mit Python vor 3.13 und mit sehr großen Anhängen in reinem Python.

## Windows-exe & Notfall-Stick (für PCs ohne Python)

`dist-exe\rescue-vaultwarden.exe` (ca. 9 MB, enthält Python) startet ohne Installation, z. B. vom USB-Stick:
`rescue-vaultwarden.exe db.sqlite3`. Gebaut mit `build-exe.ps1` (PyInstaller in der virtuellen Umgebung `.build-venv`,
nicht im System-Python). Die Prüfsumme steht in `dist-exe\rescue-vaultwarden.exe.sha256`; die exe ist **nicht signiert**,
SmartScreen oder Virenscanner können warnen. Wer dem nicht traut, baut sie aus dem Quellcode selbst oder nutzt die `.pyz`.

**Was auf einen Notfall-Stick gehört:**
* **`rescue-vaultwarden.exe`** — reicht unter Windows komplett aus, um `db.sqlite3` oder unverschlüsselte `.tar`-Backups ohne Installation zu öffnen.
* **`age.exe` (Version ≥ 1.3)** — **nur nötig, wenn `.tar.age`-Backups direkt entschlüsselt werden sollen** (wird nicht in die `.exe` eingebettet). Einfach in denselben Ordner neben `rescue-vaultwarden.exe` legen; das Werkzeug findet `age.exe` dort automatisch, auch wenn es aus einem anderen Arbeitsverzeichnis aufgerufen wird.
* **`rescue-vaultwarden.pyz`** (optional, ca. 25 KB) — für Notfälle an Linux- oder macOS-Rechnern mit vorhandenem Python 3.

## Für Skripte und Tests ohne Terminal

`--password-stdin` liest das Master-Passwort aus der ersten Zeile von `stdin` (UTF-8; nie als Argument übergeben). Ohne diese
Option verlangt die verdeckte Eingabe ein echtes Terminal.

## Lizenz

Lizenziert unter der [PolyForm Noncommercial License 1.0.0](LICENSE) — frei für private, Bildungs- und sonstige nicht-kommerzielle Zwecke; kommerzielle Nutzung ist ohne Erlaubnis nicht gestattet.

Required Notice: Copyright jensbe74 (https://github.com/jensbe74/rescue-vaultwarden)
