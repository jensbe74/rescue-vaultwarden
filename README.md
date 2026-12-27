# rescue-vaultwarden

**English** | [Deutsch](README.de.md)

Emergency recovery tool to **decrypt a Vaultwarden SQLite database (`db.sqlite3`) offline with your master password** — no server, no Docker, no network connection required. Runs on **pure Python (standard library only)** on Windows, Linux, and macOS. Built and tested with Python 3.13 (Windows 11 and Debian); designed for Python 3.8+ (older versions not tested).

Your master password is only held in memory and is never saved or logged. Original files are never modified — the tool always works on a temporary copy that is deleted on exit.

## Quick Start

```text
python rescue-vaultwarden.pyz db.sqlite3
```

Or run directly from source (no build needed):

```text
python -m rescue_vaultwarden db.sqlite3
```

The tool prompts for your account e-mail (pre-filled from the database) and master password (hidden input), then opens an interactive prompt (language follows your system locale, or force with `--lang en|de`):

| Command | Action |
|---|---|
| *(search term)* | Typing any word(s) without a command searches directly (name, username, URL, notes, passkey metadata); a bare number opens that entry |
| `list [text]` | List all entries, **paged**; `n` = next, `p` = previous (numbers stay consistent across pages) |
| `search text` | Same as above, including words that match a command name (e.g. `search user`) |
| `folders`, `folder N` or `folder name` | List folders with counts / show entries in a folder |
| `show N [-p]` | Show entry `N` from the last list (`-p` reveals passwords, TOTP, private keys, and passkey `keyValue`) |
| `copy N` / `user N` | Copy password / username to clipboard (auto-cleared after 30 s) |
| `export-json file` / `export-csv file` | Write **unencrypted** Bitwarden-format export (for importing into a new vault) |
| `attachments`, `save N folder` | List attachments / save decrypted attachment |
| `sends [text]`, `send N [-p]`, `save-send N folder` | List Sends / inspect Send (`-p` reveals hidden text) / save decrypted File Send |
| `problems` | Show decryption warnings |

Non-interactive batch options (e.g. for scripts): `--export-json file`, `--export-csv file`, `--save-attachments folder`, `--save-sends folder`.
`--include-trash` includes trashed items, `--lang en|de` selects the UI language, and `--selftest` verifies the built-in cryptography against standard test vectors (and reports active accelerators).

## Emergency Recovery Workflow (Example)

1. Retrieve a backup archive (e.g. `vaultwarden-backup.tar.age` or `.tar`) from your backup storage.
2. If encrypted with [age](https://age-encryption.org/) (age ≥ 1.3 recommended for post-quantum keys), decrypt it first:
   ```text
   age -d -i key.txt -o vaultwarden.tar vaultwarden-backup.tar.age
   ```
   Or pass it directly to `rescue-vaultwarden`:
   ```text
   python rescue-vaultwarden.pyz vaultwarden-backup.tar.age --age-key key.txt
   # or on Windows:
   rescue-vaultwarden.exe vaultwarden-backup.tar.age --age-key key.txt
   ```
   This requires `age` / `age.exe` (≥ 1.3) in `PATH`, **right next to `rescue-vaultwarden.exe` / `rescue-vaultwarden.pyz`**, or in the current working directory (`age` is not bundled inside the `.exe`).
3. Run `python rescue-vaultwarden.pyz vaultwarden.tar` — the `.tar` may contain `db.sqlite3`, `attachments/`, and `sends/`.
   A standalone `db.sqlite3` works as well; adjacent `db.sqlite3-wal`/`-shm`, `attachments/`, and `sends/` are picked up automatically.
4. Enter your master password (2FA is not required for offline decryption).
5. Browse entries or export to JSON/CSV for import into a fresh Vaultwarden/Bitwarden instance, then securely delete any unencrypted export files.

## Supported

* Key derivation: **PBKDF2-SHA256** and **Argon2id** (read from the database; overridable via `--kdf`, `--kdf-iterations`, `--kdf-memory`, `--kdf-parallelism`). Salt: trimmed lowercase e-mail (Argon2id: SHA-256 of it).
* Vault items: Logins (including **FIDO2 Passkey metadata** and `keyValue`), Secure Notes, Cards, Identities, **SSH Keys (type 5)**, custom fields, password history, folders, favorites, trash
* **Sends:** Text Sends and File Sends (including decrypting files from `sends/` and preserving Sends in `export-json`)
* Per-item keys (`ciphers.key`) and per-attachment keys (`attachments.akey`)
* Input sources: `db.sqlite3` (with WAL/SHM), `.tar` backups, `.tar.age` archives
* Clear error messages for unknown newer encryption formats (EncString type 7+) instead of silently producing garbage

## Not Supported

* Organization vaults (RSA keys), Bitwarden Emergency Access
* Encrypted exports (exports are written as plaintext with an explicit warning)
* Fundamental future changes to Bitwarden's key management format (will require an update)

## Performance & Optional Accelerators

AES-256 and Argon2id are implemented in pure Python so the tool works anywhere with zero dependencies. Pure-Python Argon2id with Bitwarden defaults (64 MiB, 3 iterations, 4 lanes) takes roughly ~30 seconds on a modern desktop CPU; PBKDF2 with 600,000 iterations takes under a second. If `cryptography` (AES, Argon2id) or `argon2-cffi` (Argon2id) are installed in your Python environment, they are used automatically. Pass `--pure-python` (or set `RESCUE_PURE_PYTHON=1`) to force the pure-Python implementation.

## Security Notes

* The master password is read via hidden terminal input only (never as a CLI argument, never from a file).
* Exports (`export-json`, `export-csv`, `save`, `save-send`) contain plaintext. On Linux/macOS export files are created with mode `0600`; on Windows folder ACLs apply. Securely delete exported files after importing.
* Clipboard: auto-cleared after 30 s (Windows uses Win32 API directly with flags to exclude clipboard history and cloud sync; Linux uses `wl-copy`, `xclip`, or `xsel`; macOS uses `pbcopy`). Clearing also clears anything else copied during those 30 s.
* The codebase is intentionally small and auditable and opens zero network connections. Always review the source before entering your master password.

## Building & Testing

```text
python build.py                                # creates dist/rescue-vaultwarden.pyz and .sha256
python -m unittest discover -s tests -v        # 37 unit tests
```

The test suite requires `openssl` (to independently encrypt synthetic test vaults and cross-check AES-CBC, Argon2id, and HKDF; Git for Windows includes one). Tests verify against FIPS-197, RFC 9106, RFC 5869, OpenSSL, and synthetic test vaults covering both KDFs, per-item keys, camelCase/PascalCase schemas, FIDO2 passkeys, SSH keys, Text/File Sends, attachments, `.tar`, WAL, wrong passwords, and corrupted entries.

Successfully verified against a real Vaultwarden database (PBKDF2, 600,000 iterations). Argon2id has been verified with synthetic vaults and OpenSSL cross-checks. Not yet tested on macOS, Python < 3.13, or very large attachments in pure-Python mode.

## Windows `.exe` & Emergency USB Stick

`dist-exe\rescue-vaultwarden.exe` (~9 MB, bundles Python) runs on Windows without installation, e.g. directly from a USB stick:
`rescue-vaultwarden.exe db.sqlite3`. Built with `build-exe.ps1` (PyInstaller in an isolated `.build-venv`, leaving system Python untouched). The SHA-256 checksum is written to `dist-exe\rescue-vaultwarden.exe.sha256`. The executable is **unsigned**, so Windows SmartScreen or AV software may warn — build it yourself from source or use the `.pyz` if you prefer.

**Recommended files for an emergency USB stick:**
* **`rescue-vaultwarden.exe`** — completely self-contained on Windows for `db.sqlite3` and `.tar` backups.
* **`age.exe` (v1.3+)** — **only required if you want to decrypt `.tar.age` archives directly** (not bundled in the `.exe`). Place it right next to `rescue-vaultwarden.exe`; it is found automatically regardless of the current working directory.
* **`rescue-vaultwarden.pyz`** (optional, ~25 KB) — for emergency recovery on Linux or macOS machines with Python 3 installed.

## Scripting / Non-Interactive Password Input

`--password-stdin` reads the master password from the first line of `stdin` (UTF-8; never pass passwords as CLI arguments). Without this flag, interactive hidden terminal input is required.

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) — free for personal, educational, and other noncommercial use; commercial use is not permitted without permission.

Required Notice: Copyright jensbe74 (https://github.com/jensbe74/rescue-vaultwarden)
