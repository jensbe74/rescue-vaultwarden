# rescue-vaultwarden – Architecture & Roadmap

[English README](README.md) | [Deutsche README](README.de.md)

## 1. Goal & Design Principles

`rescue-vaultwarden` is a minimal emergency recovery tool for decrypting a local **Vaultwarden/Bitwarden SQLite database (`db.sqlite3`)** along with **backups (`.tar`, `.tar.age`), attachments, and Sends** completely offline using the master password — without a Vaultwarden server, Docker, or network access.

**Core principles:**
- **Zero required dependencies:** Runs on pure Python (standard library only) on Windows, Linux, and macOS; optional packages (`cryptography`, `argon2-cffi`) are used purely as accelerators.
- **Read-only on source files:** Input databases/archives are copied into a temporary directory that is cleaned up on exit.
- **Memory-only secrets:** The master password is read via hidden prompt (or `--password-stdin`), never accepted as a CLI argument, and never logged or written to disk.
- **Portable emergency deployment:** Distributed as a single `.pyz` zipapp (cross-platform with Python 3) and as a standalone Windows `.exe` (no Python required).

---

## 2. Project Structure & Modules

| Path | Responsibility |
|---|---|
| `rescue_vaultwarden/crypto.py` | Pure-Python AES-256-CBC (+ optional `cryptography`), pure-Python Argon2id (+ optional `argon2-cffi`/`cryptography`), PBKDF2-HMAC-SHA256, HKDF (Extract + Expand incl. Bitwarden Send key derivation), Bitwarden `EncString` parser, MAC verification, binary attachment/Send-file decryption |
| `rescue_vaultwarden/vault.py` | Source handling (`db.sqlite3` + `-wal`/`-shm`, `.tar`, `.tar.age` via `age`), SQLite reading, key unwrapping, recursive decryption (incl. FIDO2 passkeys and Sends), search, JSON/CSV export |
| `rescue_vaultwarden/cli.py` | CLI parser, interactive session (paging, passkey & Send commands), clipboard with 30 s auto-clear (incl. Win32 history/cloud exclusion), `--selftest`, bilingual UI (`en`/`de`) |
| `entry.py` | Entry point for PyInstaller builds |
| `build.py` | Builds `dist/rescue-vaultwarden.pyz` and `.sha256` |
| `build-exe.ps1` | Builds `dist-exe/rescue-vaultwarden.exe` (PyInstaller inside `.build-venv`) and `.sha256` |
| `tests/` | Unittest suite with synthetic OpenSSL-encrypted test vaults (`make_test_vault.py`), crypto, vault, and CLI tests |

---

## 3. Decryption Flow (Bitwarden Specification)

1. **Master key (32 bytes):**
   - **PBKDF2-HMAC-SHA256:** `PBKDF2(master_password, normalize(email), iterations)`
   - **Argon2id:** `Argon2id(master_password, SHA-256(normalize(email)), t, m, p)`
   - `normalize(email)` = `email.strip().lower()`.
2. **Stretched master key:** `HKDF-Expand(SHA-256, master_key, info="enc" | "mac")` -> 32-byte encryption key + 32-byte MAC key.
3. **User symmetric key:** Decrypt `users.akey` (EncString) with stretched master key -> 64 bytes `(enc, mac)` (or 32 bytes on legacy vaults).
4. **Item key:** If `ciphers.key` is set, unwrap it with the user key; otherwise use the user key directly.
5. **Cipher & folder fields:** Decrypt `name`, `notes`, `data`, `fields`, `password_history`, and `folders.name` (EncString type 0/2: AES-256-CBC + HMAC-SHA256), normalizing both legacy PascalCase and modern camelCase JSON keys.
6. **Attachments:** Unwrap `attachments.akey` with the item key; verify HMAC and decrypt binary blob (`0x02 || IV(16) || MAC(32) || ciphertext`).
7. **Sends:** Decrypt `sends.akey` with the user key -> 128-bit key material; derive 64-byte Send key `(enc, mac)` via full `HKDF-SHA256(ikm, salt="bitwarden-send", info="send", L=64)`; decrypt `name`, `notes`, `data`, and file blobs under `sends/<send_uuid>/<file_id>` (`0x02 || IV || MAC || ciphertext`).

---

## 4. Current Status (v1.1.0)

- [x] **Cryptography:** PBKDF2-SHA256, Argon2id, HKDF-Extract/Expand (incl. `bitwarden-send`), AES-256-CBC, HMAC-SHA256, EncString types 0 & 2, explicit errors on unsupported types (1, 3–6, ≥ 7)
- [x] **Optional accelerators:** Automatic detection of `cryptography` / `argon2-cffi`, toggleable via `--pure-python`
- [x] **Input sources:** `db.sqlite3` (with `-wal`/`-shm`), `.tar` backups (incl. `attachments/` & `sends/`), `.tar.age` (via external `age` ≥ 1.3 located via `PATH`, next to `.exe`/`.pyz` via `sys.executable`/`sys.argv[0]`, or CWD)
- [x] **Vault data:** Logins (incl. **FIDO2 passkeys / `fido2Credentials`**), Secure Notes, Cards, Identities, **SSH Keys (type 5)**, custom fields, password history, folders, favorites, trash (`--include-trash`), per-item `ciphers.key`, attachments (`attachments.akey`), **Sends** (Text & File Sends)
- [x] **Interactive CLI:** Direct search (incl. passkey RP/username), paged `list` (`n`/`p`), `search`, `folders`/`folder`, `show N [-p]`, `copy N`/`user N` (30 s auto-clear), `attachments`/`save`, `sends`/`send N [-p]`/`save-send`, `export-json`/`export-csv`, `problems`, bilingual `en`/`de`
- [x] **Batch mode:** `--export-json`, `--export-csv`, `--save-attachments`, `--save-sends`, `--password-stdin`, `--kdf*` overrides, `--selftest`, `--lang en|de`
- [x] **Packaging:** `build.py` (`.pyz`) and `build-exe.ps1` (Windows `.exe`) with SHA-256 files
- [x] **Test suite:** 37 unit tests (FIPS-197, RFC 9106, RFC 5869, OpenSSL cross-checks incl. HKDF Send key, frozen `age` lookup, synthetic test vaults with FIDO2 passkeys, Text/File Sends, WAL, `.tar`, Argon2id, PBKDF2-600k, attachments, corrupted entries)

---

## 5. Security & Testing Strategy

- **No real user data in repository:** All automated tests use synthetic data generated by `tests/make_test_vault.py` and encrypted independently with `openssl`. Real databases, backups, keys, and exports are excluded via `.gitignore`.
- **Standard test vectors:** `--selftest` verifies built-in pure-Python cryptography against FIPS-197, RFC 9106, RFC 5869, and RFC 7914 at any time.
- **Plaintext exports:** `export-json`, `export-csv`, `save`, and `save-send` create unencrypted output (mode `0600` on POSIX) and display an explicit deletion warning.

---

## 6. Possible Future Enhancements (Roadmap)

- [ ] **Organization vaults:** Decrypt organization ciphers (RSA keys / EncString types 3–6)
- [ ] **Encrypted exports:** Optional Bitwarden encrypted JSON export alongside plaintext export
- [ ] **Platform & version matrix:** Systematic testing on macOS, Python 3.8–3.12, and very large attachments
- [ ] **Future Bitwarden formats:** Support newer key/EncString formats (type ≥ 7) if Bitwarden evolves its encryption scheme
