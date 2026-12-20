# VaultShare Live Demo Script

Operational walkthrough built from [`docs/DEMO.md`](docs/DEMO.md), [`scripts/tamper_demo.py`](scripts/tamper_demo.py), [`scripts/tamper_audit_demo.py`](scripts/tamper_audit_demo.py), and verified against current application routes and UI labels.

---

## 1. Preconditions

- Working directory: `VaultShare/` repository root.
- Python 3.13 virtual environment activated and dependencies installed (`pip install -r requirements.txt`).
- Non-production configuration (`FLASK_CONFIG` unset or `"development"` — `reset-db` and `seed-demo` refuse to run in `"production"`).

```powershell
.\venv\Scripts\Activate.ps1
$env:FLASK_APP = "wsgi.py"
```

---

## 2. Environment Reset & Seed

```powershell
flask reset-db --yes
flask seed-demo
flask run
```

**Expected Output**:
- `reset-db --yes` drops tables, deletes `storage/*.enc`, and recreates tables with `audit_logs_no_update` and `audit_logs_no_delete` triggers.
- `seed-demo` creates `alice`, `bob`, and `carol` (password: `DemoVaultPass2026!#`), seeds 3 documents (`Q3_Financial_Report.pdf`, `Board_Minutes.txt`, `Project_Roadmap.txt`), shares, decryptions, revokes `carol` (and logs an `ACCESS_DENIED`), runs `verify_document()`, and prints `AUDIT LOG OK (<N> entries verified)`.
- `flask run` serves at `http://127.0.0.1:5000`.

Open **two** browser sessions:
- **Window 1 (Normal)**: Alice
- **Window 2 (Private / Incognito)**: Bob

---

## 3. Walkthrough Steps & Checkpoints

### Step 1 — Log in & Upload as Alice
1. In Window 1, go to `http://127.0.0.1:5000/auth/login` and log in as `alice` / `DemoVaultPass2026!#`.
2. Review `/dashboard` stat cards (`Owned Documents`, `Shared With Me`, `Decrypts by Others`, `Failures (30d)`).
3. Click **Upload** (`/documents/upload`), select any allowed file (e.g., `.txt`, `.pdf`, `.png`, `<= 16 MB`), and click **Upload and Encrypt**.
- **Checkpoint**: Redirects to `/documents` with flash `"Document '<filename>' successfully encrypted and stored."`.

### Step 2 — Inspect Encrypted Storage on Disk
In a second PowerShell terminal:
```powershell
Get-ChildItem storage\ -Filter *.enc
$file = (Get-ChildItem storage\*.enc | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
Format-Hex $file | Select-Object -First 10
```
- **Checkpoint**: Filenames are `<32-hex>.enc`; bytes are unreadable AES-256-GCM ciphertext with no plaintext header.

### Step 3 — Share Document with Bob
1. In Window 1 (`/documents`), click **Manage** on Alice's newly uploaded document (`/documents/<id>/manage`).
2. Select `bob` from **Quick Add Registered User** (or type `bob`) and click **Share Document**.
- **Checkpoint**: Flash `"Shared with bob."`; Bob appears in `Authorized Recipients` with `Decrypts: 0` and `Last Decrypted: Never`.

### Step 4 — Decrypt & Download as Bob
1. In Window 2, log in as `bob` / `DemoVaultPass2026!#` and go to `/documents`.
2. Under **Shared with Me**, click **Download** on Alice's document.
3. Refresh Alice's `/documents/<id>/manage` page in Window 1.
- **Checkpoint**: Bob downloads the original plaintext file; Alice's table updates Bob's `Decrypts` from `0` to `1` and sets `Last Decrypted` (UTC).

### Step 5 — Activity Log & CSV Export
1. In Window 1, click **Activity** (`/activity`).
2. Filter by action or document, then click **Export CSV** (`POST /activity/export`).
- **Checkpoint**: Shows `LOGIN`, `UPLOAD`, `SHARE`, `DECRYPT`, etc. with Alice's IP shown only on her own actions; CSV downloads with formula-injection sanitization (`'` prefix on `=`, `+`, `-`, `@`, `\t`, `\r`).

### Step 6 — Revoke Access & Silent 404
1. In Window 1 (`/documents/<id>/manage`), click **Revoke** next to `bob` and confirm the `window.confirm` prompt.
2. In Window 2, refresh `/documents` (document disappears) and try navigating to `/documents/<id>/activity` (or replaying download).
- **Checkpoint**: Alice sees `"Access has been successfully revoked."`; Bob receives HTTP **404 Not Found** (never `403`), and an `ACCESS_DENIED` event is recorded.

### Step 7 — Ciphertext Tamper Demo (`scripts/tamper_demo.py`)
```powershell
python scripts/tamper_demo.py
```
1. In Window 1, open **Integrity** (`/integrity`) and click **Verify** on the tampered document.
- **Checkpoint**:
  - `tamper_demo.py` flips byte `0` (`^ 0xFF`) of the first `storage/*.enc` file.
  - `/integrity` displays **OVERALL FAIL** with:
    - `file_present`: `PASS`
    - `ciphertext_hash`: `FAIL` (digest mismatch)
    - `key_unwrap`: `SKIPPED`
    - `gcm_authentication`: `SKIPPED`
    - `plaintext_hash`: `SKIPPED`
  - `/dashboard` **Failures (30d)** card highlights in red.

### Step 8 — Audit Log Tamper Demo (`scripts/tamper_audit_demo.py`)
```powershell
python scripts/tamper_audit_demo.py instance/vaultshare.db 1
flask --app wsgi verify-audit
```
1. In Window 1 (`/integrity`), click **Verify Audit Log** in the Audit Chain Status card.
- **Checkpoint**:
  - `tamper_audit_demo.py` Step 1 shows `UPDATE` **BLOCKED BY TRIGGER** (`audit_logs_no_update`); Step 2 drops triggers and modifies row `1`.
  - `flask --app wsgi verify-audit` outputs `TAMPERING DETECTED at entry 1: entry_hash_mismatch` and exits with code `1`.
  - `/integrity` card turns red: **TAMPERING DETECTED** at entry `#1` (`entry_hash_mismatch`).

---

## 4. Reset & Cleanup

After the demo (since `tamper_demo.py` corrupted a `.enc` file and `tamper_audit_demo.py` dropped SQLite triggers):

```powershell
flask reset-db --yes
flask seed-demo
```

This restores clean `.enc` files, re-creates `audit_logs_no_update` / `audit_logs_no_delete` triggers, and leaves a verified audit chain.
