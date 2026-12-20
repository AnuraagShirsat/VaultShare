# AGENTS.md — Working Rules for Coding Agents

This file defines repository-specific rules, boundaries, and verification workflows for coding agents operating in **VaultShare**.

---

## 1. Environment, Setup & Verification Commands

All commands assume the repository root (`VaultShare/`) with a Python 3.13 virtual environment activated (`.\venv\Scripts\Activate.ps1` on Windows PowerShell).

### Setup & Local Run
```powershell
pip install -r requirements.txt
Copy-Item .env.example .env
# Generate a 64-hex-char SECRET_KEY:
python -c "import secrets; print(secrets.token_hex(32))"
$env:FLASK_APP = "wsgi.py"
flask --app wsgi init-db
flask --app wsgi run
```

### Automated Checks
- **Full verification runner** ([`scripts/run_checks.ps1`](scripts/run_checks.ps1)):
  1. `python -m pytest -q`
  2. `flask verify-audit` (fallback: `python -m flask verify-audit`)
  3. `pip-audit` (if installed)
- **Pytest directly**:
  ```powershell
  python -m pytest -v
  ```
- **Audit chain CLI**:
  ```powershell
  flask --app wsgi verify-audit
  ```
- **Database reset & demo seed (non-production only)**:
  ```powershell
  flask --app wsgi reset-db --yes
  flask --app wsgi seed-demo
  ```

---

## 2. Module Boundaries & Responsibilities

| Module | Responsibility | Must NOT Do |
| :--- | :--- | :--- |
| [`config.py`](config.py) | `Config`, `DevelopmentConfig`, `TestingConfig`, `ProductionConfig` (`ProductionConfigMeta` enforces `SECRET_KEY`). | Hardcode real production secrets or weaken `ProductionConfigMeta.SECRET_KEY`. |
| [`app/__init__.py`](app/__init__.py) | `create_app()` factory, extensions (`db`, `login_manager`, `csrf`, `limiter`), `SensitiveDataFilter`, `ProxyFix`, security headers (`set_security_headers`), error handlers, CLI commands (`init-db`, `reset-db`, `seed-demo`, `verify-audit`). | Bypass `ProductionConfigMeta` checks or allow `reset-db`/`seed-demo` in production. |
| [`app/models.py`](app/models.py) | ORM models (`User`, `Document`, `DocumentKey`, `AuditLog`), `UTCDateTime`, SQLite `audit_logs_no_update` / `audit_logs_no_delete` triggers. | Store plaintext private keys, raw document keys, or add cascade delete from `Document` to `AuditLog`. |
| [`app/crypto.py`](app/crypto.py) | Pure `cryptography` hazmat primitives: AES-256-GCM (`encrypt_bytes`, `decrypt_bytes`), RSA-3072 (`generate_rsa_keypair`), `scrypt` (`derive_key_from_password`), RSA-OAEP (`wrap_key`, `unwrap_key`), `sha256_hex`, `constant_time_equal`. | Perform DB/Flask I/O or log key material. |
| [`app/keycache.py`](app/keycache.py) | Thread-safe in-memory unlocked RSA private key cache (`store_key`, `get_key`, `drop_key`, `purge_expired`, `clear_cache`). | Persist private keys to disk, cookies, or session payloads. |
| [`app/auth.py`](app/auth.py) | `/auth/register`, `/auth/login`, `/auth/logout`, `verify_unlocked_key_session` (`before_app_request`), `is_safe_url`, lockout & dummy-hash timing defense. | Return distinct errors for unknown user vs. wrong password vs. locked account. |
| [`app/access.py`](app/access.py) | `get_document_or_404`, `require_owner`, `require_recipient`. | Return `403` on unauthorized document access (must `abort(404)` and log `ACCESS_DENIED`). |
| [`app/documents.py`](app/documents.py) | Upload validation (`is_allowed_extension`, `validate_file_content`), `store_encrypted_document`, `share_document`, `revoke_document_access`, `decrypt_document_for_user`, routes under `/documents`. | Write plaintext to disk, trust user filenames on disk, or skip `require_owner` / `require_recipient`. |
| [`app/integrity.py`](app/integrity.py) | 5-stage `verify_document()`, `CheckResult`, `VerificationResult`, routes under `/integrity` (`verify_single`, `verify_all`, `check_file`, `verify_audit_chain_route`). | Mutate `DocumentKey.decrypt_count` or `last_decrypted_at`, or write files during verification. |
| [`app/audit.py`](app/audit.py) | `GENESIS_HASH`, `canonical_timestamp`, `compute_entry_hash`, `log_event`, `verify_chain`. (`app/audit_routes.py` re-exports `bp` / `audit_bp`.) | Modify/delete `AuditLog` rows or log secrets/keys/plaintext in `details`. |
| [`app/activity.py`](app/activity.py) | `ALLOWED_ACTIONS`, `visible_events_query`, `sanitize_csv_cell`, `describe_event`. | Expose raw `AuditLog.details` JSON or other users' private auth events / IPs. |
| [`app/forms.py`](app/forms.py) | Flask-WTF forms (`RegistrationForm`, `LoginForm`, `DocumentUploadForm`, `ShareDocumentForm`) and `COMMON_PASSWORDS`. | Disable CSRF or weaken password length/blocklist rules. |
| [`app/main.py`](app/main.py) | `/` (`index`), `/dashboard`, `/activity`, `/activity/export`. | Bypass `visible_events_query` or `sanitize_csv_cell`. |

---

## 3. Non-Negotiable Security & Crypto Invariants

Before editing any module, verify you will not violate these invariants:

1. **404-Not-403 Access Control**: Unauthorized document access (`require_owner`, `require_recipient`) MUST `abort(404)` and call `log_event(action="ACCESS_DENIED", ...)`. Never leak document existence via `403`.
2. **No Plaintext Secrets on Disk or in Logs**:
   - Private keys are stored only as `scrypt` + AES-256-GCM encrypted blobs (`User.encrypted_private_key`, `key_salt`, `key_nonce`).
   - Unlocked private keys exist only in `app/keycache.py` (`_CACHE`) keyed by `session["key_token"]`.
   - Never include passwords, tokens, wrapped/unwrapped keys, or file contents in `AuditLog.details` or Flask logs.
3. **Audit Chain Integrity**:
   - Every `AuditLog` insert MUST go through `app.audit.log_event()` so `_audit_lock`, `prev_hash` chaining, and `compute_entry_hash()` remain valid.
   - Never drop or bypass `audit_logs_no_update` / `audit_logs_no_delete` triggers in application code.
4. **Strict CSP & Template Hygiene**:
   - `set_security_headers()` enforces `script-src 'self' https://cdn.jsdelivr.net` without `'unsafe-inline'` or `'unsafe-eval'`.
   - All interactive JS (confirmations, dropdown helpers) belongs in `app/static/js/app.js` using `data-*` attributes or element IDs—never inline `<script>` or `onclick=` handlers (`tests/test_security.py::test_grep_templates_have_no_unsafe_constructs` enforces this).
5. **State-Changing Requests Require POST + CSRF**:
   - Logout, upload, share, revoke, download, verify, and CSV export MUST remain `POST` routes protected by Flask-WTF CSRF tokens.
6. **Atomic Storage & Path Containment**:
   - Uploaded files must be stored under `STORAGE_DIR` with `secrets.token_hex(16).enc`, verified via `file_path.is_relative_to(storage_dir)`, written to a temp file (`0o600`), and atomically moved with `os.replace()`.

---

## 4. Non-Destructive Edit Rules & Where to Look First

- **Never** run `scripts/tamper_demo.py` or `scripts/tamper_audit_demo.py` against non-demo databases; they intentionally corrupt `.enc` files or drop SQLite triggers and edit `audit_logs`.
- **Never** run `flask reset-db` or `flask seed-demo` in production (`is_production_config(app)` blocks both).
- **Before changing auth/session logic**: Read `app/auth.py`, `app/keycache.py`, `tests/test_auth.py`, and `tests/test_security.py`.
- **Before changing upload/share/download logic**: Read `app/documents.py`, `app/access.py`, `app/crypto.py`, `tests/test_upload.py`, and `tests/test_sharing.py`.
- **Before changing verification or audit logic**: Read `app/integrity.py`, `app/audit.py`, `app/models.py`, `tests/test_integrity.py`, and `tests/test_audit_chain.py`.
- **Before changing templates or static assets**: Read `app/templates/base.html`, `app/static/js/app.js`, and `tests/test_security.py`.
