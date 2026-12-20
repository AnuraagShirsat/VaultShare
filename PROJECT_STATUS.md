# VaultShare Project Status

Snapshot grounded in repository inspection on **2026-12-20**.

---

## 1. Implemented Modules

| Area | Files | Status |
| :--- | :--- | :--- |
| App Factory & CLI | [`app/__init__.py`](app/__init__.py), [`config.py`](config.py), [`wsgi.py`](wsgi.py), [`run.py`](run.py) | Implemented (`init-db`, `reset-db`, `seed-demo`, `verify-audit`, `ProxyFix`, security headers, error handlers) |
| Data Models & Triggers | [`app/models.py`](app/models.py) | Implemented (`User`, `Document`, `DocumentKey`, `AuditLog`, SQLite `audit_logs_no_update`/`audit_logs_no_delete`) |
| Cryptography & Key Cache | [`app/crypto.py`](app/crypto.py), [`app/keycache.py`](app/keycache.py) | Implemented (AES-256-GCM, RSA-3072, RSA-OAEP, `scrypt`, in-memory LRU/TTL cache) |
| Auth & Access Control | [`app/auth.py`](app/auth.py), [`app/access.py`](app/access.py), [`app/forms.py`](app/forms.py) | Implemented (registration, login, lockout, timing defense, session fixation defense, 404-not-403) |
| Document Lifecycle | [`app/documents.py`](app/documents.py) | Implemented (upload validation, atomic `.enc` write, multi-recipient share, revoke, decrypt/download, per-doc activity) |
| Integrity & Audit Chain | [`app/integrity.py`](app/integrity.py), [`app/audit.py`](app/audit.py), [`app/audit_routes.py`](app/audit_routes.py) | Implemented (5-stage verification, batch verify-all, local copy SHA-256 check, SHA-256 hash chain) |
| Dashboard & Activity | [`app/main.py`](app/main.py), [`app/activity.py`](app/activity.py) | Implemented (dashboard metrics, filtered/paginated activity, formula-safe CSV export) |
| UI & Static Assets | [`app/templates/`](app/templates/), [`app/static/css/app.css`](app/static/css/app.css), [`app/static/js/app.js`](app/static/js/app.js) | Implemented (Bootstrap 5.3.3, CSP-compliant JS, error pages `400`–`500`) |
| Demo & Verification Scripts | [`scripts/run_checks.ps1`](scripts/run_checks.ps1), [`scripts/tamper_demo.py`](scripts/tamper_demo.py), [`scripts/tamper_audit_demo.py`](scripts/tamper_audit_demo.py) | Implemented |

---

## 2. Test Suite Summary (by File)

The `tests/` directory contains **112** `def test_*` functions across **13** test files (configured with `TestingConfig` in [`tests/conftest.py`](tests/conftest.py): in-memory SQLite, temp `STORAGE_DIR`, CSRF/rate-limiting disabled unless explicitly tested).

> **Execution Note**: `pytest` was **not** run to completion in this workspace session because `flask` and project dependencies are not installed in the active system Python environment (`ModuleNotFoundError: No module named 'flask'`, no `venv/` present). Run `.\scripts\run_checks.ps1` or `python -m pytest -v` inside an initialized virtual environment to verify live pass/fail status.

| Test File | Test Count | Scope Covered |
| :--- | :---: | :--- |
| [`tests/test_smoke.py`](tests/test_smoke.py) | 4 | Landing page HTTP 200 and anonymous/authenticated CTA links |
| [`tests/test_models.py`](tests/test_models.py) | 5 | `User`, `Document`, `DocumentKey`, unique `(document_id, recipient_id)` constraint, `AuditLog` |
| [`tests/test_crypto.py`](tests/test_crypto.py) | 13 | AES-GCM roundtrip/tamper, RSA-3072 keygen/PEM, `scrypt` private key encryption, RSA-OAEP wrap/unwrap, SHA-256 |
| [`tests/test_auth.py`](tests/test_auth.py) | 10 | Registration, duplicate/weak password rejection, login key caching, logout, open-redirect defense, key expiry |
| [`tests/test_upload.py`](tests/test_upload.py) | 9 | Encrypted upload, disk hash match, owner decrypt, extension/empty/oversize rejection, path traversal, rollback cleanup |
| [`tests/test_sharing.py`](tests/test_sharing.py) | 11 | Multi-recipient sharing, 404 for non-owners/unauthorized, duplicate share, revoke, self/unknown handling, rollback |
| [`tests/test_dashboard.py`](tests/test_dashboard.py) | 4 | Auth redirect, empty dashboard, stat cards & decrypt counts, quick action buttons |
| [`tests/test_activity.py`](tests/test_activity.py) | 6 | Visibility scoping, IP privacy, XSS-safe event formatting, filters/pagination, per-doc access, CSV export |
| [`tests/test_integrity.py`](tests/test_integrity.py) | 15 | 5-stage pass/fail/skip, 404/revoked access, byte-flip & DB hash tamper, missing file, no count mutation, check-file, verify-all, audit chain UI |
| [`tests/test_audit_chain.py`](tests/test_audit_chain.py) | 10 | Genesis/chaining, uncommitted flushes, empty log, SQLite triggers, post-drop tamper detection, `verify-audit` CLI, `prev_hash` uniqueness |
| [`tests/test_security.py`](tests/test_security.py) | 18 | CSP/security headers, `no-store`, prod `SECRET_KEY` refusal, error sanitization, log redaction, password policy, lockout, timing defense, session fixation, LRU/TTL cache, magic bytes, quota, atomic write, CSRF, auth coverage, 404-not-403, template static scan |
| [`tests/test_seed.py`](tests/test_seed.py) | 6 | `seed-demo` empty/refusal/`--reset`, `reset-db --yes`, production refusal, `.enc`-only purge, no key material in audit logs |
| [`tests/test_e2e_demo_flow.py`](tests/test_e2e_demo_flow.py) | 1 | Full end-to-end demo workflow |

---

## 3. Known Gaps, Tech Debt & Security Caveats

Cross-checked with [`docs/security-notes.md`](docs/security-notes.md) and codebase inspection:

1. **Architectural Security Boundaries (Documented in `docs/security-notes.md`)**:
   - Server-side decryption (trusted server model; not client-side E2EE).
   - No deterministic memory zeroing in Python for cached keys or decrypted buffers.
   - Single-process in-memory key cache (`app/keycache.py`) and rate limiter (`memory://`), requiring `--workers 1`.
   - Audit chain tail truncation (deleting newest rows) is undetectable without external hash anchoring.
   - Forgotten passwords are permanently unrecoverable by design; revocation cannot recall already-downloaded local files.
   - Render free-tier disk is ephemeral.
2. **Resolved Discrepancies**:
   - Aligned `.env.example` to `FLASK_CONFIG=development` matching `config.py` and `app/__init__.py`.
   - Replaced the placeholder `href="#"` `Documentation` link in `app/templates/index.html` with `#security-overview` and an overview card grid.
   - Moved inline `style="width: 48px; height: 48px;"` in `app/templates/dashboard.html` to `.icon-box-md` in `app/static/css/app.css`.
   - Added verified SHA-384 SRI (`integrity` + `crossorigin="anonymous"`) to Bootstrap Icons `1.11.3` in `app/templates/base.html`.
   - Updated `docs/DEMO.md` UI labels (`"Document '<name>' successfully encrypted and stored."`, `"Download"`, `"Verify Audit Log"`).

---

## 4. Immediate Next Steps

1. Provision a Python 3.13 virtual environment, install `requirements.txt`, and run `.\scripts\run_checks.ps1` to confirm all 112 tests, `flask verify-audit`, and `pip-audit` pass.
