# VaultShare Technical Architecture

This document describes the implemented architecture of VaultShare based on [`app/`](app/), [`config.py`](config.py), [`wsgi.py`](wsgi.py), [`run.py`](run.py), and [`render.yaml`](render.yaml).

---

## 1. Request Lifecycle & Middleware Pipeline

1. **WSGI Entry**: [`wsgi.py`](wsgi.py) calls `create_app()`, which loads config from `config_by_name[FLASK_CONFIG]` (or `test_config`), validates `ProductionConfigMeta.SECRET_KEY` if production, and configures `RotatingFileHandler` (`instance/logs/app.log`, 10 MB x 5) with `SensitiveDataFilter`.
2. **ProxyFix**: In production (`FLASK_CONFIG=production`), `ProxyFix(x_for=1, x_proto=1, x_host=1)` wraps `app.wsgi_app`; in non-production, `TRUSTED_PROXY_COUNT` applies `ProxyFix` when set.
3. **Extensions**: `db` (`SQLAlchemy` with `PRAGMA foreign_keys=ON` on SQLite connect), `login_manager` (`Flask-Login`), `csrf` (`CSRFProtect`), and `limiter` (`Flask-Limiter` with `get_remote_address` and `memory://`).
4. **Before-Request Guard**: `app.auth.verify_unlocked_key_session()` (`@bp.before_app_request`) verifies that every authenticated request (except `static.*`, `auth.login`, `auth.logout`) has a valid unlocked RSA private key in `app.keycache._CACHE`; otherwise it logs the user out and redirects to `auth.login`.
5. **Route & Access Guards**: `@login_required` -> `@limiter.limit(...)` -> `get_document_or_404()` -> `require_owner()` or `require_recipient()` (404-not-403).
6. **After-Request Security Headers**: `set_security_headers()` injects CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, conditional `Strict-Transport-Security`, and `Cache-Control: no-store` / `Pragma: no-cache` for authenticated non-static responses.

---

## 2. Blueprint & Module Map

```mermaid
flowchart TB
    WSGI["wsgi.py / run.py"] --> Factory["app/__init__.py: create_app()"]
    Factory --> MainBP["main bp (app/main.py)\n/, /dashboard, /activity, /activity/export"]
    Factory --> AuthBP["auth bp (app/auth.py)\n/auth/register, /login, /logout"]
    Factory --> DocsBP["documents bp (app/documents.py)\n/documents, /upload, /<id>/manage,\n/<id>/share, /<id>/revoke/<uid>,\n/<id>/download, /<id>/activity"]
    Factory --> IntegrityBP["integrity bp (app/integrity.py)\n/integrity, /documents/<id>/verify,\n/verify-all, /documents/<id>/check-file,\n/audit-chain/verify"]
    Factory --> AuditBP["audit bp (app/audit.py, re-exported by app/audit_routes.py)\nservice + CLI verify-audit"]

    AuthBP --> KeyCache["app/keycache.py\n(_CACHE, 30m idle / 8h abs)"]
    AuthBP --> Crypto["app/crypto.py\n(scrypt, AES-256-GCM, RSA-3072, OAEP, SHA-256)"]
    DocsBP --> Access["app/access.py\n(404-not-403 + ACCESS_DENIED)"]
    DocsBP --> Crypto
    DocsBP --> KeyCache
    IntegrityBP --> Access
    IntegrityBP --> Crypto
    IntegrityBP --> KeyCache
    MainBP --> Activity["app/activity.py\n(visible_events_query, describe_event, CSV sanitize)"]
    DocsBP --> AuditBP
    AuthBP --> AuditBP
    Access --> AuditBP
    IntegrityBP --> AuditBP
    MainBP --> AuditBP
    AuditBP --> Models["app/models.py\n(User, Document, DocumentKey, AuditLog + SQLite Triggers)"]
```

---

## 3. Data Model Relationships ([`app/models.py`](app/models.py))

```mermaid
erDiagram
    users ||--o{ documents : "owns (owner_id, CASCADE)"
    users ||--o{ document_keys : "receives (recipient_id, CASCADE)"
    users ||--o{ document_keys : "grants (granted_by_id, SET NULL)"
    documents ||--o{ document_keys : "wrapped keys (document_id, CASCADE)"
    users ||--o{ audit_logs : "actor (actor_id, SET NULL)"

    users {
        int id PK
        string username UK
        string email UK
        string password_hash
        text public_key_pem
        blob encrypted_private_key
        blob key_salt
        blob key_nonce
        datetime created_at
    }

    documents {
        int id PK
        int owner_id FK
        string original_filename
        string stored_filename UK
        string mime_type
        int size_bytes
        blob nonce
        string plaintext_sha256
        string ciphertext_sha256
        datetime created_at
    }

    document_keys {
        int id PK
        int document_id FK
        int recipient_id FK
        blob wrapped_key
        int granted_by_id FK
        datetime granted_at
        int decrypt_count
        datetime last_decrypted_at
    }

    audit_logs {
        int id PK
        datetime timestamp
        int actor_id FK
        string actor_username
        string action
        int document_id
        int target_user_id
        text details
        string ip_address
        string prev_hash UK
        string entry_hash UK
    }
```

- **Unique Constraints**: `uq_document_recipient` on `(document_id, recipient_id)` in `document_keys`; `prev_hash` and `entry_hash` in `audit_logs`.
- **Audit Persistence**: `AuditLog.document_id` and `AuditLog.target_user_id` intentionally have **no** cascading foreign key so audit history survives document or user deletion.
- **Immutability Triggers**: `audit_logs_no_update` (`BEFORE UPDATE`) and `audit_logs_no_delete` (`BEFORE DELETE`) attached to `AuditLog.__table__` via `after_create` and also ensured idempotently by `flask init-db`.

---

## 4. Envelope Encryption & Key Handling Pipeline

```text
[User Registration]
  password -> scrypt(salt_16B, N=2^15, r=8, p=1) -> K_kek (32B)
  RSA-3072 keypair -> private_key PEM -> AES-256-GCM(K_kek, nonce_12B) -> DB (users)

[Login]
  password + DB(key_salt, key_nonce, encrypted_private_key) -> RSAPrivateKey
  RSAPrivateKey -> app/keycache.py (_CACHE[token]) ; token -> session["key_token"]

[Document Upload]
  plaintext -> SHA-256 -> plaintext_sha256
  os.urandom(32) -> K_doc ; AES-256-GCM(K_doc, nonce_12B, plaintext) -> ciphertext
  ciphertext -> SHA-256 -> ciphertext_sha256
  ciphertext -> temp file (0o600) -> os.replace -> STORAGE_DIR/<32-hex>.enc
  K_doc -> RSA-OAEP(owner.public_key_pem, SHA-256) -> DocumentKey(wrapped_key)

[Share]
  owner_private_key (from keycache) -> unwrap(owner.wrapped_key) -> K_doc
  K_doc -> RSA-OAEP(recipient.public_key_pem) -> DocumentKey(wrapped_key)

[Download / Decrypt]
  recipient_private_key (from keycache) -> unwrap(recipient.wrapped_key) -> K_doc
  verify file_present -> verify ciphertext_sha256 -> AES-256-GCM decrypt -> verify plaintext_sha256
  increment DocumentKey.decrypt_count + update last_decrypted_at + log DECRYPT -> stream BytesIO
```

---

## 5. Integrity & Audit Verification Pipeline

- **Document Verification (`app/integrity.py::verify_document`)**: Runs 5 ordered stages (`file_present`, `ciphertext_hash`, `key_unwrap`, `gcm_authentication`, `plaintext_hash`). Failure at any stage marks remaining stages `skipped` and logs `VERIFY` + `INTEGRITY_FAILURE`. Missing session key runs stages 1–2 and skips 3–5.
- **Audit Hash Chain (`app/audit.py`)**:
  - `log_event()` acquires `_audit_lock`, flushes the SQLAlchemy session, reads the latest `AuditLog.entry_hash` (or `GENESIS_HASH = "0"*64`), computes `SHA256(f"{prev_hash}|{canonical_json}")`, and inserts the row.
  - `verify_chain()` scans all `AuditLog` rows ordered by `id ASC` and checks genesis hash, contiguous IDs (`id == 1`, `row.id == prev_id + 1`), `prev_hash` linkage, and `compute_entry_hash()` match.

---

## 6. Deployment Topology

- **Local Development**: [`run.py`](run.py) (`app.run(host="127.0.0.1", port=5000)`) or `flask --app wsgi run`, backed by `instance/vaultshare.db` and `storage/`.
- **Production (Render)**: [`render.yaml`](render.yaml) builds with `pip install -r requirements.txt` and starts:
  ```text
  flask --app wsgi init-db && gunicorn wsgi:app --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT
  ```
  - **Single-worker requirement (`--workers 1`)**: Required because `app/keycache.py` and `Flask-Limiter` (`memory://`) store state in process memory.
  - **Ephemeral disk caveat**: Render free-tier disk resets on restarts/inactivity.
