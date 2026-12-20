# VaultShare System & Security Contract

This document specifies the explicit behavioral, cryptographic, access-control, and configuration contracts implemented in the VaultShare codebase. Any unverified or ambiguous assumptions are explicitly marked.

---

## 1. Configuration & Environment Contract

Defined in [`config.py`](config.py) and [`app/__init__.py`](app/__init__.py):

| Variable | Default | Contract & Validation |
| :--- | :--- | :--- |
| `FLASK_CONFIG` | `"default"` (`DevelopmentConfig`) | Selects `development`, `testing`, or `production` from `config_by_name`. When `"production"`, `create_app()` evaluates `ProductionConfigMeta.SECRET_KEY` at startup and applies `ProxyFix(x_for=1, x_proto=1, x_host=1)`. |
| `SECRET_KEY` | `"dev-insecure-secret-key-change-in-production"` (non-prod) | In `ProductionConfig`, `ProductionConfigMeta.SECRET_KEY` **raises `ValueError`** if empty, `< 32` characters, or in `KNOWN_PLACEHOLDERS`. |
| `DATABASE_PATH` | `instance/vaultshare.db` | Used to build `sqlite:///...` URI when `DATABASE_URI` is not set. |
| `DATABASE_URI` | Derived from `DATABASE_PATH` | Overrides `SQLALCHEMY_DATABASE_URI`. (`TestingConfig` forces `sqlite:///:memory:`.) |
| `STORAGE_DIR` | `storage` (under `BASE_DIR`) | Directory for `*.enc` ciphertext files; auto-created on `create_app()` and `init-db`. |
| `MAX_CONTENT_LENGTH` | `16777216` (16 MB) | Maximum upload size in bytes; checked by Flask and explicitly in `documents.upload` / `integrity.check_file` (returns `413`). |
| `STORAGE_QUOTA_BYTES` | `104857600` (100 MB) | Per-user cumulative `Document.size_bytes` quota enforced on upload (`UPLOAD_REJECTED` logged on breach). |
| `ALLOWED_EXTENSIONS` | `pdf,txt,docx,xlsx,pptx,png,jpg,jpeg,csv,md,zip` | Comma-separated extension allowlist enforced in `is_allowed_extension()`. |
| `RATELIMIT_DEFAULT` | `"200 per day;50 per hour"` | Global Flask-Limiter default; stored in `memory://` (`RATELIMIT_STORAGE_URI`). |
| `SESSION_COOKIE_SECURE` | `"False"` (`"True"` in `ProductionConfig`) | Cookie `Secure` flag; `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, `PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)`. |
| `TRUSTED_PROXY_COUNT` | `None` | In non-production mode, if positive int, configures `ProxyFix` with `x_for`, `x_proto`, `x_host`, `x_prefix`. |

> **Note**: `.env.example` sets `FLASK_CONFIG=development` to match `config.py` and `app/__init__.py` (`FLASK_ENV` is not used by `create_app()`).

---

## 2. Authentication & Session Contract

Implemented in [`app/auth.py`](app/auth.py), [`app/forms.py`](app/forms.py), and [`app/keycache.py`](app/keycache.py):

- **Registration (`POST /auth/register`, rate limit `5 per hour`)**:
  - Username: 3–32 chars, `^[a-zA-Z0-9_]+$`, unique.
  - Email: `< 120` chars, regex-validated, normalized to lowercase, unique.
  - Password: 12–128 chars, rejected if in `COMMON_PASSWORDS` or if it contains the username or email local-part (case-insensitive).
  - Generates an RSA-3072 keypair (`public_exponent=65537`), encrypts the PKCS#8 PEM private key with `scrypt` (`n=2**15, r=8, p=1, length=32`) + AES-256-GCM, stores `User`, and logs `REGISTER`.
- **Login (`POST /auth/login`, rate limit `5 per minute`)**:
  - Unknown username triggers `check_password_hash(DUMMY_PASSWORD_HASH, password)` (timing-attack defense), logs `LOGIN_FAILED` (`actor=None`), and returns HTTP `401` with `"Invalid username or password."`.
  - **Account Lockout**: `>= 5` `LOGIN_FAILED` events for `actor_id == user.id` within the trailing 15 minutes (`LOCKOUT_WINDOW`) blocks login, logs `LOGIN_LOCKED` at most once per window, and returns HTTP `401` with the same generic error.
  - **Session Fixation Defense**: On valid password and successful `decrypt_private_key()`, `session.clear()` is called before storing `session["key_token"] = store_key(user.id, private_key)`, `session.permanent = True`, and `login_user(user)`.
  - Open redirects are blocked by `is_safe_url(next_page)`.
- **Active Key-Cache Enforcement (`before_app_request`)**:
  - `verify_unlocked_key_session()` runs on every request for authenticated users (except `static.*`, `auth.login`, `auth.logout`).
  - If `get_key(session.get("key_token"), current_user.id)` returns `None`, the user is logged out, `session.clear()` is called, and they are redirected to `auth.login`.
- **Password Recovery**: Intentionally **not supported**; lost passwords render encrypted private keys permanently unrecoverable.

---

## 3. Encryption & Key-Caching Guarantees

Implemented in [`app/crypto.py`](app/crypto.py) and [`app/keycache.py`](app/keycache.py):

- **User Key Wrapping**: `scrypt(salt=16B, n=32768, r=8, p=1)` -> 32-byte key -> AES-256-GCM (`12B` nonce) over PKCS#8 PEM private key.
- **Document Encryption at Rest**:
  - Fresh 32-byte key (`os.urandom(32)`) and 12-byte nonce per upload; encrypted with `AESGCM.encrypt(nonce, plaintext, None)`.
  - Ciphertext written atomically (`temp_path` with `chmod 0o600` -> `os.replace`) to `STORAGE_DIR/<32-hex>.enc`.
  - `Document` records `plaintext_sha256` and `ciphertext_sha256`; raw `doc_key` is deleted (`del doc_key`) after RSA-OAEP wrapping for the owner.
- **Multi-Recipient Key Distribution**:
  - `share_document()` unwraps `doc_key` using `owner_private_key`, wraps it with each recipient's `public_key_pem` using RSA-OAEP (`MGF1(SHA256)`, `SHA256`, `label=None`), and commits all new `DocumentKey` rows in a single transaction (max `20` recipients per request).
- **In-Memory Key Cache (`app/keycache.py`)**:
  - Single-process `_CACHE` protected by `threading.Lock()`.
  - `IDLE_TIMEOUT = 30 minutes` (refreshed on `get_key()`), `ABSOLUTE_LIFETIME = 8 hours` (fixed from `store_key()`), `MAX_ENTRIES = 1000` (LRU eviction after purging expired entries).
  - Token lookup uses `hmac.compare_digest` and verifies `entry.user_id == user_id`.
  - **Caveat**: Python's GC does not guarantee deterministic memory zeroing; `del` and `drop_key()` are best-effort.

---

## 4. Access Control & RBAC Contract

Implemented in [`app/access.py`](app/access.py), [`app/documents.py`](app/documents.py), and [`app/activity.py`](app/activity.py):

- **Roles**: No global admin/superuser role exists. Permissions are strictly per-document:
  - **Owner** (`doc.owner_id == current_user.id`): Can manage recipients (`/documents/<id>/manage`), share (`/share`), revoke (`/revoke/<user_id>`), download (`/download`), verify (`/integrity/documents/<id>/verify`), check local copy (`/check-file`), and view document activity (`/documents/<id>/activity`). Cannot revoke self (`ValueError` / flash warning).
  - **Recipient** (`DocumentKey` exists for `(doc.id, current_user.id)`): Can download, verify, check local copy, and view document activity (subject to `visible_events_query` scoping). Cannot manage, share, or revoke.
  - **Unauthorized / Non-existent**: `get_document_or_404`, `require_owner`, and `require_recipient` all `abort(404)` and log `ACCESS_DENIED` (when the document exists).
- **Activity Visibility (`visible_events_query`)**:
  - User sees events where `actor_id == user.id`, `target_user_id == user.id`, or `document_id` is owned by `user.id`.
  - `ip_address` is returned by `describe_event()` **only** when `entry.actor_id == viewer.id`.
  - Raw `AuditLog.details` JSON is never rendered directly; `describe_event()` formats a strict whitelist of fields.

---

## 5. Integrity Verification & Audit Chain Contract

Implemented in [`app/integrity.py`](app/integrity.py) and [`app/audit.py`](app/audit.py):

- **5-Stage Document Verification (`verify_document`)**:
  1. `file_present`: `file_path.is_relative_to(storage_dir) and file_path.is_file()`
  2. `ciphertext_hash`: `constant_time_equal(sha256_hex(ciphertext), doc.ciphertext_sha256)`
  3. `key_unwrap`: Unwrap `DocumentKey.wrapped_key` with user's unlocked RSA private key (`skipped` if session key unavailable).
  4. `gcm_authentication`: `decrypt_bytes(doc_key, doc.nonce, ciphertext)`
  5. `plaintext_hash`: `constant_time_equal(sha256_hex(plaintext), doc.plaintext_sha256)`
  - Any failure marks all subsequent stages `"skipped"`, logs `VERIFY` and `INTEGRITY_FAILURE`, and **never** increments `DocumentKey.decrypt_count` or writes to disk.
- **Audit Log Hash Chain (`app/audit.py` & `app/models.py`)**:
  - `GENESIS_HASH = "0" * 64`.
  - `entry_hash = SHA256(f"{prev_hash}|{canonical_json}")` where `canonical_json` uses sorted keys `{action, actor_id, actor_username, details, document_id, ip_address, target_user_id, timestamp}` with `separators=(",", ":")` and `timestamp` formatted as `%Y-%m-%dT%H:%M:%S.%fZ`.
  - `AuditLog.prev_hash` and `AuditLog.entry_hash` have `UNIQUE` constraints; SQLite triggers `audit_logs_no_update` and `audit_logs_no_delete` abort `UPDATE`/`DELETE`.
  - `verify_chain()` returns `{"ok", "checked", "first_bad_id", "reason"}` with failure reasons: `"genesis_mismatch"`, `"id_gap"`, `"prev_hash_mismatch"`, or `"entry_hash_mismatch"`.
  - **Known Limitation**: Tail truncation (deleting the newest rows) cannot be detected without external hash anchoring.

---

## 6. HTTP Security & Error Handling Contract

Implemented in [`app/__init__.py`](app/__init__.py):

- **Security Headers**: `Content-Security-Policy` (no `'unsafe-inline'`/`'unsafe-eval'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Strict-Transport-Security` (when HTTPS/non-debug-non-testing), and `Cache-Control: no-store` / `Pragma: no-cache` on authenticated non-static responses.
- **Error Pages**: Dedicated templates in `app/templates/errors/` for `400`, `401`, `403`, `404`, `405`, `413`, `429`, `500`—suppressing stack traces and filesystem paths. `CSRFError` flashes `"Your session expired, please try again."` and redirects to safe referrer or renders `errors/400.html`.
- **Unverified / Assumed**: Concurrent multi-worker deployments are **not** supported by the in-memory `keycache` or `memory://` rate limiter; single-worker Gunicorn (`--workers 1 --threads 4`) is assumed by [`render.yaml`](render.yaml).
