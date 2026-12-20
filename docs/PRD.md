# VaultShare Product Requirements Document (PRD)

This PRD is derived directly from the implemented features and behaviors in the VaultShare repository.

---

## 1. Product Overview

VaultShare is a secure document distribution web application built with Flask, SQLite, and Python's `cryptography` library. It provides encrypted-at-rest document storage (AES-256-GCM), per-recipient asymmetric key distribution (RSA-3072 / RSA-OAEP), real-time access tracking with instant revocation, multi-stage cryptographic integrity verification, and a tamper-evident, hash-chained audit log.

---

## 2. Target Personas

1. **Document Owner (Sender)**: Uploads sensitive files, controls who can access them, monitors recipient decryption counts and timestamps, revokes access when no longer needed, and verifies stored document integrity.
2. **Authorized Recipient**: Receives shared documents, decrypts and downloads authorized files, verifies that downloaded local copies match the original plaintext digest, and reviews their own activity history.
3. **Security Reviewer / Demo Presenter**: Audits the hash-chained log (`flask verify-audit` and `/integrity`), runs `scripts/tamper_demo.py` and `scripts/tamper_audit_demo.py` to demonstrate tamper detection, and inspects security headers/access controls.

---

## 3. Core User Stories

### Authentication & Identity
- **US-1 (Registration)**: As a new user, I can register with a username, email, and strong password (`12–128` chars) so that VaultShare generates my RSA-3072 keypair and encrypts my private key with `scrypt` + AES-256-GCM.
- **US-2 (Login & Key Unlock)**: As a registered user, I can log in to unlock my RSA private key into the server's in-memory session cache (30-minute idle / 8-hour absolute timeout).
- **US-3 (Logout)**: As an authenticated user, I can log out via `POST /auth/logout` to drop my cached private key and clear my session.

### Document Upload, Sharing & Revocation
- **US-4 (Encrypted Upload)**: As an owner, I can upload permitted files (`<= 16 MB`, within my `100 MB` quota, validated by extension and magic bytes/UTF-8) so they are encrypted with a unique AES-256-GCM key and stored under a random `*.enc` filename.
- **US-5 (Multi-Recipient Sharing)**: As an owner, I can share an owned document with up to 20 recipients per request (by username or email) without re-encrypting the file on disk.
- **US-6 (Decrypt & Download)**: As an owner or authorized recipient, I can decrypt and download a document (`POST /documents/<id>/download`), which verifies integrity before streaming and increments my `decrypt_count`.
- **US-7 (Instant Revocation)**: As an owner, I can revoke a recipient's access (`POST /documents/<id>/revoke/<user_id>`), immediately deleting their `DocumentKey` row and causing future access attempts to return silent `404`.

### Activity & Auditability
- **US-8 (Dashboard Overview)**: As a logged-in user, I can view summary metrics (Owned Documents, Shared With Me, Decrypts by Others, Integrity Failures in last 30 days) and recent activity on `/dashboard`.
- **US-9 (Activity Filtering & CSV Export)**: As a logged-in user, I can filter visible audit events by action, document, UTC date range, or "Only my actions" on `/activity`, and export up to 5,000 rows to a formula-injection-sanitized CSV.
- **US-10 (Per-Document History)**: As an owner or recipient, I can view the audit timeline for a specific document on `/documents/<id>/activity`.

### Integrity Verification & Tamper Demos
- **US-11 (5-Stage Document Verification)**: As an owner or recipient, I can verify a single document or batch-verify up to 50 documents on `/integrity` (`file_present` -> `ciphertext_hash` -> `key_unwrap` -> `gcm_authentication` -> `plaintext_hash`).
- **US-12 (Local Copy Check)**: As an owner or recipient, I can upload a local file in `/integrity` (`POST /integrity/documents/<id>/check-file`) to compare its SHA-256 against `Document.plaintext_sha256`.
- **US-13 (Audit Chain Verification & Tamper Demo)**: As a user or operator, I can verify the entire `audit_logs` hash chain in the UI or via `flask verify-audit`, and demonstrate detection after running `scripts/tamper_demo.py` or `scripts/tamper_audit_demo.py`.

---

## 4. Functional & Non-Functional Requirements

### Functional Requirements
- **FR-1**: Generate RSA-3072 keypairs on registration; encrypt private keys at rest with `scrypt` (`n=2**15, r=8, p=1`) + AES-256-GCM.
- **FR-2**: Enforce upload allowlist (`ALLOWED_EXTENSIONS`), magic-byte/UTF-8 validation (`validate_file_content`), `MAX_CONTENT_LENGTH` (16 MB), and `STORAGE_QUOTA_BYTES` (100 MB).
- **FR-3**: Support sharing by username or email, deduplicating recipients and gracefully reporting `shared`, `skipped_existing`, `skipped_self`, and `skipped_not_found`.
- **FR-4**: Enforce 404-not-403 on all unauthorized `/documents/<id>/*` and `/integrity/documents/<id>/*` requests, logging `ACCESS_DENIED`.
- **FR-5**: Maintain an append-only, SHA-256 hash-chained `audit_logs` table protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers.

### Non-Functional Requirements
- **NFR-1 (Security Hardening)**: Strict CSP (no `'unsafe-inline'`/`'unsafe-eval'`), SRI on Bootstrap CSS/JS, CSRF on all state-changing `POST` routes, rate limiting (`Flask-Limiter`), 5-attempt/15-minute account lockout, timing-safe unknown-user login check, and `Cache-Control: no-store` on authenticated responses.
- **NFR-2 (Atomic Disk I/O)**: Write ciphertext to `.tmp_*` (`0o600`), then `os.replace()` to `<hex>.enc`; clean up on DB rollback.
- **NFR-3 (Single-Process Constraint)**: In-memory key cache and rate limiter require `--workers 1` in Gunicorn ([`render.yaml`](render.yaml)).

---

## 5. Explicit Out-of-Scope Items

- End-to-end client-side (browser) decryption (decryption is server-side).
- Password reset or account recovery (omitted by design; private keys are password-derived).
- Administrative / superuser role or global document bypass.
- Email verification or two-factor authentication (2FA/MFA).
- Document versioning, folder hierarchies, or in-browser document preview/editing.
- External audit log anchoring / witness signatures (tail truncation is a documented limitation).
- Multi-node horizontal scaling or shared external key cache (e.g., Redis).
