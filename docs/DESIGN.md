# VaultShare UX, UI & Interaction Design Specification

Derived from [`app/templates/`](app/templates/), [`app/static/css/app.css`](app/static/css/app.css), and [`app/static/js/app.js`](app/static/js/app.js).

---

## 1. Visual System & Layout Architecture

- **Base Layout ([`app/templates/base.html`](app/templates/base.html))**:
  - Uses Bootstrap `5.3.3` CSS and JS bundle plus Bootstrap Icons `1.11.3` via jsDelivr CDN, all with Subresource Integrity (SRI) `integrity` + `crossorigin="anonymous"` attributes, alongside [`app/static/css/app.css`](app/static/css/app.css).
  - Flex-column full-viewport shell (`d-flex flex-column min-vh-100 bg-light`) with:
    1. Dark top navbar (`navbar-dark bg-dark shadow-sm`) with brand icon (`bi-shield-lock-fill text-primary`) and collapsible `#navbarMain`.
    2. Flash message container (`alert-dismissible fade show`) mapping categories to Bootstrap alert variants (`primary`, `secondary`, `success`, `danger`, `warning`, `info`, `light`, `dark`).
    3. `<main class="flex-grow-1">` content block.
    4. Sticky bottom footer (`bg-white border-top py-3 mt-auto text-center text-muted small`).
- **Custom CSS ([`app/static/css/app.css`](app/static/css/app.css))**:
  - Table column width helpers: `.w-col-15`, `.w-col-20`, `.w-col-25`, `.w-col-40`, `.w-col-50`.
  - `.icon-circle-lg` (`52px x 52px`) for the audit chain status badge on `/integrity`, and `.icon-box-md` (`48px x 48px`) for the 4 stat-card icon boxes on `/dashboard`.

---

## 2. Navigation Flows & Page Responsibilities

### Top Navigation Bar
- **Anonymous users**: `Home` (`/`), `Login` (`/auth/login`), `Register` (`/auth/register`, styled as `btn-primary`).
- **Authenticated users**: `Home`, `Dashboard` (`/dashboard`), `Documents` (`/documents`), `Upload` (`/documents/upload`), `Activity` (`/activity`), `Integrity` (`/integrity`), right-aligned username indicator (`current_user.username`), and `Logout` (`POST /auth/logout` with CSRF token).

### Page Inventory

| Route | Template | Primary Responsibility & Key Components |
| :--- | :--- | :--- |
| `/` | [`index.html`](app/templates/index.html) | Hero landing page with `Get Started` CTA (links to `auth.register` when anonymous, `main.dashboard` when authenticated), `Documentation` button linking to `#security-overview`, and a 3-card `#security-overview` section. |
| `/auth/register` | [`auth/register.html`](app/templates/auth/register.html) | Registration card with username, email, password (min 12 chars), confirm password, and an explicit warning alert that forgotten passwords cannot be recovered. |
| `/auth/login` | [`auth/login.html`](app/templates/auth/login.html) | Login card preserving `?next=` query param; prompts user to unlock VaultShare keys. |
| `/dashboard` | [`dashboard.html`](app/templates/dashboard.html) | 4 stat cards (`Owned Documents`, `Shared With Me`, `Decrypts by Others`, `Failures (30d)` with red left-border highlight when `> 0`), `Recent Activity` list (10 items), `My Documents` table (10 items with Download, Manage, Verify, History buttons), and `Shared With Me` table. |
| `/documents` | [`documents/index.html`](app/templates/documents/index.html) | Full lists of `My Documents` (filename, size, UTC upload time, truncated `ciphertext_sha256[:12]...`, Download/Manage/History) and `Shared with Me` (adds Owner column). |
| `/documents/upload` | [`documents/upload.html`](app/templates/documents/upload.html) | Multipart file upload form (`enctype="multipart/form-data"`) displaying 16 MB limit and permitted extensions. |
| `/documents/<id>/manage` | [`documents/manage.html`](app/templates/documents/manage.html) | Breadcrumb header, 4-column document metadata card, `Authorized Recipients` table (Role badge `Owner`/`Recipient`, `Granted By`, `Decrypts`, `Last Decrypted`, `Revoke` button with `data-confirm`), honest revocation limitation notice, and `Grant Access` form with `#userQuickSelect` dropdown. |
| `/integrity` | [`integrity/index.html`](app/templates/integrity/index.html) | Plain-language notice, `Audit Log Intact` / `TAMPERING DETECTED` status card with `Verify Audit Log` button, conditional `Verification Results` 5-stage diagnostic table (`PASS`/`FAIL`/`SKIPPED`), conditional `Batch Verification Summary`, `Verify All Documents` button, and `Accessible Documents` table with `Verify` and `Check Copy` (opens Bootstrap modal `#checkFileModal<id>`). |
| `/activity` | [`activity/index.html`](app/templates/activity/index.html) | `Export CSV` `POST` form preserving active filters, 5-field filter bar (`action`, `document_id`, `date_from`, `date_to`, `my_actions_only`), paginated events table (25/page), and pagination controls. |
| `/documents/<id>/activity` | [`activity/document_activity.html`](app/templates/activity/document_activity.html) | Document summary card + paginated per-document audit event table (25/page). |
| Error pages | `errors/400.html`..`500.html` | Clean error views without stack traces or internal paths. |

---

## 3. Interaction & CSP-Compliant JavaScript

Implemented in [`app/static/js/app.js`](app/static/js/app.js) using `DOMContentLoaded` listeners (no inline `<script>` or `on*=` attributes):

1. **Confirmation Dialogs**: Any `form[data-confirm]` intercepts `submit` and calls `window.confirm(message)` (used on recipient revocation in `documents/manage.html`).
2. **Recipient Quick-Select**: Changing `#userQuickSelect` appends the selected username to `#recipientsInput` (comma-separated, deduplicated) and resets the `<select>` to index `0`.

---

## 4. Form & Error States

- Forms use `novalidate` with server-side WTForms validation; invalid fields receive `.is-invalid` and `<div class="invalid-feedback d-block">` messages.
- Server-level rejections (e.g., disallowed extension, magic-byte mismatch, quota exceeded, bad credentials, expired key cache) surface via top-of-page dismissible Bootstrap flash alerts.
- Empty states (no owned documents, no shared documents, no activity) render centered icon + short guidance + primary CTA where applicable.

---

## 5. Accessibility & Responsiveness Notes

- **Responsiveness**: Uses Bootstrap `container`, `row g-3/g-4`, `col-sm-*`/`col-md-*`/`col-lg-*`, `navbar-expand-lg`, and `.table-responsive` wrappers on all data tables.
- **Accessibility**: Semantic `<nav>`, `<main>`, `<footer>`, `aria-label` on navbar toggler/breadcrumbs/pagination, `scope="col"` on document tables, and `role="alert"` on flash/notice banners.
- **CSP Compliance**: Templates contain zero inline `style=` attributes, zero inline `<script>` tags, zero `on*=` handlers, and zero `href="#"` dead links.
