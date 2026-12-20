# VaultShare Design System — **Cleanroom Instrument**

This specification defines the **Cleanroom Instrument** design system for VaultShare, engineered for high legibility on projectors during live cryptographic and tamper-detection demonstrations while preserving all Flask + Jinja2 + Bootstrap 5.3.3 routes, forms, and strict Content-Security-Policy (CSP) invariants.

Source of truth for CSS variables: [`app/static/css/tokens.css`](../app/static/css/tokens.css).

---

## 1. Identity

- **System Name**: Cleanroom Instrument
- **One-Metaphor Identity**: A calibrated hardware security module (HSM) diagnostic bench — stark, grid-ruled, zero ornament.
- **3 Adjectives**: **Clinical**, **Calibrated**, **Instantaneous**
- **3 "Never" Words**: **Decorative**, **Soft**, **Ambiguous**
- **Reference Borrowings**:
  - **Linear**: Tabular alignment, `1px` structural hairlines, and crisp row density.
  - **Tailscale Admin Console**: Unmistakable binary status badges (`PASS` / `FAIL` / `UNLOCKED` / `REVOKED`) and monospace key/hash readouts.
  - **Braun / Teenage Engineering**: Monochrome surface hierarchy punctuated by a single Signal Orange (`#D94E1F`) action color.
  - **Selected User References (AeroHub / Sartre / Cloudly)**: Borrowed structural clarity — single-bar storage quota meter + clear dropzone on Upload, dark top navigation rail + split document/access detail view on Manage, and distraction-free upload/share entry — stripped of purple/blue gradients and soft `rounded-xl` cards.

---

## 2. Colour Tokens (Hex)

All colours live in `:root` inside [`app/static/css/tokens.css`](../app/static/css/tokens.css). Components must reference `var(--vs-*)` only.

### Core 8-Token Palette (1 Accent)

| Token | Hex | Role |
| :--- | :--- | :--- |
| `--vs-bg-canvas` | `#F4F5F7` | Page background (cool chalk, high projector contrast) |
| `--vs-bg-surface` | `#FFFFFF` | Primary panels, ledger tables, modals |
| `--vs-bg-recessed` | `#EAECEF` | Table headers, hash/code wells, dropzone idle fill |
| `--vs-bg-rail` | `#111318` | Top navigation bar |
| `--vs-border-hairline` | `#CFD4DC` | `1px` structural dividers and panel borders |
| `--vs-text-primary` | `#0F1115` | Primary ink (headings, filenames, table values) |
| `--vs-text-muted` | `#4E5663` | Secondary labels, UTC timestamps, helper text |
| `--vs-accent-signal` | `#D94E1F` | **Single accent**: primary CTAs, active nav indicator, focus rings |

### Derived & Semantic Status Tokens

| Token | Hex | Role |
| :--- | :--- | :--- |
| `--vs-accent-signal-hover` | `#B83D14` | Primary CTA hover |
| `--vs-accent-signal-active` | `#9B310E` | Primary CTA pressed |
| `--vs-accent-signal-subtle` | `#FCEEE9` | Active row/dropzone tint |
| `--vs-text-inverse` | `#FFFFFF` | Text on `#111318` rail or `#D94E1F` CTA |
| `--vs-text-rail-muted` | `#A1A9B8` | Inactive nav links on `#111318` rail |
| `--vs-status-pass` / `-bg` | `#0F766E` / `#CCFBF1` | `PASS` stage, `Audit Log Intact`, verified copy |
| `--vs-status-fail` / `-bg` | `#DC2626` / `#FEE2E2` | `FAIL` stage, `TAMPERING DETECTED`, 30d failures |
| `--vs-status-warn` / `-bg` | `#B45309` / `#FEF3C7` | Irreversible password warning, revocation notice |
| `--vs-status-skip` / `-bg` | `#64748B` / `#F1F5F9` | `SKIPPED` verification stage |

---

## 3. Typography

- **UI & Headings**: `IBM Plex Sans` — weights `400`, `500`, `600`, `700` (`--vs-font-sans`)
- **Hashes, Timestamps, Stage Readouts & Sizes**: `IBM Plex Mono` — weights `400`, `500`, `600` (`--vs-font-mono`, `font-variant-numeric: tabular-nums`)

### Scale

| Token | Size | Weight | Usage |
| :--- | :--- | :--- | :--- |
| `--vs-text-xs` | `0.75rem` (12px) | `600` | Uppercase table column headers, micro badges |
| `--vs-text-sm` | `0.875rem` (14px) | `400`/`500` | Table metadata, timestamps, helper text |
| `--vs-text-base` | `0.9375rem` (15px) | `400` | Body copy, form inputs (projector-legible) |
| `--vs-text-lg` | `1.125rem` (18px) | `600` | Panel & section headers |
| `--vs-text-xl` | `1.375rem` (22px) | `700` | Page titles |
| `--vs-text-2xl` | `1.75rem` (28px) | `700` | Telemetry strip figures |
| `--vs-text-3xl` | `2.25rem` (36px) | `700` | Landing hero headline |

### Font Import (`<link>`)

Because [`app/__init__.py`](../app/__init__.py) enforces `style-src 'self' https://cdn.jsdelivr.net` and `font-src 'self' https://cdn.jsdelivr.net`, [`app/templates/base.html`](../app/templates/base.html) loads `@fontsource/ibm-plex-sans` (`400`, `500`, `600`, `700`) and `@fontsource/ibm-plex-mono` (`400`, `500`, `600`) from `cdn.jsdelivr.net`.

If `fonts.googleapis.com` and `fonts.gstatic.com` are later added to CSP `style-src`/`font-src`, the equivalent Google Fonts `<link>` is:

```html
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
```

---

## 4. Spacing (`4px` Base Grid)

| Token | Value | Usage |
| :--- | :--- | :--- |
| `--vs-space-1` | `4px` | Icon-to-label gap, tight badge padding |
| `--vs-space-2` | `8px` | Button group gap, compact vertical stack |
| `--vs-space-3` | `12px` | Form label to input, table cell vertical padding |
| `--vs-space-4` | `16px` | Standard panel/card padding, table cell horizontal padding |
| `--vs-space-6` | `24px` | Section separation, split-pane gutter |
| `--vs-space-8` | `32px` | Page top/bottom breathing room |
| `--vs-space-12` | `48px` | Landing hero vertical rhythm |

---

## 5. Radius

- `--vs-radius-none` (`0px`): Ledger tables, full-width banners, telemetry strip cells.
- `--vs-radius-sm` (`2px`): Buttons, form inputs, status badges, code/hash chips.
- `--vs-radius-md` (`4px`): Outer containers, modals, dropzone frame.

---

## 6. Elevation

- **Border-First Hierarchy**: Resting surfaces use `0` shadow (`--vs-shadow-none`) and separate via `1px solid var(--vs-border-hairline)` + luminance contrast (`#F4F5F7` canvas vs `#FFFFFF` surface).
- **Floating Layers Only**: Modals (`#checkFileModal<id>`) and dropdowns use `--vs-shadow-modal` (`0 4px 16px rgba(15, 17, 21, 0.08)`).
- **Focus Ring**: `--vs-focus-ring` (`0 0 0 2px #FFFFFF, 0 0 0 4px #D94E1F`) for keyboard accessibility and projector visibility.

---

## 7. Motion

- `--vs-duration-fast`: `120ms` (hover color shifts, button active press, copy-hash confirmation).
- `--vs-duration-base`: `180ms` (alert dismiss, modal fade).
- `--vs-ease-standard`: `cubic-bezier(0.2, 0, 0, 1)`.
- **Reduced Motion**: Both duration tokens collapse to `0ms` under `@media (prefers-reduced-motion: reduce)`.

---

## 8. Layout Rules

1. **Top Navigation Rail**: Full-width `#111318` bar with `2px` `#D94E1F` bottom border on the active route link. Right-aligned username + `POST /auth/logout` button.
2. **Telemetry Strip (`/dashboard`)**: Single horizontal `1px`-ruled bar replacing floating icon-box cards (`Owned`, `Shared With Me`, `Other Decrypts`, `Failures 30d`).
3. **Split-Pane Workspace (`/dashboard`, `/documents/<id>/manage`)**:
   - On desktop (`>= 992px`), `70%` primary ledger table / `30%` live activity or access-control sidebar (`24px` gap).
   - Collapses cleanly to single-column stack below `992px`.
4. **Ruled Ledger Tables**: `.table-responsive` wrapper, sticky/tinted `#EAECEF` header row (`12px` uppercase `IBM Plex Sans`), monospace SHA-256 prefixes and UTC timestamps.

---

## 9. Components & All States

| Component | Default | Hover | Focus-Visible | Active / Selected | Disabled | Error / Fail | Empty |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Button** | `#D94E1F` bg, `#FFFFFF` ink, `2px` radius | `#B83D14` bg | `--vs-focus-ring` | `#9B310E` bg | `0.45` opacity, `not-allowed` | — | — |
| **Secondary Button** | `#FFFFFF` bg, `1px solid #CFD4DC`, `#0F1115` ink | `#EAECEF` bg | `--vs-focus-ring` | `#CFD4DC` border | `0.45` opacity | — | — |
| **Danger / Revoke Button** | `#FFFFFF` bg, `1px solid #DC2626`, `#DC2626` ink | `#FEE2E2` bg | `--vs-focus-ring` | `#DC2626` bg, `#FFFFFF` ink | `0.45` opacity | — | — |
| **Text Input / Select** | `#FFFFFF` bg, `1px solid #CFD4DC`, `15px` text | `#4E5663` border | `1px solid #D94E1F` + `--vs-focus-ring` | — | `#EAECEF` bg, `#4E5663` ink | `1px solid #DC2626` + `#FEE2E2` feedback | Placeholder in `#4E5663` |
| **Upload Dropzone** | `#EAECEF` bg, `1px dashed #CFD4DC` | `#FFFFFF` bg, `#D94E1F` border | `--vs-focus-ring` | `#FCEEE9` bg (drag-over) | `0.5` opacity | `#FEE2E2` bg, `#DC2626` border | Centered icon + `16 MB` / extension list |
| **Status Badge (`PASS`/`FAIL`/`SKIP`)** | Monospace `12px` `600`, `2px` radius | — | — | — | — | `FAIL`: `#FEE2E2` bg / `#DC2626` ink | — |
| **5-Stage Stepper (`/integrity`)** | Horizontal 5-node bar (`1`–`5`) | — | — | Current stage highlighted | — | Halts on failed stage in `#DC2626`; downstream `#F1F5F9` `SKIPPED` | Prompt to click `Verify` |
| **Quota Bar** | `6px` height, `#EAECEF` track, `#D94E1F` fill | — | — | — | — | `>= 90%`: `#DC2626` fill | `0%` empty track |
| **Ledger Table Row** | `#FFFFFF` bg, `1px solid #CFD4DC` bottom | `#F4F5F7` bg | Row action focus ring | `#FCEEE9` subtle tint (revoking) | — | Red left `4px` border on integrity alert | Centered icon + primary CTA |

---

## 10. Do / Don't (Explicit NEVER List)

- **NEVER** use purple/blue gradients, glassmorphism (`backdrop-filter: blur`), or `rounded-xl` (`> 4px`) cards.
- **NEVER** hard-code hex colours, font families, radii, or shadows outside [`app/static/css/tokens.css`](../app/static/css/tokens.css).
- **NEVER** add inline `<script>`, `style="..."`, or `on*=` attributes in Jinja templates (violates strict CSP and `tests/test_security.py`).
- **NEVER** leak document existence with `403` on unauthorized `/documents/<id>/*` or `/integrity/documents/<id>/*` routes (must remain `404` + `ACCESS_DENIED`).
- **NEVER** display raw `AuditLog.details` JSON or expose `ip_address` to non-actor viewers.
- **NEVER** add npm/Tailwind build steps without explicit approval; VaultShare runs on Flask + Bootstrap 5.3.3 + `tokens.css` + `app.css`.
