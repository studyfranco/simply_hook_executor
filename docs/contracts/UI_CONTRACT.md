# UI Contract — `simply_hook_executor`

Normative specification for the Breeze Dark Vanilla HTML/CSS/JS SPA served from `static/`.
Implements `REQ-014` and `REQ-015` from [../specs/FEATURES.md](../specs/FEATURES.md).

## 1. Visual System (KDE Plasma Breeze Dark Parity)

- **Canvas & elevated surfaces:**
  - `.login-card` and `.modal-card` use Breeze Dark elevated background `#383e45` (`rgb(56, 62, 69)`) and crisp `1px solid #565b63` (`rgb(86, 91, 99)`) borders.
  - `@keyframes fadeIn` animates `opacity` only (`from { opacity: 0; } to { opacity: 1; }`) with no `transform` shift so modal centering and card geometry stay stable.
- **Wide responsive dashboard:**
  - `.container` uses `max-width: min(2400px, 96vw)` so wide desktop viewports breathe while keeping mobile viewports (`390x844`) free of horizontal overflow (`document.documentElement.scrollWidth <= window.innerWidth`).
- **Header Identity Pill (`#current-key-tier`):**
  - Rendered as `<span id="current-key-tier" class="identity-pill">` plus `.identity-pill-master` (Master), `.identity-pill-parent` (Parent with `can_manage_keys`), or `.identity-pill-daughter` (Daughter).
  - Contains `.identity-pill-dot`, uppercase role label (`MASTER` / `PARENT` / `DAUGHTER`), and `.identity-pill-name` (`key.name`), built strictly with DOM APIs (`createElement` / `textContent` / `replaceChildren`), never `innerHTML`.

## 2. Subpath Safety & Reverse-Proxy Signing

- Never hardcode root-relative `/api/...` URLs inside `fetch(...)` calls; all requests stay relative to the page (`./api/...` or configurable relative builder) while `X-Signature-256` signs against the server-seen pathname prefix (default `/api`, overridable via `#login-api-base`).
- `static/app.js` must parse cleanly with zero syntax errors under `oxc_parser`, reference zero external CDNs/fonts/SVG data URIs, and never serialize `is_master` into key payloads.

## 3. Required DOM IDs (`static/index.html`)

### Login & Header
- `#login-screen`, `#login-form`, `#login-key`, `#login-signing-secret`, `#login-api-base`, `#login-error`
- `#dashboard-container`, `#top-bar`, `#current-key-tier`, `#refresh-btn`, `#logout-btn`, `#toast-container`

### Tabs & Role Visibility
- Tab buttons: `#hooks-tab-btn`, `button[data-tab="executions"]`, `#keys-tab-btn`, `#ssh-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`
- Tab panels: `#tab-hooks`, `#tab-executions`, `#tab-keys`, `#tab-ssh`, `#tab-settings`, `#tab-audit`
- Role scoping: `#ssh-tab-btn`, `#settings-tab-btn`, and `#audit-tab-btn` stay hidden for Daughter keys without the corresponding global scope and remain visible for Master.

### Modals, Drawers & Tables
- Hooks & Runner: `#hooks-table-body`, `#hooks-name-filter`, `#hooks-show-deleted`, `#btn-purge-hooks`, `#btn-open-create-hook-modal`, `#edit-hook-modal`, `#form-edit-hook`, `#run-hook-modal`, `#params-modal`, `#json-extractor-modal`
- Keys & Permissions: `#apikeys-table-body`, `#btn-open-create-key`, `#create-key-modal`, `#form-create-apikey`, `#edit-key-modal`, `#form-edit-key`, `#btn-open-manage-rights`, `#manage-rights-modal`, `#form-manage-rights`, `#key-lineage-drawer`, `#secret-reveal-modal`
- Executions, SSH, Settings & Audit: `#executions-table-body`, `#form-purge`, `#ssh-credentials-table-body`, `#ssh-targets-table-body`, `#settings-grid`, `#audit-logs-table-body`, `#confirm-modal`, `#auth-help-drawer`, `#drawer-backdrop`
