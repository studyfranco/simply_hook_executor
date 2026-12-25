# UI Contract — `simply_hook_executor`

Normative specification for the Breeze Dark Vanilla HTML/CSS/JS SPA served from `static/`.
Implements `REQ-014` and `REQ-015` from [../specs/FEATURES.md](../specs/FEATURES.md).

## 1. Visual System (KDE Plasma Breeze Dark Parity)

- **Canvas & elevated surfaces (`REQ-015`):**
  - `.login-card` and `.modal-card` use Breeze Dark elevated background `#383e45` (`rgb(56, 62, 69)`) and crisp `1px solid #565b63` (`rgb(86, 91, 99)`) borders, with dark `#17191b` inputs.
  - `@keyframes fadeIn`, `.container`, and `.container.hidden` animate/transition `opacity` **only** (`from { opacity: 0; } to { opacity: 1; }`) with **zero `transform`** (no `transform` property on `.container` or `.container.hidden`), preventing `position: fixed` `.modal-overlay` descendants from being trapped inside `.container` and keeping modal centering/card geometry stable.
- **Wide responsive dashboard (`REQ-015`):**
  - `.container` uses `max-width: min(2400px, 96vw)` so desktop viewports breathe while keeping mobile viewports (`390x844`) free of horizontal overflow (`document.documentElement.scrollWidth <= window.innerWidth`).
- **Hook metadata wrapping (`REQ-015`):**
  - `.hook-meta` wraps long paths and identifiers with `overflow-wrap: anywhere` and MUST NOT use `word-break: break-all` (preventing mid-word fragmentation on normal prose).
- **Header Identity Pill (`#current-key-tier`, `REQ-014`):**
  - Rendered as `<span id="current-key-tier" class="identity-pill">` plus `.identity-pill-master` (Master), `.identity-pill-parent` (Parent with `can_manage_keys`), or `.identity-pill-daughter` (Daughter).
  - Contains `.identity-pill-dot`, uppercase role label (`MASTER` / `PARENT` / `DAUGHTER`), and `.identity-pill-name` (`key.name`), built strictly via DOM APIs (`createElement` / `textContent` / `replaceChildren`), never `innerHTML`.

## 2. Operator Flows & State Machines (`REQ-014`)

- **Unauthenticated / Login (`#login-screen`):** Submits `#login-form` with `#login-key`, `#login-signing-secret`, and optional `#login-api-base`. Empty/missing credentials render `#login-error`; `401` / auth failures render `#toast-container .toast.toast-error` without uncaught page errors.
- **Authenticated Dashboard (`#dashboard-container`):** Loads caller identity via `GET /api/auth/me` (`is_master`, `can_manage_keys`, `can_manage_hooks`, `can_manage_ssh`), switches views via tab buttons (`#hooks-tab-btn`, `button[data-tab="executions"]`, `#keys-tab-btn`, `#ssh-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`), reloads via `#refresh-btn`, and clears session credentials via `#logout-btn`.
- **Role-Scoped Tab Visibility & Empty/Error States:** `#ssh-tab-btn`, `#settings-tab-btn`, and `#audit-tab-btn` remain hidden for Daughter keys lacking the corresponding global scope and visible for Master. Table empty/loading/error states and modal confirmations (`#confirm-modal`) surface cleanly without leaving stale overlays.

## 3. Security & Stack Constraints

- **Vanilla zero-build stack:** Strictly vanilla HTML5/CSS3/JS; zero frameworks, bundlers, external CDNs/fonts, SVG data URIs, or inline `<script>` / `style=` CSP violations.
- **Subpath safety & signing:** Never hardcode root-relative `/api/...` URLs inside `fetch(...)` calls; all requests stay relative to the page (`./api/...`) while `X-Signature-256` signs against the server-seen pathname prefix (default `/api`, overridable via `#login-api-base`).
- **Static & payload hygiene:** `static/app.js` must parse cleanly with zero diagnostics under `oxc_parser`, escape/assign dynamic text safely (`textContent` / DOM nodes), and never serialize `is_master` into key-mutation payloads.

## 4. Stable Selector & Accessibility Contract (`REQ-014`, `REQ-015`)

All existing IDs, classes, and `[data-*]` selectors below MUST be preserved:

- **Login & Header:** `#login-screen`, `#login-form`, `#login-key`, `#login-signing-secret`, `#login-api-base`, `#login-error`, `#dashboard-container`, `#top-bar`, `#current-key-tier`, `#refresh-btn`, `#logout-btn`, `#toast-container`
- **Tabs & Panels:** `#hooks-tab-btn`, `button[data-tab="executions"]`, `#keys-tab-btn`, `#ssh-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`; `#tab-hooks`, `#tab-executions`, `#tab-keys`, `#tab-ssh`, `#tab-settings`, `#tab-audit`
- **Hooks & Runner:** `#hooks-table-body`, `#hooks-name-filter`, `#hooks-show-deleted`, `#btn-purge-hooks`, `#btn-open-create-hook-modal`, `#edit-hook-modal`, `#form-edit-hook`, `#run-hook-modal`, `#params-modal`, `#json-extractor-modal`
- **Keys & Permissions:** `#apikeys-table-body`, `#btn-open-create-key`, `#create-key-modal`, `#form-create-apikey`, `#edit-key-modal`, `#form-edit-key`, `#btn-open-manage-rights`, `#manage-rights-modal`, `#form-manage-rights`, `#key-lineage-drawer`, `#secret-reveal-modal`
- **Executions, SSH, Settings & Audit:** `#executions-table-body`, `#exec-hook-filter`, `#exec-key-filter`, `#exec-status-filter`, `#form-purge`, `#ssh-credentials-table-body`, `#ssh-targets-table-body`, `#settings-grid`, `#audit-logs-table-body`, `#audit-action-filter`, `#audit-ip-filter`, `#audit-key-filter`, `#confirm-modal`, `#auth-help-drawer`, `#drawer-backdrop`
- **Dashboard Filter `aria-label` Invariant (`REQ-015`):** All 7 dashboard filter controls (`#hooks-name-filter`, `#exec-hook-filter`, `#exec-key-filter`, `#exec-status-filter`, `#audit-action-filter`, `#audit-ip-filter`, `#audit-key-filter`) MUST carry meaningful, non-empty `aria-label` attributes.

## 5. Browser Verification Plan (`REQ-014`, `REQ-015`)

- Run headless Chromium against desktop (`1440x900`) and mobile (`390x844`) viewports:
  1. Verify login validation (`#login-error`), invalid-auth toast (`#toast-container .toast.toast-error`), Daughter vs Master tab visibility, and `.identity-pill` DOM rendering.
  2. Inspect computed styles on `.login-card`, `.modal-card`, `@keyframes fadeIn`, `.container`, `.container.hidden`, and `.hook-meta`: confirm `#383e45` (`rgb(56, 62, 69)`) / `#565b63` (`rgb(86, 91, 99)`), `max-width: min(2400px, 96vw)`, opacity-only transitions with zero `transform`, and `.hook-meta` `overflow-wrap: anywhere` without `word-break: break-all`.
  3. Assert non-empty `aria-label` attributes on all 7 filter controls (`#hooks-name-filter`, `#exec-hook-filter`, `#exec-key-filter`, `#exec-status-filter`, `#audit-action-filter`, `#audit-ip-filter`, `#audit-key-filter`), `document.documentElement.scrollWidth <= window.innerWidth`, and `0` console/page/network errors.
