# Feature Specifications (`REQ-XXX`) — `simply_hook_executor`

Normative black-box functional and security requirements for `simply_hook_executor`. Every active `REQ-XXX` identifier must be covered by tagged automated black-box tests (`tests_blackbox/`) and enforced by `scripts/verify_req_traceability.sh`.

---

## 1. Service Health, Authentication & Request Safety

### REQ-001 Unauthenticated Liveness and Readiness Probes
The HTTP service shall expose `GET /health` and `GET /healthz` returning HTTP `200 OK` with `{"status":"ok","service":"simply_hook_executor"}`, and `GET /ready` and `GET /readyz` returning HTTP `200 OK` with `{"status":"ready","database":"up"}` without authentication and regardless of garbage auth headers.

```gherkin
Given the daemon is started and connected to its database with Master pinned
When an unauthenticated caller (with or without dummy auth headers) requests GET /health, GET /healthz, GET /ready, and GET /readyz
Then /health and /healthz return HTTP 200 with status="ok" and service="simply_hook_executor"
And /ready and /readyz return HTTP 200 with status="ready" and database="up"
```

### REQ-002 Canonical Authentication, Anti-Replay, Bound-IPs & Strict JSON Parsing
All `/api/*` admin endpoints shall require a valid `X-API-Key`, enforce `CANONICAL_V1` HMAC-SHA256 signatures (`<METHOD>\n<PATH_AND_QUERY>\n<TIMESTAMP>\n<RAW_BODY>`) preserving proxy prefixes via `OriginalUri` for `can_manage_keys` holders and whenever `REQUIRE_SIGNED_REQUESTS=true`, reject stale clocks and replayed signatures with `401 Unauthorized`, enforce key `bound_ips` behind `TRUSTED_PROXIES` with `403 Forbidden`, and reject unknown JSON fields (`#[serde(deny_unknown_fields)]`) with `400 Bad Request` / `422 Unprocessable Entity`.

```gherkin
Given a signed Master or Parent request using CANONICAL_V1 headers
When a caller omits X-API-Key, supplies a stale X-Timestamp, or replays an already-accepted signature
Then the server rejects the request with HTTP 401
When a caller uses a key restricted to bound_ips="127.0.0.1/32" behind a trusted proxy forwarding X-Forwarded-For: 198.51.100.10
Then the server rejects the request with HTTP 403
When an authenticated request sends an unknown JSON field in POST /api/keys
Then the server rejects the payload with HTTP 400
```

---

## 2. RBAC Tier Hierarchy & API Key Lifecycle

### REQ-003 Master Immutability & Permission Tier Hierarchy (R3/R4/§5)
Exactly one Master key shall exist (`RBAC_MODEL.md` §5) and reject modification of `name`, credential rotation, key/secret regeneration, and deletion with `403 Forbidden` (while allowing `bound_ips` edits), while only Master may grant `can_manage_keys`, `can_manage_hooks`, or `can_manage_ssh` (R4), and lineage (`parent_key_id`) alone grants zero privilege (R3).

```gherkin
Given the bootstrapped unique Master key and a Daughter key created by Master without global scopes
When Master attempts PATCH/PUT rename, rotate, regenerate-key, regenerate-secret, or DELETE on itself
Then every lifecycle/rename attempt fails cleanly while PUT/PATCH bound_ips succeeds
When a Parent key with can_manage_keys tries to mint another key with can_manage_keys, can_manage_hooks, or can_manage_ssh
Then the server refuses with HTTP 403 Forbidden
```

### REQ-004 API Key CRUD, Rotation, Regeneration & Ownership Conflict Inventory
Authorized callers shall list (`GET /api/keys`), create (`POST /api/keys` returning `plaintext_key` + `signing_secret` once), update (`PUT`/`PATCH /api/keys/{id}` including `bound_ips` and `max_concurrent_jobs`), rotate both credentials (`POST /api/keys/{id}/rotate`) or regenerate them independently (`regenerate-key`, `regenerate-secret`), and enforce conflict inventory (`409 Conflict` listing owned entities) on deletion unless cascade/reassignment options are resolved.

```gherkin
Given an authorized Master key managing scoped keys
When Master creates a key, updates its name/bound_ips via PATCH /api/keys/{id}, rotates credentials via /rotate, and independently regenerates key/secret
Then old bearer keys and old signing secrets immediately return 401 while the new credentials authenticate cleanly
And attempting DELETE /api/keys/{id} while the key owns resources returns 409 Conflict with inventory details unless deletion is confirmed/cascade-resolved
```

---

## 3. Hooks, Containment, Execution & Keyless Webhook Modes

### REQ-005 Hook CRUD, Parameter Contracts & Trash Recovery Lifecycle
Authorized callers shall create (`POST /api/hooks` returning `201 Created` with inline parameters), list (`GET /api/hooks`), inspect (`GET /api/hooks/{identifier}`), update (`PUT`/`PATCH /api/hooks/{identifier}`), manage parameters (`POST/GET/PUT/DELETE /api/hooks/{identifier}/parameters`), soft-delete (`DELETE /api/hooks/{identifier}`), restore (`POST /api/hooks/{identifier}/restore` Master-only), and purge (`POST /api/system/purge-hooks` Master-only).

```gherkin
Given an authorized caller creating a hook with typed/required parameters
When it updates the hook, adds/updates parameters, soft-deletes it, and restores or purges it as Master
Then parameter contracts persist and deleted hooks leave active listings until restored or purged
```

### REQ-006 Script Path Containment (`ALLOWED_SCRIPT_ROOTS`)
At both hook definition (`POST`/`PUT`/`PATCH /api/hooks`) and execution time (`POST /api/hooks/{id}/execute`, `/test`, `/webhook/{id}`), local `script_path` values shall be absolute, free of `..` traversal, contained component-wise inside `ALLOWED_SCRIPT_ROOTS` when configured, and re-verified after symlink canonicalization so an escaping symlink inside an allowed directory cannot execute.

```gherkin
Given ALLOWED_SCRIPT_ROOTS is restricted to an allowed directory
When an authorized user defines a hook with a relative path, a path outside ALLOWED_SCRIPT_ROOTS, or a path containing '..'
Then the server rejects the request with HTTP 400
When a symlink inside the allowed directory points outside ALLOWED_SCRIPT_ROOTS
Then invoking the hook refuses execution cleanly without running the external target
```

### REQ-007 Safe Local Execution, Environment Isolation & Dry-Run Testing
Executing a hook via `POST /api/hooks/{identifier}/execute` or `POST /webhook/{identifier}` shall spawn cleanly without a shell (passing parameters as positional arguments and `HOOK_PARAM_*` env vars), strip un-allowlisted process secrets such as `DATABASE_URL` and `INITIAL_MASTER_KEY`, validate required/allowed parameters strictly, and support `POST /api/hooks/{identifier}/test` dry-run previews without spawning processes.

```gherkin
Given an executable local script inside ALLOWED_SCRIPT_ROOTS accepting a required parameter 'msg'
When an authorized caller invokes POST /api/hooks/{id}/test
Then HTTP 200 returns the dry-run command/argument preview without executing the script
When the caller invokes POST /api/hooks/{id}/execute with msg="; echo PWNED #"
Then execution runs without shell interpretation, delivers the literal string safely, and never exposes DATABASE_URL or INITIAL_MASTER_KEY
When a required parameter is missing or an unknown parameter is passed
Then the server rejects the request with HTTP 400
```

### REQ-008 Per-Hook `auth_mode` Keyless Invocation (`HMAC_ONLY`, `NONE`, Indistinguishable `401`)
`POST /api/hooks/{identifier}/execute`, `POST /api/hooks/{identifier}/test`, and `POST /webhook/{identifier}` shall honor per-hook `auth_mode`: rejecting keyless requests on `CANONICAL_V1`, `API_KEY_ONLY`, and non-existent hooks with an identical `401` envelope, accepting `HMAC_ONLY` requests signed with the hook's `hmac_secret` over raw body on the configured header/prefix, and accepting `NONE` hooks only when `REQUIRE_SIGNED_REQUESTS=false` and zero signature headers are present.

```gherkin
Given hooks configured with CANONICAL_V1, HMAC_ONLY, and NONE auth modes when REQUIRE_SIGNED_REQUESTS=false
When a keyless request invokes a CANONICAL_V1 hook or an unknown hook name
Then both return identical 401 status and error message (anti-enumeration)
When a keyless caller sends a valid HMAC_ONLY raw-body signature header to the HMAC_ONLY hook
Then execution succeeds
When a keyless caller sends a request without auth headers to the NONE hook
Then execution succeeds unless unexpected signature headers are attached (rejected with 401)
```

### REQ-009 Per-Hook RBAC Permissions, R1 Non-Amplification, R2 Conjunction & §4 Oracle Discipline
Scoped permissions (`POST /api/keys/{id}/permissions`, `DELETE /api/keys/{id}/permissions/{hook_id}`) shall enforce non-amplification (R1), require both global `can_manage_keys` and per-hook `can_manage` for resource management including `script_path` updates (R2), allow sideways manage delegation only within bounds (R5), allow unilateral revocation (R6), and hide out-of-scope hooks and keys using identical `404 Not Found` envelopes (§4 oracle discipline).

```gherkin
Given two Daughter keys where only Daughter A holds can_execute on Hook H
When Daughter B attempts GET /api/hooks/{H}, execute, or update on Hook H
Then Daughter B receives 404 Not Found indistinguishable from an unknown hook ID
When a key holds can_manage on Hook H without global can_manage_keys (or vice versa)
Then attempts to modify Hook H's script_path or delegate rights are refused with 403
```

### REQ-010 Privileged Execution (`run_as_user`) Master-Only Boundary
Assigning or changing `run_as_user` on a hook (`POST`/`PUT`/`PATCH /api/hooks`) shall be restricted strictly to the Master key (`403` for non-Master `can_manage_hooks` holders) and validated as a safe POSIX username (rejecting option-like values such as `-i` or invalid characters).

```gherkin
Given a non-Master key holding can_manage_hooks and can_manage_keys
When it attempts to create a hook with run_as_user="nobody"
Then the server refuses with HTTP 403 Forbidden
When Master attempts run_as_user="-invalid"
Then the server rejects with HTTP 400 Bad Request
```

---

## 4. Executions, SSH Infrastructure & Master Observability

### REQ-011 Execution History & Creator-Private / `can_view_execution` Scoping
`GET /api/executions`, `GET /api/executions/{id}`, `DELETE /api/executions/{id}`, and `DELETE /api/executions` (Master purge) shall expose execution records strictly to Master, the triggering creator key, or keys granted `can_view_execution` on that hook, returning `404 Not Found` for out-of-scope execution IDs.

```gherkin
Given Daughter A triggers an execution of Hook H while Daughter B lacks creator ownership and can_view_execution
When Daughter B requests GET /api/executions/{exec_id} or DELETE /api/executions/{exec_id}
Then the server returns 404 Not Found and omits the record from Daughter B's list
```

### REQ-012 SSH Credentials, Targets & Per-Target Scoped Permissions
Master callers shall create, list, inspect, update, and delete SSH credentials (`/api/ssh-credentials*`) and SSH targets (`/api/ssh-targets*`, `/api/ssh-targets/fetch-fingerprint`), grant and revoke per-target permissions (`/api/ssh-targets/{id}/permissions*`), while keeping SSH management routes restricted cleanly for unauthorized keys and hiding secret key material/passphrases from read responses.

```gherkin
Given an authenticated Master caller and a Daughter key without SSH privileges
When Master creates an SSH credential and SSH target, lists them without leaking secret keys, and grants/revokes target permission
Then all operations succeed and read responses omit plaintext secret material
When the Daughter key tries to manage SSH credentials or targets
Then the server rejects the request with HTTP 403 Forbidden
```

### REQ-013 Master Settings Metadata & Filtered Audit Trail
Master callers shall inspect non-secret runtime settings and counters (`GET /api/settings`) and query immutable audit logs (`GET /api/audit-logs` with `action`, `client_ip`, `api_key`, `since`, `until`, `search`, `limit`, `offset`), whereas non-Master callers receive `403 Forbidden`.

```gherkin
Given multiple audited actions recorded in audit_logs
When Master fetches GET /api/settings and GET /api/audit-logs?action=...&limit=10
Then /api/settings omits signing secrets/SIGNING_SECRET_KEY and /api/audit-logs returns matching entries
When a non-Master key calls GET /api/settings or GET /api/audit-logs
Then the server returns HTTP 403 Forbidden
```

---

## 5. Admin WebUI (Breeze Dark Parity)

### REQ-014 WebUI Login, Reverse-Proxy Subpath Signing, Role Tabs & `.identity-pill`
The Admin SPA at `/` shall authenticate with `CANONICAL_V1`, display login validation/auth errors (`#login-error` on empty/missing credentials and `#toast-container .toast.toast-error` on `401`), support `#login-api-base` path overrides for reverse-proxy signing, render `#current-key-tier` using `.identity-pill` (`identity-pill-master` / `identity-pill-parent` / `identity-pill-daughter` + `.identity-pill-dot` + `.identity-pill-name`), and hide Master-only tabs (`#ssh-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`) for Daughter keys.

```gherkin
Given the Admin SPA loaded at / in headless Chromium
When empty-after-trim or invalid credentials submit #login-form
Then #login-error or #toast-container .toast.toast-error displays visibly without uncaught page errors
When a Daughter key logs in vs Master
Then Master-only tabs remain hidden for Daughter and visible for Master
And #current-key-tier renders with class .identity-pill
```

### REQ-015 Breeze Dark Elevated Surfaces, Opacity-Only `fadeIn` & Responsive Layout
`.login-card` and `.modal-card` shall render elevated Breeze Dark `#383e45` surfaces with `#565b63` borders, `@keyframes fadeIn` shall animate opacity only (no `transform`), the dashboard container shall expand cleanly up to `min(2400px, 96vw)`, and desktop (`1440x900`) and mobile (`390x844`) viewports shall show zero console errors and zero horizontal overflow.

```gherkin
Given an authenticated Master session in headless Chromium
When CSS rules and computed styles on .login-card, .modal-card, and .container are inspected across 1440x900 and 390x844
Then elevated cards use rgb(56, 62, 69) and border rgb(86, 91, 99)
And @keyframes fadeIn animates opacity without transform
And document.documentElement.scrollWidth <= window.innerWidth with zero console errors
```

### REQ-016 Hook-Level `stdout_log_mode` Persistence & Redaction Policy
Each hook configuration shall define `stdout_log_mode` (`"full"` | `"redacted"` | `"disabled"`, defaulting to `"full"`, never overridable by any invocation-time API parameter). In `"full"` mode, captured `stdout` is returned to the caller and persisted in `executions.stdout`. In `"redacted"` mode, captured `stdout` is returned to the authorized caller on the HTTP execute response, while `executions.stdout` persists strictly `"[REDACTED]"` and no tracing/log line emits `stdout`. In `"disabled"` mode, both `executions.stdout` and the HTTP response `stdout` are empty (`""`). Modifying `stdout_log_mode` via `PUT`/`PATCH /api/hooks/{id}` shall be treated as dispatch configuration (`guard_dispatch_configuration`). `stderr` remains separately governed and unaffected by `stdout_log_mode`.

```gherkin
Given a hook configured with stdout_log_mode="redacted" emitting a secret token on stdout
When an authorized caller invokes POST /api/hooks/{id}/execute
Then the HTTP response contains the secret token in stdout
And GET /api/executions/{exec_id} and the executions database row store "[REDACTED]" instead of the secret
And no tracing output contains the secret token
When a hook is configured with stdout_log_mode="disabled"
Then both the HTTP response stdout and the stored executions.stdout are ""
When an invocation payload includes an unknown stdout_log_mode override field
Then the server rejects the request with HTTP 400 and never relaxes the hook's configured mode
```
