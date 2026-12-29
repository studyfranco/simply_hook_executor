# Simply Hook Executor - Database Schema & SeaORM Specifications

This document defines the official database schema, SeaORM entity models, relationships, and enumeration types for `simply_hook_executor`.

---

## 📊 Entity Relationship Diagram (Conceptual)

```
+-------------------+       +---------------------------+       +-------------------+
|      api_keys     | 1   M | api_key_hook_permissions  | M   1 |       hooks       |
+-------------------+-------+---------------------------+-------+-------------------+
| id (UUID)         |       | api_key_id (UUID)         |       | id (UUID)         |
| name              |       | hook_id (UUID)            |       | name              |
| plaintext_prefix  |       | can_execute (BOOL)        |       | script_path       |
| key_hash          |       | can_manage (BOOL)         |       | default_timeout_s |
| bound_ips         |       | can_view_execution (BOOL) |       | owner_key_id      |
| max_concurrent    |       +---------------------------+       +-------------------+
| is_master         |                                             | 1
| master_marker     |                                             | M
+-------------------+                                           +-------------------+
  | 1                                                           | hook_parameters   |
  |                                                             +-------------------+
  | M                                                           | id (UUID)         |
+-------------------+                                           | hook_id (UUID)    |
|    executions     | M                                         | param_key         |
+-------------------+-------------------------------------------| default_value     |
| id (UUID)         |                                           | is_required       |
| hook_id (UUID)    |                                           +-------------------+
| api_key_id (UUID) |
| status (ENUM)     |
| exit_code         |
| stdout / stderr   |
+-------------------+
```

*(Diagram predates `ssh_credentials`/`ssh_targets`, added in `m20260928_090000_add_ssh_infrastructure`.
Conceptually: `ssh_credentials` 1—M `ssh_targets` via `credential_id` (`ON DELETE RESTRICT`), and
`ssh_targets` 1—M `hooks` via `hooks.ssh_target_id` — application-enforced rather than a DDL edge, for
the SQLite reason given in the Foreign Key Enforcement section below. See tables 7 and 8.)*

---

## 📁 Database Tables & Fields

### 1. `api_keys`
Stores authentication keys, global scopes, and network restrictions.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the API Key. |
| `name` | String | NOT NULL | Human-readable label (e.g., "Vault Webhook Client"). |
| `plaintext_prefix`| String | NOT NULL | First 8 characters of plaintext key for display/logs. |
| `key_hash` | String | NOT NULL, UNIQUE | Argon2id or SHA-256 hash of the secret key. |
| `key_id` | String | NULLABLE, UNIQUE | Public, non-secret identifier (`shk_<32 hex>`) for display and log correlation. Safe to log. **Not a credential and not an authentication header** — callers identify themselves with `X-API-Key`, which is the only key lookup path. `NULL` only for keys issued before signing secrets existed; rotate such a key to mint a pair. |
| `signing_secret` | Text | NULLABLE | HMAC-SHA256 signing secret — see the storage model below. Returned in plaintext exactly once, in the `POST /api/keys` (or `/rotate`) response. `NULL` alongside a `NULL` `key_id`. |
| `hmac_mode` | String | NOT NULL, DEFAULT `'CANONICAL_V1'` | Signature verification scheme. **`CANONICAL_V1` is the only value the column accepts** — `BODY_ONLY` was retired in `m20260819_141730`, superseded by `hooks.auth_mode = HMAC_ONLY` at the hook level, which serves the same third-party-sender use case keyless. Any row still holding the literal string `BODY_ONLY` from before that migration was rewritten to `CANONICAL_V1` as part of it. See the enumeration section below. **Fixed at creation, immutable thereafter** — absent from `UpdateApiKeyPayload` entirely, so naming it in an update is a `422` from `deny_unknown_fields` rather than a value that reaches this column again. Its only writers are `create_api_key` and `rotate_api_key` (which preserves the existing mode rather than resetting it). A key holding `can_manage_keys = true` MUST have this column `= 'CANONICAL_V1'`, enforced at both creation and update by `guard_canonical_v1_for_key_management`. |
| `canonical_template` | Text | NULLABLE | Override of the `CANONICAL_V1` canonical string **this key's own signatures are verified against**. `NULL` means the service-wide default, `{method}\n{path}\n{timestamp}\n{body}`. Added in `m20260819_141730` as the replacement customization surface for the retired `BODY_ONLY` mode. **Mutable** — unlike `hmac_mode` — but never `NOT NULL` while `can_manage_keys = true`: `guard_canonical_v1_for_key_management` refuses either direction (granting the scope to an already-templated key, or templating an already-scoped one) with `400`. Distinct from `hooks.canonical_template` (per-hook, applies only to invocation routes and only for that specific hook); when both are set for one request, the hook's wins — see `AGENT.MD`'s HMAC Signature Protocol section. |
| `bound_ips` | Text | NULLABLE, DEFAULT `'0.0.0.0/0,::/0'` | Comma-separated CIDR ranges permitted to use this key. Enforced for **every** key including `is_master` (see below); an empty value means "unrestricted". The address compared against it is the TCP peer unless that peer is in `TRUSTED_PROXIES`. |
| `max_concurrent_jobs`| Integer | NOT NULL, DEFAULT `10` | Maximum simultaneous script executions allowed for this key. |
| `is_master` | Boolean | NOT NULL, DEFAULT `false` | Bypasses all **RBAC** checks if `true`. It does **not** bypass the `bound_ips` network check, which is a transport boundary rather than a permission. **Not settable through any API endpoint** — it is absent from every request payload, and at most one row may carry it (see `master_marker` below). Its only writer is the boot-time bootstrap against an empty table. |
| `master_marker` | Integer | **GENERATED**, NULLABLE, UNIQUE (`idx_api_keys_master_marker`) | `1` when `is_master`, `NULL` otherwise — the database-level guarantee that exactly one master exists (`RBAC_MODEL.md` §5). Absent from `api_key::Model` on purpose: SeaORM builds explicit column lists from the entity, so an undeclared column never appears in an `INSERT`, which is required since the engine rejects writes to a generated column. See the note below. |
| `can_manage_keys` | Boolean | NOT NULL, DEFAULT `false` | Global right to manage **other** API keys. Explicitly *not* the right to grant global scopes, to administer a key that is itself `is_master`, or to alter the caller's own hook permissions — all three are master-only, or the scope would be self-amplifying and thus equivalent to `is_master`. |
| `parent_key_id` | UUID / String | NULLABLE, INDEXED (`idx_api_keys_parent_key_id`) | The key that created this one. **Lineage only — never authority** (`RBAC_MODEL.md` R3): it exists for cascading deletion and visibility scoping, and no authorization decision may read it. A daughter of the master is an ordinary daughter. `NULL` for the bootstrap master and for keys predating lineage. |
| `can_manage_hooks` | Boolean | NOT NULL, DEFAULT `false` | Global right to create hooks (creation auto-provisions a full permission row on the new hook and records the creator as its `owner_key_id`). Never confers rights over a hook created by someone else, and never over a hook carrying `run_as_user`. **Nor does it confer the right to edit what it created:** every later edit is governed by `RBAC_MODEL.md` R2, whose global half is `can_manage_keys` — a resource-creation right and a resource-management right are separate powers and neither implies the other (§1). A key that must both define and maintain hooks holds both flags, and both are Master-granted only (R4). |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |
| `updated_at` | DateTime | NOT NULL | Last modification timestamp (UTC). |

> **Removed in `m20260810_090000`: `api_keys.owner_key_id`.** It was added alongside
> `hooks.owner_key_id` on the symmetric assumption that if a hook has an owner, a key might as well.
> It was **write-only** for its whole life — set to the creator at creation, and read by no guard, no
> query, no response, and no page of the dashboard.
>
> The reason is structural rather than an oversight: `RBAC_MODEL.md` §3 scopes ownership to "every
> managed resource and every creator-private entity", and §2's glossary makes the managed resource in
> this service the **Hook**. An API key is neither, so there was never a rule for the column to
> implement — who may administer a key is decided by §4 visibility and R4, which read `parent_key_id`
> and `can_manage_keys`. `simply_ip_vault` has never had the column.
>
> A populated column no rule consults is worse than an absent one: it reads as an authorization input
> to anyone auditing the schema, and invites a future handler to start treating it as one — creating a
> second, unspecified key-to-key relationship beside the `parent_key_id` lineage §6 actually walks.
> `s7_every_required_index_and_constraint_exists` now asserts its **absence**, so re-adding it has to
> argue with a red test first.
>
> **`hooks.owner_key_id` is untouched and remains load-bearing** — it is §3's resource owner and gates
> lifecycle actions. The two columns are easy to confuse and only one of them ever did anything.

#### Master uniqueness (`master_marker`)

`RBAC_MODEL.md` §5 requires that "exactly one Master key exists, enforced by a database constraint
rather than by application logic alone." Two design choices make that portable and unbypassable:

- **A plain unique index on a nullable column, not a partial index.** The natural spelling is
  `CREATE UNIQUE INDEX … ON api_keys (is_master) WHERE is_master`. PostgreSQL and SQLite accept it;
  **MySQL does not** — there is no `WHERE` clause on `CREATE INDEX` — and `Cargo.toml` enables the
  MySQL driver, so a partial index would leave MySQL deployments silently unprotected. SQL's unique
  semantics treat `NULL`s as non-colliding, so a nullable marker under a plain unique index caps
  master rows at one while leaving the number of ordinary keys unbounded.
- **Generated by the engine, not written by the application.** A hand-maintained marker could be
  bypassed by writing `is_master = true` and leaving the marker `NULL` — which is exactly the
  "application logic alone" §5 rules out. Deriving it from `is_master` makes the constraint hold
  against *any* writer: a future handler, a migration, a restored backup, or an operator at a SQL
  prompt.

One dialect split, in `m20230106_090000_master_key_uniqueness`: PostgreSQL generated columns must be
`STORED` (it gained `VIRTUAL` only in 18), while SQLite permits only `VIRTUAL` for a column added
through `ALTER TABLE`. MySQL accepts either and is given `VIRTUAL`. Semantics are identical.

If a database somehow already holds two master rows, creating the index fails and the migration
aborts, taking startup with it. That is deliberate — deciding which master is legitimate is an
operator's judgement. Demote or delete the extra row directly and restart.

#### `signing_secret` storage model

Unlike `key_hash`, this column is **not** a digest, and cannot be: verifying an `X-Signature-256`
header means *recomputing* the HMAC, which requires the original secret bytes. Hashing it would make
signature verification impossible.

It is therefore **encrypted at rest** with XChaCha20-Poly1305 (`src/crypto.rs`):

| Storage mode | Trigger | Column contents |
| :--- | :--- | :--- |
| Sealed | `SIGNING_SECRET_KEY` (or alias `VAULT_ENCRYPTION_KEY`) set to 64 hex chars | `v1.xchacha20poly1305.<nonce_hex>.<ciphertext_hex>` |
| Unencrypted | neither variable set | `v1.plain.<secret_hex>` |

- `SIGNING_SECRET_KEY` wins when both variables are set.
- A **malformed** key aborts startup. It never falls back to plaintext: an operator who set the
  variable believes their secrets are encrypted, and silently writing them in the clear would betray
  that at exactly the wrong moment.
- Running with **no** key is supported (zero-config) but logs a startup warning — database read
  access alone would then be enough to forge signatures for every key.
- The version prefixes make enabling encryption on a live deployment safe: previously-written
  `v1.plain.` rows stay readable, and newly-written secrets are sealed from then on.
- Even the unencrypted mode hex-encodes, so a raw secret is never a substring of the stored column.
- A fresh random nonce is generated per seal, so identical secrets never produce identical
  ciphertexts.

---

### 2. `hooks`
Defines executable script definitions and execution constraints.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the hook. |
| `name` | String | NOT NULL, UNIQUE | Unique hook identifier name (e.g., `nftables_ban`). |
| `description` | Text | NULLABLE | Optional summary of what the hook script does. |
| `script_path` | Text | NOT NULL | Absolute filesystem path to executable (`/usr/local/bin/ban.sh`) or remote command line (`SSH`). |
| `default_timeout_seconds` | Integer | NOT NULL, DEFAULT `30` | Maximum allowed runtime before `SIGKILL`. |
| `run_as_user` | Text | NULLABLE, DEFAULT `NULL` | Target account for privileged execution. `NULL`/empty runs the script directly as the daemon user; a value (e.g. `root`, `postgres`) runs it via `sudo -n -u <user> --`. |
| `is_deleted` | Boolean | NOT NULL, DEFAULT `false` | Soft-delete flag. A `true` row is in the trash: invisible to every ordinary route and unexecutable, but fully intact. |
| `deleted_at` | DateTime | NULLABLE, DEFAULT `NULL` | When the hook was trashed. The clock the 92-day purge measures from. |
| `deleted_by` | Text | NULLABLE, DEFAULT `NULL` | The `api_keys.id` of whoever trashed it, **as text**. |
| `owner_key_id` | UUID / String | NULLABLE, INDEXED (`idx_hooks_owner_key_id`) | The key answerable for this hook: with master, the **only** identity that may delete or rename it (`RBAC_MODEL.md` §3). Deliberately not derivable from `api_key_hook_permissions` — a creator receives an ordinary `can_manage` row there, byte-identical to a delegated one, so "holds `can_manage`" says nothing about authorship. `NULL` for hooks predating ownership, which leaves lifecycle authority with master alone. |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |
| `updated_at` | DateTime | NOT NULL | Last modification timestamp (UTC). |
| `auth_mode` | String | NOT NULL, DEFAULT `'CANONICAL_V1'` | How a request presenting **no** `X-API-Key` may invoke this hook: `CANONICAL_V1`, `API_KEY_ONLY`, `HMAC_ONLY`, or `NONE`. See the enumeration section below. Added in `m20260819_120414`. Irrelevant to a caller presenting a valid, permitted key — that path is authorized by the key alone, exactly as before this column existed. |
| `hmac_secret` | Text | NULLABLE | `HMAC_ONLY`'s signing secret, encrypted at rest through the same mechanism as `api_keys.signing_secret` (verifying an HMAC means recomputing it, so it cannot be hashed). `NULL` for every other `auth_mode`. Never returned by any `GET` — `#[serde(skip_serializing)]` on the entity field is defense in depth; the public `HookDetail` view returns only `hmac_secret_configured: bool`. |
| `signature_header` | Text | NULLABLE | Header an `HMAC_ONLY` sender's signature arrives on. `NULL` means the built-in default, `X-Signature-256`. |
| `signature_prefix` | Text | NULLABLE | Prefix stripped from an `HMAC_ONLY` signature before hex-decoding it. `NULL` means the built-in default, `sha256=`. |
| `canonical_template` | Text | NULLABLE | Override of the `CANONICAL_V1` canonical string, consulted only when a **keyed** `CANONICAL_V1` caller invokes a hook whose own `auth_mode` is `CANONICAL_V1`. `NULL` means the service-wide default, `{method}\n{path}\n{timestamp}\n{body}`. Recognized placeholders: `{method}`, `{path}`, `{timestamp}`, `{body}`; substitution is purely textual. |
| `sample_payload_json` | Text | NULLABLE | An example JSON body for the WebUI's Run Hook launcher modal and Live Command Preview to auto-fill from — purely a UI convenience, never consulted by `executor::build_command_plan` or any execute/test route. Added in `m20260820_090000_add_hook_sample_payload`. Validated at both create and update time by `validate_sample_payload_matches_parameters`: when set (and non-empty), it must parse as JSON, be a top-level object, and name every one of the hook's *currently* declared `hook_parameters.param_key` values as a top-level key — a `400` otherwise. `NULL`/empty is always accepted regardless of declared parameters (the field is optional). |
| `args_template` | Text | NULLABLE | An optional argument-vector template (e.g. `add bad_ip ${target_ip}` or, for a flag-style CLI, `--target ${target_ip} --port $port`). Added in `m20260821_090000_add_hook_args_template`. When set (and non-empty), `executor::build_command_plan` tokenizes it on whitespace at execution time and substitutes each token's `$var`/`${var}` references from the resolved parameter of that name, producing the positional `argv` — literal text (flags, subcommands) passes through untouched. `NULL`/empty (the default, and every hook predating this column) keeps the pre-existing behavior: every resolved parameter appended positionally, in declaration order, with no templating. Never passed through a shell — substitution produces complete `argv` entries, never a re-parsed string. Validated at create/update time by `validate_args_template_matches_parameters`: every `$var`/`${var}` referenced must name a currently-declared parameter, the same allowlist discipline `sample_payload_json` applies in the other direction. At request time, a referenced parameter with no resolved value (not supplied, no default) or a resolved value containing a forbidden character (`\|`, `;`, `&`, newline, `$(`) blocks the request — reported as `blocking_reason` on a dry run, a `400` on a real execution. Treated as dispatch configuration alongside `script_path`/`run_as_user` (`api::guards::guard_dispatch_configuration`) even though it postdates `RBAC_MODEL.md`'s Terminology section and isn't named there — the more conservative reading, not a narrower one. |
| `execution_type` | String | NOT NULL, DEFAULT `'LOCAL'` | Where this hook's script runs: `LOCAL` or `SSH`. Added in `m20260928_090000_add_ssh_infrastructure`. `LOCAL` (the default, and every hook predating this column) is the pre-existing behavior in full — `executor::run_process` on this host, `script_path` validated as an absolute, root-confined local path. `SSH` dispatches to `ssh_target_id` instead, via `crate::ssh::run_remote_process`; `script_path` is then validated only loosely (`executor::validate_remote_command`) as a remote command line, since this daemon has no filesystem to check it against. Treated as dispatch configuration alongside `script_path`/`run_as_user`/`args_template` (`api::guards::guard_dispatch_configuration`) — it decides *where* the process runs exactly as directly as those decide *what* it receives. |
| `ssh_target_id` | UUID / String | NULLABLE, INDEXED (`idx-hooks-ssh_target_id`) | The `ssh_targets` row this hook dispatches to when `execution_type = SSH`; `NULL` for `LOCAL`. Enforced at the application layer, not by a DDL foreign key — see the Foreign Key Enforcement section below for why `hooks` specifically cannot carry one here. `api::hooks::validate_ssh_dispatch` (via `api::support`) is the sole writer-side enforcement: `NOT NULL` and existing exactly when `execution_type = SSH`; switching a hook back to `LOCAL` always clears this column, even if a value is sent in the same request. `api::ssh::delete_ssh_target` refuses to delete a target this column still references. |
| `stdout_log_mode` | Text | NOT NULL, DEFAULT `'full'` | Hook-level `stdout` persistence/redaction policy (`'full'`, `'redacted'`, or `'disabled'`). Added in `m20261229_000000_add_hook_stdout_log_mode` as plain `TEXT` (no native DB enum) for SQLite/PostgreSQL/MySQL parity. `'full'` persists and returns captured `stdout`. `'redacted'` returns captured `stdout` to the authorized caller on the HTTP execute response, persists strictly `'[REDACTED]'` in `executions.stdout`, and never emits `stdout` in tracing logs. `'disabled'` persists and returns `''`. Never overridable by an invocation-time API parameter; modifying this column on an existing hook requires `guard_dispatch_configuration`. `executions.stderr` remains separate and unaffected. |

#### `auth_mode` is orthogonal to `api_keys.hmac_mode` and `api_keys.canonical_template`

Two different questions, deliberately kept on two different tables. `api_keys.hmac_mode`
(`CANONICAL_V1` — the only value; see the enumeration section below) governs how a **specific
credential's own** signature verifies, and is unchanged by this column. `hooks.auth_mode` governs
what a request targeting **this endpoint** may present when it has **no credential at all** — a
question a key cannot answer about itself, since `NONE`/`HMAC_ONLY` describe the *absence* of a key.
A caller presenting a valid `X-API-Key` is always authorized by the key (per its own `hmac_mode` and
the service's `REQUIRE_SIGNED_REQUESTS` setting, per `AGENT.MD`'s HMAC Signature Protocol section)
regardless of the target hook's `auth_mode`; the column exists purely to widen what a *keyless*
caller may do, never to narrow what a keyed one may. `api_keys.canonical_template` is a third,
narrower axis again — a per-key override of the signed material's *shape*, not of whether a key is
required — and this hook-level `canonical_template` takes precedence over it when a keyed caller
signs a `CANONICAL_V1` hook that sets its own.

#### Soft delete

`DELETE /api/hooks/{id}` marks the row rather than dropping it. The reason is the cascade: `hooks` is
the parent of `hook_parameters`, `api_key_hook_permissions`, **and `executions`**, all
`ON DELETE CASCADE`. Dropping one row therefore destroyed the complete audit record of everything
that hook had ever run, irreversibly, from a single mistyped identifier.

| Operation | Effect |
| :--- | :--- |
| `DELETE /api/hooks/{id}` | `is_deleted = true`, `deleted_at = now()`, `deleted_by = caller` — nothing cascades |
| `GET /api/hooks`, `GET /api/hooks/{id}`, execute, `/test`, `/webhook/{id}`, parameter routes | behave as though the row does not exist (`404`) |
| `GET /api/hooks?include_deleted=true`, `GET /api/hooks/{id}?include_deleted=true` | the trash view — **master only** |
| `POST /api/hooks/{id}/restore` | clears all three columns — **master only** |
| `DELETE /api/hooks/{id}?hard=true` | drops the row, cascading everything — **master only** |
| `POST /api/system/purge-hooks` | drops trash older than 92 days — **master only** |

Three details are deliberate:

- **`deleted_by` is text, not a foreign key.** Attribution has to outlive the acting key; a real FK
  would either cascade the attribution away with that key or block it from ever being deleted. This
  matches how `audit_logs` already denormalizes `api_key_name` and `api_key_prefix`.
- **`hooks.name` stays unique across live *and* trashed rows.** Scoping uniqueness to live rows needs
  a partial unique index, whose syntax is backend-specific and therefore forbidden by `AGENT.MD`. A
  trashed hook consequently still holds its name; creating a replacement returns `409` with a message
  naming the trashed holder and how to free it.
- **A soft-deleted hook keeps its execution history visible** in `GET /api/executions`. Preserving
  that history is the entire point of the feature, so hiding it along with the hook would defeat it.

---

### 3. `hook_parameters`
Specifies parameters accepted or required by a hook.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the parameter rule. |
| `hook_id` | UUID / String | NOT NULL, FOREIGN KEY (`hooks.id` ON DELETE CASCADE) | Target hook. |
| `param_key` | String | NOT NULL | Variable name (e.g., `target_address`, `group_name`). |
| `description` | Text | NULLABLE | Description of the parameter. |
| `default_value` | Text | NULLABLE | Default value used if parameter is omitted in request. |
| `is_required` | Boolean | NOT NULL, DEFAULT `true` | If `true` and no default exists, request fails if omitted. |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |

---

### 4. `api_key_hook_permissions`
Junction table managing M:N permissions between API Keys and Hooks.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the permission entry. |
| `api_key_id` | UUID / String | NOT NULL, FOREIGN KEY (`api_keys.id` ON DELETE CASCADE) | Target API key. |
| `hook_id` | UUID / String | NOT NULL, FOREIGN KEY (`hooks.id` ON DELETE CASCADE) | Target hook. |
| `can_execute` | Boolean | NOT NULL, DEFAULT `true` | Permission to invoke `POST /api/hooks/:id/execute`, `POST /api/hooks/:id/test`, and `POST /webhook/:id`. |
| `can_manage` | Boolean | NOT NULL, DEFAULT `false` | **Half** of the permission to edit this hook's configuration, its parameters, and its execution records. Never sufficient alone: `RBAC_MODEL.md` **R2** makes management a conjunction of this row and the *global* `api_keys.can_manage_keys`, because §1's Tiers matrix says a Daughter key (one without that flag) may never manage resources. On its own this row grants read visibility (below) and nothing more; it is a necessary condition, not a grant. **Ownership** (`hooks.owner_key_id`) is a route around the conjunction for general content — description, timeout, parameters — and for lifecycle (§3), with no permission row required at all. Ownership does **not** reach `script_path` or `run_as_user`: editing this service's **dispatch configuration** requires the R2 conjunction in full regardless of ownership (SHE-1, `AGENT.MD`'s permission matrix), since ownership surviving a revoked `can_manage_hooks` would otherwise leave a former creator able to repoint, and then run, every hook it had already made. |
| `can_view_execution` | Boolean | NOT NULL, DEFAULT `false` | Permission to read this hook's **execution records** — the runs, their output streams, exit codes, and the parameters each was called with. Deliberately a third verb rather than a facet of the other two. `RBAC_MODEL.md` names the Execution record a *creator-private entity*, so history is **not** covered by the shared-resource visibility rule: a key sees its own runs and every run of a hook it owns without this flag, and needs it only to read runs that are neither. Folding it into `can_execute` would hand every caller entitled to run a hook the output of everyone else's runs; folding it into `can_manage` would put read-only audit access behind R2's conjunction, so an auditor could be granted logs only by first being made a Parent with editing rights. **Read-only in every direction**: it never confers running, editing, or deleting a record. Not indexed — it is never searched on, only read from a row already fetched by the `(api_key_id, hook_id)` unique index. |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |

*Unique Index:* `(api_key_id, hook_id)`

#### Derived read access (there is no `can_read` column)

This table stores exactly **two** flags. Read access is *derived* rather than stored:

> A key may read a hook's details, its parameter contract, and its execution history if it is
> `is_master`, **or** holds `can_execute = true`, **or** holds `can_manage = true` on that hook.

A key with no mapping for a hook can read nothing about it — `GET /api/hooks/{id}` returns `404`,
byte-identical to the answer for a hook id that was never issued (`RBAC_MODEL.md` §4 oracle
discipline; a `403` here would confirm the hook exists), and `GET /api/hooks` / `GET /api/executions`
simply omit it rather than erroring.

Deriving read access this way keeps the two natural roles coherent with two columns: an executor can
inspect what it runs, and a manager can inspect what it configures. A stored `can_read` flag would
only add expressiveness for a "may read but may neither run nor edit" auditor role, which nothing
currently requires; introducing it would be a schema change, not an implementation detail.

---

### 5. `executions`
Stores complete execution history, output logs, and performance metrics.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the execution job. |
| `hook_id` | UUID / String | NOT NULL, FOREIGN KEY (`hooks.id` ON DELETE CASCADE) | Executed hook. |
| `api_key_id` | UUID / String | NULLABLE, FOREIGN KEY (`api_keys.id` ON DELETE SET NULL) | Key that requested execution. `NULL` for two distinct reasons: the acting key was since deleted (the FK's `ON DELETE SET NULL`), or the invocation was **keyless** — authorized by the target hook's `auth_mode` (`HMAC_ONLY`/`NONE`) rather than by any key. `audit_logs.api_key_name`/`api_key_prefix` disambiguate the two: a deleted key keeps its real, point-in-time name; a keyless invocation carries `create_audit_log_anonymous`'s fixed sentinel. |
| `status` | Enum (`ExecutionStatus`) | NOT NULL | Outcome: `SUCCESS`, `FAILED`, `TIMEOUT`. |
| `exit_code` | Integer | NULLABLE | Sub-process exit code (e.g., `0`, `1`, `137`). |
| `stdout` | Text | NOT NULL, DEFAULT `''` | Captured standard output. |
| `stderr` | Text | NOT NULL, DEFAULT `''` | Captured standard error output. |
| `parameters_json`| Text | NOT NULL | JSON string of resolved parameters passed to execution. |
| `duration_ms` | Integer | NOT NULL | Total execution time in milliseconds. |
| `timestamp` | DateTime | NOT NULL | Execution start timestamp (UTC). |
| `caller_ip` | String | NOT NULL, DEFAULT `''` | Resolved client IP of whoever triggered the execution — same trust-aware resolution as `audit_logs.client_ip` (`config::resolve_client_ip`: `X-Forwarded-For`/`X-Real-IP` are consulted only when the direct TCP peer is itself a configured trusted proxy; the raw peer address otherwise). Added by migration `m20260824_090000_add_execution_caller_ip`; the empty-string default exists only to satisfy `NOT NULL` on rows that predate it and never captured one. |

---

### 6. `audit_logs`
System-wide audit trail for configuration changes.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique log entry ID. |
| `api_key_id` | UUID / String | NULLABLE | ID of acting key. |
| `api_key_name` | String | NOT NULL | Denormalized key name for log stability. |
| `api_key_prefix` | String | NOT NULL | Denormalized key prefix. |
| `client_ip` | String | NOT NULL | IP address of caller. |
| `action` | String | NOT NULL | Action name (e.g. `HOOK_CREATE`, `KEY_ROTATE`). |
| `target_resource`| String | NULLABLE | The affected entity's **human-readable name**, never a bare UUID — see the convention below. `NULL` for bulk operations with no single target. |
| `details` | Text | NULLABLE | Additional context, including any identifiers. |
| `timestamp` | DateTime | NOT NULL | Event timestamp (UTC). |

> **The three attribution columns are `NOT NULL`, and that is load-bearing.** `api_key_id` is
> `ON DELETE SET NULL`, so the foreign key is deliberately allowed to go. `api_key_name`,
> `api_key_prefix` and `client_ip` are a **point-in-time snapshot** and must not: a nullable snapshot
> permits a row that has lost both the key reference *and* the copy, which is an audit entry
> attributable to nobody. Because they cannot be null, "who did this, and from where" is answerable
> for every row in the table, forever — including rows written by keys that were deleted years ago.
>
> `simply_ip_vault` declares the same three columns `NOT NULL` too — it started nullable and was
> tightened via its own `m20260811_000010_audit_attribution_not_null`, with the same reasoning. Both
> services in the gold-standard pair now enforce this identically; see
> `SECURITY_COMPARISON_REPORT.md` for current ecosystem-wide parity, and `AGENT.MD` §9 for the
> migration-standards rule this constraint is an instance of.

> **`target_resource` carries a name, not an identifier.** It is what makes
> `GET /api/audit-logs?action=…` legible to an operator and worth filtering on; a UUID there is
> unreadable and duplicates what `details` already says. Two shapes are permitted:
>
> | Situation | Value | Example |
> | :--- | :--- | :--- |
> | A single named entity | the name | `"nftables_ban"` |
> | A bulk operation with no single target | `NULL` | retention sweeps, `HOOK_PURGE` |
>
> An entity with no name of its own — an execution record — takes the name of the entity it hangs
> from, and puts its own id in `details`. `EXECUTION_DELETE` was the one call site that wrote a bare
> UUID here; it now writes the parent hook's name and moves the record id into `details`. Identifiers
> in `details` are formatted with `api::support::format_reference`, which pairs a name with a
> truncated id (`'nftables_ban' (65cf11ce...)`).

---

### 7. `ssh_credentials`
Reusable SSH authentication material — a private key or a password — referenced by one or more
`ssh_targets` rows. Added in `m20260928_090000_add_ssh_infrastructure`.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the credential. |
| `name` | String | NOT NULL, UNIQUE | Human-readable label (e.g. `deploy-key-prod`). |
| `auth_type` | String | NOT NULL | `KEY` or `PASSWORD` — see the enumeration section below. Decides which of the three secret columns is populated. |
| `encrypted_private_key` | Text | NULLABLE | The private key (PEM or OpenSSH format), sealed at rest with `crate::crypto::SecretCipher` — the same XChaCha20-Poly1305 mechanism protecting `api_keys.signing_secret`/`hooks.hmac_secret`, not a second scheme. Populated only when `auth_type = KEY`. Decrypted strictly in-memory, immediately before an SSH connection attempt, by `crate::ssh::SshConnectionSpec::from_target_and_credential`. **Never returned by any `GET`** — `api::ssh::SshCredentialView` reports only `has_private_key: bool`. |
| `encrypted_passphrase` | Text | NULLABLE | The private key's passphrase, sealed the same way. `NULL` both for an unencrypted key and when `auth_type = PASSWORD`. Never returned; see above. |
| `encrypted_password` | Text | NULLABLE | The login password, sealed the same way. Populated only when `auth_type = PASSWORD`. Never returned; see above. |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |
| `updated_at` | DateTime | NOT NULL | Last modification timestamp (UTC). |

Management (`POST`/`PUT`/`DELETE /api/ssh-credentials`) is **master-only in full** — `RBAC_MODEL.md`
has no scope for "manage remote execution infrastructure", and a credential is secret material
capable of authenticating against hosts entirely outside this service, which is a materially
different decision from any existing granular verb. See `api::ssh`'s module doc comment for the full
reasoning, and `AGENT_NOTES.MD` for the design-decision log entry.

---

### 8. `ssh_targets`
A named, reusable remote SSH endpoint a hook may dispatch execution to. Added in
`m20260928_090000_add_ssh_infrastructure`.

| Field | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | UUID / String | PRIMARY KEY | Unique identifier for the target. |
| `name` | String | NOT NULL, UNIQUE | Human-readable label (e.g. `prod-web-01`). |
| `host` | Text | NOT NULL | Hostname or IP address. |
| `port` | Integer | NOT NULL, DEFAULT `22` | TCP port. |
| `username` | Text | NOT NULL | The remote account authenticated as. |
| `credential_id` | UUID / String | NOT NULL, FOREIGN KEY (`ssh_credentials.id` ON DELETE RESTRICT), INDEXED (`idx-ssh_targets-credential_id`) | The credential this target authenticates with. Deleting a still-referenced credential is refused — `api::ssh::delete_ssh_credential` checks first and names the blocking target(s); the DDL constraint is the backstop if that check is ever bypassed. |
| `host_key_fingerprint` | Text | NULLABLE | The pinned host key fingerprint, `SHA256:<base64>` — exactly as `ssh-keygen -lf` (and `POST /api/ssh-targets/fetch-fingerprint`) render it. `NULL` until an operator fetches and confirms one. **`crate::ssh::SshConnectionSpec::from_target_and_credential` refuses to build a connection spec at all while this is `NULL`** — there is no trust-on-first-use fallback at execution time, since that would make a hook's very first real run the one connection nobody actually verified. |
| `created_at` | DateTime | NOT NULL | Creation timestamp (UTC). |
| `updated_at` | DateTime | NOT NULL | Last modification timestamp (UTC). |

Mutations (`POST`/`PUT`/`DELETE`, `.../test-connection`, `.../fetch-fingerprint`) are **master-only**.
Reads (`GET /api/ssh-targets`, `GET /api/ssh-targets/{id}`) are also open to `can_manage_hooks`, so the
hook create/edit UI's target dropdown works for any key entitled to configure hooks — a target carries
no secret of its own, so this does not widen access to anything `guard_dispatch_configuration` doesn't
already gate on the write side.

---

## 🔠 Enumeration Types

### `ExecutionStatus`
- `SUCCESS`: Process completed with exit code `0`.
- `FAILED`: Process completed with non-zero exit code or failed to launch.
- `TIMEOUT`: Process exceeded maximum runtime and was terminated.

### `HookExecutionType` (`hooks.execution_type`)

Stored as a plain string, selected **per hook**.

| Value | Meaning |
| :--- | :--- |
| `LOCAL` *(default, and every hook predating this column)* | `script_path` runs on this host, via `executor::run_process` — shell-free by construction. |
| `SSH` | `script_path` runs on the remote host named by `ssh_target_id` (required, and validated to exist, exactly when this variant is selected), via `crate::ssh::run_remote_process`. Unlike local execution, the remote command necessarily passes through the target's login shell — SSH's `exec` channel has no shell-free primitive — so every token (`script_path`, every argument, every injected `HOOK_PARAM_*` assignment) is unconditionally POSIX-single-quoted before being joined into one command string. See `crate::ssh`'s module doc comment for the full rationale, including why environment passthrough goes through `env <KEY=VALUE...>` rather than SSH's `SetEnv` request (routinely refused by real-world `sshd` configs). |

### `SshAuthType` (`ssh_credentials.auth_type`)

Stored as a plain string, selected **per credential**.

| Value | Meaning |
| :--- | :--- |
| `KEY` | Authenticate with `encrypted_private_key`, optionally protected by `encrypted_passphrase`. |
| `PASSWORD` | Authenticate with `encrypted_password`. |

### `HmacMode`

Stored as a plain string (portable across SQLite/PostgreSQL/MySQL), selected **per API key**.

| Value | Signed material | Accepted headers | `X-Timestamp` | Replay protection |
| :--- | :--- | :--- | :--- | :--- |
| `CANONICAL_V1` *(default, and only)* | `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nRAW_BODY`, or `api_keys.canonical_template` when set | `X-Signature-256` | **required** | **yes** — 300s window, and the timestamp is inside the signed material so it cannot be re-dated |

**`BODY_ONLY` was retired in `m20260819_141730`.** It signed the raw body alone, accepted either
`X-Signature-256` or `X-Hub-Signature-256`, needed no timestamp, and carried no replay protection —
existing solely for third-party senders (GitHub, Forgejo, GitLab) whose format cannot be changed.
`hooks.auth_mode = HMAC_ONLY` (below) now serves that exact use case at the hook level, keyless,
which is the shape that kind of sender actually has; the key-level mode had no remaining use case it
didn't share, and removing it collapsed key-level signing onto one well-understood scheme.
`X-Hub-Signature-256` is no longer read at the key level at all, under any circumstance.

- The column defaults to `CANONICAL_V1`, including for rows backfilled by the migration that adds
  it: an upgrade must never silently strip replay protection from an existing key. Any row still
  holding the literal `BODY_ONLY` string from before the consolidation migration was rewritten to
  `CANONICAL_V1` as part of it, rather than left to fail to parse.
- **Immutable after creation.** `UpdateApiKeyPayload` does not carry the field at all — not
  accepted-and-ignored, *absent* — so naming it in an update is a `422` from `deny_unknown_fields`
  before any handler runs, for every caller including the master.
- A key holding `can_manage_keys = true` **must** be `CANONICAL_V1` (trivially true now — see
  `canonical_template` immediately below for the customization axis that actually needs locking) and
  must leave `canonical_template` unset, enforced at both creation and update by
  `guard_canonical_v1_for_key_management` — the scope that can administer every other credential
  must sign over the one canonical string this codebase's verification has actually been reviewed
  against, not one of its own choosing.

**`canonical_template`** is the customization surface `BODY_ONLY`'s removal left in its place: any
non-`can_manage_keys` key may set its own override of the four-placeholder canonical string
(`{method}`, `{path}`, `{timestamp}`, `{body}`), applied to every request that key signs. Unlike
`hmac_mode`, this field **is** mutable — send `""` to reset it to the service-wide default.

### `AuthMode` (`hooks.auth_mode`)

Stored as a plain string, selected **per hook** — see `SCHEMA.MD`'s `hooks` table above for the
column and `AGENT.MD`'s HMAC Signature Protocol section for the full authorization rationale.
Governs only what a **keyless** caller of that hook may do; a caller presenting a valid, permitted
`X-API-Key` is authorized by the key alone, per its own `HmacMode` above, regardless of this column.

| Value | Keyless caller | Notes |
| :--- | :--- | :--- |
| `CANONICAL_V1` *(default)* | refused (`401`, identical to a missing key everywhere else) | A keyed caller's signature is verified against, in order: this hook's own `canonical_template` if it sets one, else the calling key's own `api_keys.canonical_template` if *it* sets one, else the service-wide default |
| `API_KEY_ONLY` | refused, identically to `CANONICAL_V1` | Records operator intent — "a bearer key alone suffices for this integration" — without changing verification, which is entirely the presenting key's own `HmacMode` |
| `HMAC_ONLY` | accepted with a valid signature over the raw body, verified against `hooks.hmac_secret` (never a key's) on `signature_header`/`signature_prefix` (or their defaults) | **No anti-replay protection** — no timestamp is involved. The GitHub/Forgejo/GitLab third-party webhook shape |
| `NONE` | accepted outright — **no authentication at all** | **Only** when the deployment's `REQUIRE_SIGNED_REQUESTS` is `false`. A deployment that opted into mandatory signing everywhere else must not have one hook silently exempted |

`CANONICAL_V1` and `API_KEY_ONLY` refuse a keyless caller **identically** — same status, same
body — so an unauthenticated prober cannot tell "this hook requires a key" apart from "no such hook
exists" apart from "this hook is `NONE` but currently blocked by `REQUIRE_SIGNED_REQUESTS`". All
three collapse to the one `401` every other missing-key request already produces
(`middleware::invocation_auth_middleware`'s `missing_credentials_error`), preserving the oracle
discipline `RBAC_MODEL.md` §4 requires for authenticated callers on the one surface that now accepts
none at all.

---

## 🔗 SeaORM Entity Relations

- **`ApiKey` -> `ApiKeyHookPermission`**: HasMany (`api_key_id`)
- **`Hook` -> `ApiKeyHookPermission`**: HasMany (`hook_id`)
- **`Hook` -> `HookParameter`**: HasMany (`hook_id`)
- **`Hook` -> `Execution`**: HasMany (`hook_id`)
- **`ApiKey` -> `Execution`**: HasMany (`api_key_id`)
- **`SshCredential` -> `SshTarget`**: HasMany (`credential_id`)
- **`SshTarget` -> `Hook`**: HasMany (`ssh_target_id`)

---

## 🔐 Foreign Key Enforcement

The schema declares **seven** foreign keys. They are not decoration: they are the backstop that holds
when the application layer is bypassed — by a future handler, an operator at a SQL prompt, or a bug.

| Child | Column | Parent | On delete |
| :--- | :--- | :--- | :--- |
| `hook_parameters` | `hook_id` | `hooks.id` | `CASCADE` |
| `api_key_hook_permissions` | `hook_id` | `hooks.id` | `CASCADE` |
| `api_key_hook_permissions` | `api_key_id` | `api_keys.id` | `CASCADE` |
| `executions` | `hook_id` | `hooks.id` | `CASCADE` |
| `executions` | `api_key_id` | `api_keys.id` | **`SET NULL`** |
| `audit_logs` | `api_key_id` | `api_keys.id` | **`SET NULL`** |
| `ssh_targets` | `credential_id` | `ssh_credentials.id` | **`RESTRICT`** |

### The `CASCADE` / `SET NULL` asymmetry is deliberate

A grant is meaningless once its holder is gone, so it goes. An execution record and an audit entry
are **evidence**: deleting the key that wrote them must not erase what was done, or deleting your own
key would become a way to erase your own trail. `audit_logs` additionally denormalizes
`api_key_name` and `api_key_prefix` at write time, and those are *never* nulled — they are a
point-in-time snapshot rather than a live join, and they are what keeps the trail legible after the
FK is cleared.

### On SQLite specifically

SQLite is the one supported engine where **declaring** a foreign key and **enforcing** it are
separate decisions. With `PRAGMA foreign_keys=OFF` the constraints parse, the schema reports them,
and the engine ignores them in silence — a database in that state accumulates orphans with no error
anywhere.

This service sets `PRAGMA foreign_keys=ON` explicitly, both through `SqliteConnectOptions` in
`db::connect` (so a recycled connection inherits it) and as a statement in
`db::apply_sqlite_pragmas`. See `AGENT.MD` §3b.

> **Correction.** An earlier audit recorded these six constraints as *inert* here, because nothing in
> `src/db.rs` set the pragma. **That was wrong.** SQLx enables foreign keys on every SQLite
> connection it opens, so they have always been enforced — `PRAGMA foreign_keys` reads back `1` on a
> bare `Database::connect`, and an orphan insert is refused with `(code: 787) FOREIGN KEY constraint
> failed`. Declaring it explicitly is hardening against a dependency default changing silently, not a
> repair, and **no orphan-cleanup migration was needed or added**: there were no orphans to clean.
>
> An operator wanting to confirm this on an existing database can run `PRAGMA foreign_key_check;`,
> which returns one row per violating row and nothing at all for a clean database.

`tests/referential_integrity.rs` pins the *behaviour* rather than the pragma — `PRAGMA foreign_keys`
returning `1` says a switch is set, not that the engine acts on it. Those tests were
mutation-verified: five of the six go red with `foreign_keys=OFF`.

### Three columns deliberately carry no foreign key

`api_keys.parent_key_id` and `hooks.owner_key_id` reference `api_keys.id` and are **intentionally
unconstrained**, as documented in `m20230107_090000_key_lineage_and_resource_ownership`:

- `ON DELETE CASCADE` would delete a hook when its owner key is deleted — exactly what
  `RBAC_MODEL.md` §6 forbids.
- `ON DELETE SET NULL` would silently orphan the resource at the moment of deletion, which is the
  outcome §6's pre-flight inventory exists to make impossible by **refusing** instead.

So the guarantee for those two is application-level by design. `RBAC_MODEL.md` §6's inventory is what
must prevent a dangling reference; the schema deliberately declines to. A future migration that
"fixes the missing constraint" would break §6 —
`key_lineage_and_ownership_columns_are_unconstrained_by_design` exists to say so before it lands.

`hooks.ssh_target_id` (references `ssh_targets.id`) is unconstrained for a **different**, purely
mechanical reason: `hooks` already existed before `m20260928_090000_add_ssh_infrastructure`, and
SQLite's `ALTER TABLE` cannot add a foreign key to an existing table at all — confirmed empirically
when the naive `add_column` + `add_foreign_key` two-step this migration attempted first panicked with
`"Sqlite does not support modification of foreign key constraints to existing tables"` in
`sea-query`'s SQLite backend. `ssh_targets.credential_id` above hit no such limit because `ssh_targets`
is a table this same migration *creates*, so its foreign key is declared inline on `Table::create()`,
which every backend accepts. The desired *policy* is identical either way — a still-referenced row
must refuse to delete rather than cascade or orphan — `hooks.ssh_target_id` just has to get there
through `api::ssh::delete_ssh_target`'s application-level check instead of DDL.