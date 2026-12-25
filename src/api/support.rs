//! Shared plumbing every handler module leans on.
//!
//! This module exists because the coupling audit in `AGENT_NOTES.MD` found a specific shape: a
//! handful of helpers are used by *three to five* of the handler domains each — writing an audit
//! row, resolving a hook by id-or-name, loading a parameter contract, formatting a reference for a
//! log line. They are not authorization logic, so putting them in [`super::guards`] would make that
//! module mean "guards, plus everything else that happened to be shared" — the monolith problem
//! again, one level down.
//!
//! Nothing here makes an authorization decision. If a function in this file starts deciding who may
//! do something, it belongs in [`super::guards`] instead.
//!
//! The strict JSON extractors used to live here and now sit in [`crate::extract`]. They were the
//! one thing in this file that decided something — whether a request is well-formed enough to reach
//! a handler at all — and `deny_unknown_fields`, which they enforce, is a `RBAC_MODEL.md` §5
//! control rather than plumbing. See that module's header for the full reasoning.

use ipnet::IpNet;
use rand::RngExt;
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, SqlErr, TryGetableMany,
    sea_query::{Expr, IntoCondition},
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::SecretCipher;
use crate::entities::{
    api_key, api_key::HmacMode, audit_log, hook, hook::HookExecutionType, hook_parameter,
    prelude::*, ssh_target,
};
use crate::error::AppError;

use super::{MAX_CONCURRENT_JOBS, MAX_TIMEOUT_SECONDS};

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

/// Generates a random 32-byte hex key for API authentication.
#[must_use]
pub fn generate_random_key() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// Hashes an API key using SHA-256 for secure storage.
#[must_use]
pub fn hash_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generates a public key identifier (`shk_<32 hex>`).
///
/// Non-secret by design: it is shown in the dashboard and appears in logs, so it only needs to be
/// unique — it never authenticates anything. Callers identify themselves with `X-API-Key` alone.
#[must_use]
pub fn generate_key_id() -> String {
    let bytes: [u8; 16] = rand::rng().random();
    format!("shk_{}", hex::encode(bytes))
}

/// Fetches a single column value matching `filter`.
pub(crate) async fn select_col<E, T>(
    db: &sea_orm::DatabaseConnection,
    col: E::Column,
    filter: impl IntoCondition,
) -> Result<Option<T>, AppError>
where
    E: EntityTrait,
    T: TryGetableMany,
{
    Ok(E::find()
        .select_only()
        .column(col)
        .filter(filter)
        .into_tuple::<T>()
        .one(db)
        .await?)
}

/// Fetches all values of one column matching `filter`.
pub(crate) async fn select_cols<E, T>(
    db: &sea_orm::DatabaseConnection,
    col: E::Column,
    filter: impl IntoCondition,
) -> Result<Vec<T>, AppError>
where
    E: EntityTrait,
    T: TryGetableMany,
{
    Ok(E::find()
        .select_only()
        .column(col)
        .filter(filter)
        .into_tuple::<T>()
        .all(db)
        .await?)
}

/// Batch-loads a `(Uuid, String)` lookup map for any entity matching the supplied `ids`.
pub(crate) async fn load_id_name_map<E>(
    db: &sea_orm::DatabaseConnection,
    id_col: E::Column,
    name_col: E::Column,
    ids: impl IntoIterator<Item = Uuid>,
) -> Result<std::collections::HashMap<Uuid, String>, AppError>
where
    E: EntityTrait,
    E::Column: ColumnTrait,
{
    let ids: std::collections::HashSet<Uuid> = ids.into_iter().collect();
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    Ok(E::find()
        .select_only()
        .columns([id_col, name_col])
        .filter(id_col.is_in(ids))
        .into_tuple::<(Uuid, String)>()
        .all(db)
        .await?
        .into_iter()
        .collect())
}

/// Soft-deletes every hook matching `filter`, attributing the deletion to `caller_id`.
pub(crate) async fn soft_delete_hooks_where<C>(
    db: &C,
    caller_id: Uuid,
    now: time::PrimitiveDateTime,
    filter: impl IntoCondition,
) -> Result<u64, AppError>
where
    C: sea_orm::ConnectionTrait,
{
    Ok(Hook::update_many()
        .col_expr(hook::Column::IsDeleted, Expr::value(true))
        .col_expr(hook::Column::DeletedAt, Expr::value(Some(now)))
        // Stored as text so the attribution outlives the acting key.
        .col_expr(
            hook::Column::DeletedBy,
            Expr::value(Some(caller_id.to_string())),
        )
        .col_expr(hook::Column::UpdatedAt, Expr::value(now))
        .filter(filter)
        .exec(db)
        .await?
        .rows_affected)
}

/// Seals `plaintext` for at-rest storage, mapping any cipher failure to [`AppError::Internal`].
pub(crate) fn seal_secret(
    cipher: &SecretCipher,
    plaintext: &str,
    context: &str,
) -> Result<String, AppError> {
    cipher.seal(plaintext).map_err(|e| {
        tracing::error!("Failed to seal {context}: {e}");
        AppError::Internal
    })
}

/// Maps a database write error's unique-constraint violation to [`AppError::Conflict`].
pub(crate) fn map_unique_conflict<T>(
    result: Result<T, sea_orm::DbErr>,
    conflict_message: impl FnOnce() -> String,
) -> Result<T, AppError> {
    match result {
        Ok(value) => Ok(value),
        Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
            Err(AppError::Conflict(conflict_message()))
        }
        Err(err) => Err(err.into()),
    }
}

/// Trims `raw` and returns it as an owned `String`, or [`AppError::InvalidInput`] if empty.
pub(crate) fn require_non_empty(raw: &str, message: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(message.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Collapses an empty string to `None`.
pub(crate) fn non_empty(raw: String) -> Option<String> {
    if raw.is_empty() { None } else { Some(raw) }
}

/// Resolves an optional patch string (`Some("")` clears to `None`, `Some(s)` overrides, `None` keeps `existing`).
pub(crate) fn effective_optional_str<'a>(
    payload: Option<&'a str>,
    existing: Option<&'a str>,
) -> Option<&'a str> {
    match payload {
        Some(s) if !s.is_empty() => Some(s),
        Some(_) => None,
        None => existing,
    }
}

/// Mints and seals a fresh `(key_id, signing_secret)` pair, returning the plaintext secret.
///
/// The plaintext is handed back exactly once so the caller can put it in the HTTP response; only
/// the sealed form is ever persisted.
///
/// The secret itself comes from [`crate::crypto::generate_signing_secret`], not from this module.
/// That is a deliberate boundary: `generate_key_id` above mints a *public* identifier and belongs
/// here with the rest of the request plumbing, while the signing secret is the entropy every
/// signature in the system rests on and belongs beside the HMAC that consumes it. This function is
/// where the two meet, which is exactly what it is for.
pub(crate) fn mint_signing_pair(
    cipher: &SecretCipher,
) -> Result<(String, String, String), AppError> {
    let key_id = generate_key_id();
    let signing_secret = crate::crypto::generate_signing_secret();
    let sealed = seal_secret(cipher, &signing_secret, "a signing secret")?;
    Ok((key_id, signing_secret, sealed))
}

/// Formats a target resource for a human-readable audit log `details` string, e.g.
/// `"'nftables_ban' (65cf11ce...)"` — pairs the name an operator actually recognizes with a
/// truncated id for unambiguous cross-referencing, instead of a bare UUID.
pub(crate) fn format_reference(name: &str, id: Uuid) -> String {
    let id_str = id.to_string();
    format!("'{name}' ({}...)", &id_str[..8])
}

/// Parses an RFC 3339 timestamp query parameter into the naive UTC shape both `audit_logs.timestamp`
/// and `executions.timestamp` are stored as. Named in the error so a malformed `since`/`until` is
/// distinguishable from the other. Shared between [`super::audit`]'s and [`super::executions`]'s
/// `since`/`until` filters, which parse and apply the range identically (`since` inclusive, `until`
/// strictly exclusive).
pub(crate) fn parse_instant(field: &str, raw: &str) -> Result<time::PrimitiveDateTime, AppError> {
    time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .map(|dt| {
            let utc = dt.to_utc();
            time::PrimitiveDateTime::new(utc.date(), utc.time())
        })
        .map_err(|_| {
            AppError::InvalidInput(format!(
                "Invalid '{field}': expected an RFC 3339 timestamp, e.g. 2026-08-19T00:00:00Z"
            ))
        })
}

/// Writes an audit log entry.
///
/// # Attribution survives the key
///
/// The acting key's name and prefix are denormalized into the row so the trail stays legible after
/// that key is deleted: its `api_key_id` FK is `ON DELETE SET NULL`, but these columns are a
/// point-in-time snapshot rather than a live join.
///
/// All three attribution columns — `api_key_name`, `api_key_prefix`, `client_ip` — are **NOT NULL**
/// in the schema, and that is load-bearing rather than incidental. A nullable snapshot permits a row
/// that has lost both its foreign key and its denormalized copy, which is an audit entry attributable
/// to nobody. Because they cannot be null, "who did this" is answerable for every row in the table,
/// forever. `simply_ip_vault` declares the same three columns nullable; this is a deliberate
/// divergence in this service's favour, recorded in `SECURITY_COMPARISON_REPORT.md` as **D3**.
///
/// # The `target_resource` convention
///
/// `target_resource` carries the affected entity's **human-readable name** — never a bare UUID. That
/// is what makes `GET /api/audit-logs?action=…` legible to an operator and what makes the column
/// worth filtering on; a truncated or full identifier there is unreadable and duplicates information
/// the `details` string already carries.
///
/// Two shapes are permitted, and both are used deliberately:
///
/// | Situation | `target_resource` | Example |
/// | :--- | :--- | :--- |
/// | A single named entity | `Some(name)` | `Some(hook.name)` |
/// | A bulk operation with no single target | `None` | retention sweeps, `HOOK_PURGE` |
///
/// An entity with no name of its own — an execution record — takes the name of the entity it hangs
/// from, and puts its own id in `details`. Identifiers belong in `details`, formatted with
/// [`format_reference`] so a name and a truncated id appear together.
///
/// # Executions are never audited here
///
/// `audit_logs` is the administrative/mutation trail — key and hook CRUD, permission grants,
/// purges. Running a hook is neither: it already has its own purpose-built, RBAC-scoped record in
/// `executions` (`ExecutionView`, `guards::may_read_execution`), including for a keyless invocation,
/// which stores `api_key_id = NULL` there directly. There is deliberately no `create_audit_log`
/// counterpart for a keyless caller — writing both would duplicate every run under two different
/// visibility rules for no reader either table doesn't already serve.
pub(crate) async fn create_audit_log(
    db: &sea_orm::DatabaseConnection,
    key: &api_key::Model,
    client_ip: std::net::IpAddr,
    action: &str,
    target_resource: Option<String>,
    details: Option<String>,
) -> Result<(), AppError> {
    let log = audit_log::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(Some(key.id)),
        api_key_name: Set(key.name.clone()),
        api_key_prefix: Set(key.prefix.clone()),
        client_ip: Set(client_ip.to_string()),
        action: Set(action.to_owned()),
        target_resource: Set(target_resource),
        details: Set(details),
        timestamp: Set(crate::time_serde::now_utc()),
    };
    AuditLog::insert(log).exec(db).await?;
    Ok(())
}

/// Resolves a hook from a path segment that may be either its UUID or its unique name, **including
/// soft-deleted ones**.
///
/// Every hook route takes a `String` rather than a strictly-typed `Uuid` for exactly this reason:
/// a caller wiring up `/webhook/nftables_ban` gets a working request instead of Axum rejecting it
/// with a `422` before any handler runs.
///
/// Almost every caller wants [`resolve_hook`] instead. This variant exists for the three trash
/// routes — restore, hard delete, and the master's `include_deleted` view — which by definition need
/// to address a row the rest of the API pretends is gone.
pub(crate) async fn resolve_hook_including_deleted(
    db: &sea_orm::DatabaseConnection,
    identifier: &str,
) -> Result<hook::Model, AppError> {
    if let Ok(id) = Uuid::parse_str(identifier)
        && let Some(found) = Hook::find_by_id(id).one(db).await?
    {
        return Ok(found);
    }
    Hook::find()
        .filter(hook::Column::Name.eq(identifier))
        .one(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Resolves a **live** hook by UUID or name.
///
/// A soft-deleted hook reports `404`, identically to one that never existed. That equivalence is
/// deliberate: "deleted" is a state the rest of the API does not model, so every route that reads,
/// executes, or edits a hook behaves as though the row is gone. Returning a distinguishable error
/// would mean auditing each of those routes for whether acting on a trashed hook is safe; a `404`
/// makes the answer uniform and unforgettable.
pub(crate) async fn resolve_hook(
    db: &sea_orm::DatabaseConnection,
    identifier: &str,
) -> Result<hook::Model, AppError> {
    let found = resolve_hook_including_deleted(db, identifier).await?;
    if found.is_deleted {
        return Err(AppError::NotFound);
    }
    Ok(found)
}

/// Loads a hook's declared parameters in the canonical order used for positional CLI arguments:
/// declaration order, with the key name as a stable tie-break for rows created in the same
/// timestamp tick.
pub(crate) async fn load_parameters(
    db: &sea_orm::DatabaseConnection,
    hook_id: Uuid,
) -> Result<Vec<hook_parameter::Model>, AppError> {
    Ok(HookParameter::find()
        .filter(hook_parameter::Column::HookId.eq(hook_id))
        .order_by_asc(hook_parameter::Column::CreatedAt)
        .order_by_asc(hook_parameter::Column::ParamKey)
        .all(db)
        .await?)
}

/// Renders a key's signature mode for an audit log entry.
///
/// `BODY_ONLY` is called out as replay-vulnerable rather than merely named: choosing it is a
/// security-relevant decision, and the audit trail should say so where an operator will read it.
pub(crate) fn describe_hmac_mode(mode: HmacMode) -> &'static str {
    let HmacMode::CanonicalV1 = mode;
    "signatures: CANONICAL_V1"
}

/// Renders a hook's elevation setting for an audit log entry.
///
/// Privileged hooks are the highest-value thing in this system to be able to reconstruct after the
/// fact, so the account is written into the audit trail at creation and on every change.
pub(crate) fn describe_privilege(run_as_user: Option<&str>) -> String {
    match run_as_user {
        Some(user) => format!("runs as '{user}' via sudo"),
        None => "runs as the daemon user".to_owned(),
    }
}

/// Validates a proposed hook timeout.
pub(crate) fn validate_timeout(seconds: i32) -> Result<(), AppError> {
    if seconds <= 0 {
        return Err(AppError::InvalidInput(
            "default_timeout_seconds must be greater than 0".to_owned(),
        ));
    }
    if seconds > MAX_TIMEOUT_SECONDS {
        return Err(AppError::InvalidInput(format!(
            "default_timeout_seconds must not exceed {MAX_TIMEOUT_SECONDS}"
        )));
    }
    Ok(())
}

/// Validates a proposed hook name.
///
/// A hook's name is not merely a label: `resolve_hook`/`resolve_hook_including_deleted` accept
/// either a UUID *or* a name wherever a hook identifier is taken, which is what makes
/// `/webhook/{name}` and `/api/hooks/{name}/execute` work at all — so a hook's name is also a URL
/// path segment, and every caller who invokes it by name (a `curl` script, a third-party webhook
/// sender's own URL configuration, a reverse proxy in front of this daemon) has to get that segment
/// exactly right.
///
/// Restricted to RFC 3986's `unreserved` set — ASCII letters, digits, `-`, `.`, `_`, `~` — the exact
/// set `api::hooks::percent_encode_path_segment` itself never encodes. Not a narrow allowlist of
/// "safe-looking" characters chosen for their own sake: anything outside this set either needs
/// percent-encoding to survive as a path segment at all, or is a `/`, which doesn't merely need
/// encoding but splits the path outright. A `/` in particular is worse than "needs encoding": a
/// literal one 404s against this router's own single-segment route, and even a percent-encoded
/// `%2F` risks being silently decoded back into one by a reverse proxy sitting in front of this
/// daemon before the request ever reaches it — a difference the operator has no way to see from
/// here. Everything genuinely URL-safe without encoding is still allowed; only what would force a
/// caller to get percent-encoding right just to reach an ordinary hook is refused.
pub(crate) fn validate_hook_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() {
        return Err(AppError::InvalidInput("name is required".to_owned()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(AppError::InvalidInput(format!(
            "name {name:?} contains a character that is not URL-safe (hooks are invocable by name \
             at /webhook/{{name}}, so the name is also a URL path segment): only ASCII letters, \
             digits, '-', '.', '_', and '~' are allowed — no '/', spaces, or other characters that \
             would need percent-encoding"
        )));
    }
    Ok(())
}

/// Validates a hook's `execution_type`/`ssh_target_id`/`script_path` as a combination, not as three
/// independent fields.
///
/// Called with the *effective* values a write is about to store — `api::hooks::create_hook` passes
/// the payload's directly; `update_hook` passes the same effective-value merge it already computes
/// for `auth_mode`/`sample_payload_json`/`args_template`, so an update that flips `execution_type`
/// without also resending `script_path` still gets the *new* mode's validation applied to the
/// *existing* path, not skipped because the payload happened not to mention it.
///
/// - `LOCAL`: `ssh_target_id` must be absent (a local hook has nothing to dispatch to), and
///   `script_path` is validated as an absolute, root-confined local path
///   ([`crate::executor::validate_script_path`]).
/// - `SSH`: `ssh_target_id` must name an existing [`ssh_target::Model`], and `script_path` is
///   validated only loosely, as a remote command line
///   ([`crate::executor::validate_remote_command`]) — this daemon has no filesystem to check it
///   against.
pub(crate) async fn validate_ssh_dispatch(
    db: &sea_orm::DatabaseConnection,
    execution_type: HookExecutionType,
    ssh_target_id: Option<Uuid>,
    script_path: &str,
    allowed_script_roots: &[std::path::PathBuf],
) -> Result<(), AppError> {
    match execution_type {
        HookExecutionType::Local => {
            if ssh_target_id.is_some() {
                return Err(AppError::InvalidInput(
                    "ssh_target_id must not be set when execution_type is LOCAL".to_owned(),
                ));
            }
            crate::executor::validate_script_path(script_path, allowed_script_roots)?;
        }
        HookExecutionType::Ssh => {
            let target_id = ssh_target_id.ok_or_else(|| {
                AppError::InvalidInput(
                    "ssh_target_id is required when execution_type is SSH".to_owned(),
                )
            })?;
            if select_col::<SshTarget, Uuid>(
                db,
                ssh_target::Column::Id,
                ssh_target::Column::Id.eq(target_id),
            )
            .await?
            .is_none()
            {
                return Err(AppError::InvalidInput(
                    "ssh_target_id does not name an existing SSH target".to_owned(),
                ));
            }
            crate::executor::validate_remote_command(script_path)?;
        }
    }
    Ok(())
}

/// Parses a string as either a CIDR network or a bare IP address, promoting bare addresses
/// to `/32` or `/128`.
pub(crate) fn parse_cidr_or_ip(raw: &str) -> Result<IpNet, ()> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(addr) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(IpNet::from(addr));
    }
    Err(())
}

/// Validates every entry of a comma-separated CIDR or IP list.
pub(crate) fn validate_bound_ips(bound_ips: &str) -> Result<(), AppError> {
    for cidr in bound_ips.split(',') {
        let trimmed = cidr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let _: IpNet = parse_cidr_or_ip(trimmed)
            .map_err(|()| AppError::InvalidInput(format!("Invalid CIDR: {trimmed}")))?;
    }
    Ok(())
}

/// Extracts the caller-supplied parameter map from an execute request body.
///
/// Two shapes are accepted, because the callers differ: first-party clients post
/// `{"parameters": {...}}`, while a third-party webhook sender often can only post its own flat
/// JSON document. A top-level `parameters` object wins when present; otherwise the whole body is
/// treated as the parameter map. An empty body means "no parameters".
pub(crate) fn extract_parameter_map(
    body: &[u8],
) -> Result<serde_json::Map<String, serde_json::Value>, AppError> {
    if body.is_empty() {
        return Ok(serde_json::Map::new());
    }

    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| AppError::InvalidInput(format!("Invalid JSON body: {e}")))?;

    let mut object = match value {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null => return Ok(serde_json::Map::new()),
        _ => {
            return Err(AppError::InvalidInput(
                "Request body must be a JSON object".to_owned(),
            ));
        }
    };

    match object.remove("parameters") {
        Some(serde_json::Value::Object(inner)) => Ok(inner),
        Some(serde_json::Value::Null) => {
            object.insert("parameters".to_owned(), serde_json::Value::Null);
            Ok(object)
        }
        None => Ok(object),
        Some(_) => Err(AppError::InvalidInput(
            "'parameters' must be a JSON object".to_owned(),
        )),
    }
}

/// Validates a proposed concurrency budget.
pub(crate) fn validate_concurrency(jobs: i32) -> Result<(), AppError> {
    if jobs < 1 {
        return Err(AppError::InvalidInput(
            "max_concurrent_jobs must be at least 1".to_owned(),
        ));
    }
    if jobs > MAX_CONCURRENT_JOBS {
        return Err(AppError::InvalidInput(format!(
            "max_concurrent_jobs must not exceed {MAX_CONCURRENT_JOBS}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_both_execute_payload_shapes() {
        let wrapped = br#"{"parameters":{"target":"1.2.3.4"}}"#;
        let flat = br#"{"target":"1.2.3.4"}"#;
        let expected: serde_json::Map<String, serde_json::Value> =
            [("target".to_owned(), serde_json::json!("1.2.3.4"))]
                .into_iter()
                .collect();

        assert_eq!(
            extract_parameter_map(wrapped).expect("wrapped shape"),
            expected
        );
        assert_eq!(extract_parameter_map(flat).expect("flat shape"), expected);
        assert!(extract_parameter_map(b"").expect("empty body").is_empty());
        assert!(
            extract_parameter_map(b"null")
                .expect("null body")
                .is_empty()
        );
    }

    #[test]
    fn rejects_malformed_execute_payloads() {
        assert!(matches!(
            extract_parameter_map(b"{not json"),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            extract_parameter_map(b"[1,2,3]"),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            extract_parameter_map(br#"{"parameters":"oops"}"#),
            Err(AppError::InvalidInput(_))
        ));
    }

    #[test]
    fn validates_timeouts_and_concurrency_bounds() {
        assert!(validate_timeout(30).is_ok());
        assert!(validate_timeout(0).is_err());
        assert!(validate_timeout(-5).is_err());
        assert!(validate_timeout(MAX_TIMEOUT_SECONDS + 1).is_err());

        assert!(validate_concurrency(1).is_ok());
        assert!(validate_concurrency(0).is_err());
        assert!(validate_concurrency(MAX_CONCURRENT_JOBS + 1).is_err());
    }

    #[test]
    fn validates_cidr_lists() {
        assert!(validate_bound_ips("0.0.0.0/0,::/0").is_ok());
        assert!(validate_bound_ips("127.0.0.1/32, 10.0.0.0/8").is_ok());
        assert!(validate_bound_ips("192.168.1.5, ::1").is_ok());
        assert!(validate_bound_ips("").is_ok());
        assert!(validate_bound_ips("not-a-cidr").is_err());
    }

    #[test]
    fn validates_hook_names_against_the_url_safe_charset() {
        for name in ["ban.ip", "my_hook-1", "Hook123", "a", "1", "..--__~~"] {
            assert!(
                validate_hook_name(name).is_ok(),
                "{name:?} should be accepted"
            );
        }
        for name in [
            "ban/ip",
            "hook name",
            "hook%2Ftest",
            "hook?query",
            "hook#frag",
            "hook@host",
            "",
        ] {
            assert!(
                validate_hook_name(name).is_err(),
                "{name:?} should be refused"
            );
        }
    }
}
