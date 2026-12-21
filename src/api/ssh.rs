//! Management API for SSH credentials and targets — the operator-facing surface behind
//! [`crate::ssh`]'s runner.
//!
//! # Why every mutation here is master-only
//!
//! `RBAC_MODEL.md` has no scope for "manage remote execution infrastructure" — its granular verbs
//! (`can_manage_hooks`, `can_manage_keys`) are about the resources this service already modeled
//! before SSH existed. An SSH credential is secret material capable of authenticating against
//! infrastructure *outside* this service entirely, and an SSH target names where that authority
//! reaches; delegating either is a materially different decision from delegating "can edit hook
//! definitions", and the RBAC spec (byte-identical across `simply_hook_executor`/`simply_ip_vault`,
//! enforced by `scripts/verify_convergence.sh`) is not a file this feature gets to extend casually.
//! Master-only for every write here is therefore the conservative reading, not a temporary
//! simplification — it mirrors this codebase's existing precedent for `run_as_user` (`AGENT.MD` §3:
//! "only Master API keys can assign a hook a `run_as_user`"), which is the one other place a hook's
//! configuration already reaches for elevated real-world capability.
//!
//! *Reading* the target list is the one exception: `list_ssh_targets`/`get_ssh_target` also accept
//! `can_manage_hooks`, because [`super::hooks`]'s create/edit UI needs to populate a target dropdown
//! for exactly the callers who are otherwise allowed to set a hook's `ssh_target_id` at all. A target
//! carries no secret of its own (`host`, `port`, `username`, a host key fingerprint are not
//! credentials), so widening *read* access here does not leak anything `guard_dispatch_configuration`
//! doesn't already gate on the write side. SSH credentials carry no equivalent exception: even
//! knowing *that* a given credential name exists is master-only.
//!
//! # Why secrets never round-trip
//!
//! [`SshCredentialView`] reports `has_private_key`/`has_passphrase`/`has_password` — booleans, never
//! the sealed columns themselves — the same shape [`super::hooks::HookDetail`]'s
//! `hmac_secret_configured` already established for `hooks.hmac_secret`. A secret is write-only from
//! the API's perspective: supplied once, sealed with [`crate::crypto::SecretCipher`], and from then
//! on only ever read back by [`crate::ssh::SshConnectionSpec::from_target_and_credential`] at
//! connection time — never by a JSON response.
//!
//! # Why credential/target deletion is refused at the application layer here, not by a DDL error
//!
//! `ssh_targets.credential_id` still carries a real `ON DELETE RESTRICT` foreign key (see
//! `migration::m20260928_090000_add_ssh_infrastructure`'s own doc comment), so deleting a
//! still-referenced credential *would* fail regardless — but `delete_ssh_credential` checks first and
//! reports which targets block it by name, rather than surfacing whatever the SQLite driver's
//! constraint-violation error happens to render. `hooks.ssh_target_id` has no DDL constraint at all
//! (the same doc comment explains why SQLite cannot add one to an existing table), so
//! `delete_ssh_target`'s equivalent check is not merely friendlier there — it is the *entire*
//! enforcement mechanism.

use axum::{
    Extension,
    extract::{Json, State},
    response::IntoResponse,
};

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, Condition, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, sea_query::Expr,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::SecretCipher;
use crate::entities::{
    api_key, api_key_ssh_target_permission, hook, prelude::*, ssh_credential,
    ssh_credential::SshAuthType, ssh_target,
};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::middleware::ClientIp;
use crate::state::AppState;

use super::support::{
    create_audit_log, format_reference, load_id_name_map, map_unique_conflict, non_empty,
    require_non_empty, seal_secret, select_col, select_cols,
};

/// Enforces global SSH management standing (`is_master || can_manage_ssh`) before any database
/// lookup so callers lacking SSH authority cannot probe target or credential UUIDs via `404` vs
/// `403`.
fn guard_ssh_manage_standing(key: &api_key::Model) -> Result<(), AppError> {
    if !key.is_master && !key.can_manage_ssh {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }
    Ok(())
}

/// Checks global SSH management standing prior to credential lookup, then loads the credential and
/// enforces Master-or-owner authorization.
async fn load_managed_ssh_credential(
    db: &sea_orm::DatabaseConnection,
    key: &api_key::Model,
    id: Uuid,
    _forbidden_message: &str,
) -> Result<ssh_credential::Model, AppError> {
    guard_ssh_manage_standing(key)?;
    let model = SshCredential::find_by_id(id)
        .one(db)
        .await?
        .ok_or(AppError::NotFound)?;
    if !key.is_master && model.owner_key_id != Some(key.id) {
        return Err(AppError::NotFound);
    }
    Ok(model)
}

/// Checks global SSH management standing prior to target lookup, then loads the target and
/// enforces Master-or-owner authorization (returning `404` for out-of-scope targets per §4).
async fn load_managed_ssh_target(
    db: &sea_orm::DatabaseConnection,
    key: &api_key::Model,
    id: Uuid,
    _forbidden_message: &str,
) -> Result<ssh_target::Model, AppError> {
    guard_ssh_manage_standing(key)?;
    let target = SshTarget::find_by_id(id)
        .one(db)
        .await?
        .ok_or(AppError::NotFound)?;
    if !key.is_master && target.owner_key_id != Some(key.id) {
        return Err(AppError::NotFound);
    }
    Ok(target)
}

async fn load_owned_credential_name(
    db: &sea_orm::DatabaseConnection,
    key: &api_key::Model,
    credential_id: Uuid,
) -> Result<String, AppError> {
    let (name, owner_key_id): (String, Option<Uuid>) = SshCredential::find_by_id(credential_id)
        .select_only()
        .columns([
            ssh_credential::Column::Name,
            ssh_credential::Column::OwnerKeyId,
        ])
        .into_tuple()
        .one(db)
        .await?
        .ok_or_else(|| {
            AppError::InvalidInput(
                "credential_id does not name an existing SSH credential".to_owned(),
            )
        })?;
    if !key.is_master && owner_key_id != Some(key.id) {
        tracing::warn!(
            actor_key_id = %key.id,
            %credential_id,
            ?owner_key_id,
            "Rejected SSH target credential reference for unowned credential"
        );
        return Err(AppError::InvalidInput(
            "credential_id does not name an existing SSH credential".to_owned(),
        ));
    }
    Ok(name)
}

/// Bound on how long a connectivity test or fingerprint fetch may take. Independent of any hook's
/// own `default_timeout_seconds` — neither operation runs a command, so a hook's execution budget
/// has no bearing on it.
const SSH_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn set_trimmed(
    changes: &mut Vec<String>,
    field: &str,
    raw: Option<String>,
    target: &mut sea_orm::ActiveValue<String>,
) -> Result<(), AppError> {
    if let Some(val) = raw {
        let trimmed = require_non_empty(&val, &format!("{field} must not be empty"))?;
        changes.push(format!("{field}={trimmed}"));
        *target = Set(trimmed);
    }
    Ok(())
}

/// Resolves one secret field's effective sealed value for an update: a supplied value is sealed
/// fresh, `Some("")` clears it, and `None` (the field was not in the payload) keeps whatever is
/// already stored. Mirrors `super::hooks::validate_and_seal_hmac_secret`'s identical three-way split.
fn effective_sealed_secret(
    cipher: &SecretCipher,
    payload_value: Option<&str>,
    existing_sealed: Option<&str>,
) -> Result<Option<String>, AppError> {
    match payload_value {
        Some("") => Ok(None),
        Some(raw) => seal_secret(cipher, raw, "an SSH credential secret").map(Some),
        None => Ok(existing_sealed.map(str::to_owned)),
    }
}

/// Validates a TCP port number.
fn validate_port(port: i32) -> Result<u16, AppError> {
    u16::try_from(port)
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| AppError::InvalidInput("port must be between 1 and 65535".to_owned()))
}

/// Validates that a host key fingerprint is at least shaped like one: `SHA256:<base64>`, exactly as
/// `ssh-keygen -lf` and [`crate::ssh::fetch_host_key_fingerprint`] both render it. Not a full base64
/// decode — this exists to catch an obviously wrong paste (the wrong hash algorithm's label, stray
/// whitespace, an empty value), not to re-validate what the fetch endpoint already produced
/// correctly.
fn validate_host_key_fingerprint(value: &str) -> Result<(), AppError> {
    let digest = value.strip_prefix("SHA256:").ok_or_else(|| {
        AppError::InvalidInput(
            "host_key_fingerprint must be in the form 'SHA256:<base64>', exactly as ssh-keygen -lf \
             (or this API's own fetch-fingerprint endpoint) prints it"
                .to_owned(),
        )
    })?;
    let looks_like_base64 = !digest.is_empty()
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
    if !looks_like_base64 {
        return Err(AppError::InvalidInput(
            "host_key_fingerprint's digest (the part after 'SHA256:') must be base64 text"
                .to_owned(),
        ));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────
// SSH credentials
// ─────────────────────────────────────────────────────────────

/// Payload for creating an SSH credential.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSshCredentialPayload {
    /// Unique, human-readable label.
    pub name: String,
    /// Which secret field below is required.
    pub auth_type: SshAuthType,
    /// The private key material, in PEM or OpenSSH format. Required when `auth_type` is `KEY`;
    /// ignored (but accepted) otherwise.
    pub private_key: Option<String>,
    /// The private key's passphrase, if it is encrypted. Optional even when `auth_type` is `KEY`;
    /// ignored (but accepted) when it is not.
    pub passphrase: Option<String>,
    /// The login password. Required when `auth_type` is `PASSWORD`; ignored (but accepted)
    /// otherwise.
    pub password: Option<String>,
}

/// Payload for updating an SSH credential. Every field is optional; omitted fields are left
/// untouched. Switching `auth_type` always drops the secret field(s) the *other* mode used, exactly
/// as switching a hook's `execution_type` to `LOCAL` always drops `ssh_target_id` — see
/// `super::hooks::UpdateHookPayload`'s equivalent doc comment.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSshCredentialPayload {
    /// New name.
    pub name: Option<String>,
    /// New `auth_type`.
    pub auth_type: Option<SshAuthType>,
    /// New private key. Send `""` to clear it (refused while the effective `auth_type` is `KEY`).
    pub private_key: Option<String>,
    /// New passphrase. Send `""` to clear it.
    pub passphrase: Option<String>,
    /// New password. Send `""` to clear it (refused while the effective `auth_type` is `PASSWORD`).
    pub password: Option<String>,
    /// New owner (`RBAC_MODEL.md` §3: master-only).
    pub owner_key_id: Option<Uuid>,
}

/// Flags serialized as top-level fields on the enclosing response.
#[derive(Serialize)]
pub struct CredentialSecretFlags {
    /// Whether a private key is stored.
    pub has_private_key: bool,
    /// Whether a passphrase is stored.
    pub has_passphrase: bool,
    /// Whether a password is stored.
    pub has_password: bool,
}

/// An SSH credential as the API ever shows it: never the secrets themselves, only whether each is
/// set.
#[derive(Serialize)]
pub struct SshCredentialView {
    /// Credential ID.
    pub id: Uuid,
    /// Credential name.
    pub name: String,
    /// Which secret field is in use.
    pub auth_type: SshAuthType,
    /// Presence of each stored credential secret.
    #[serde(flatten)]
    pub secrets: CredentialSecretFlags,
    /// The key that created or owns this credential.
    pub owner_key_id: Option<Uuid>,
    /// Whether the calling key is master or the owner of this credential.
    pub is_owner: bool,
    /// Creation timestamp.
    #[serde(with = "crate::time_serde")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-update timestamp.
    #[serde(with = "crate::time_serde")]
    pub updated_at: time::PrimitiveDateTime,
}

fn build_credential_view(key: &api_key::Model, model: ssh_credential::Model) -> SshCredentialView {
    let is_owner = key.is_master || model.owner_key_id == Some(key.id);
    SshCredentialView {
        id: model.id,
        name: model.name,
        auth_type: model.auth_type,
        secrets: CredentialSecretFlags {
            has_private_key: model.encrypted_private_key.is_some(),
            has_passphrase: model.encrypted_passphrase.is_some(),
            has_password: model.encrypted_password.is_some(),
        },
        owner_key_id: model.owner_key_id,
        is_owner,
        created_at: model.created_at,
        updated_at: model.updated_at,
    }
}

/// Handles `POST /api/ssh-credentials`.
pub(crate) async fn create_ssh_credential(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateSshCredentialPayload>,
) -> Result<impl IntoResponse, AppError> {
    guard_ssh_manage_standing(&key)?;

    let name = require_non_empty(&payload.name, "name is required")?;

    // Only the field(s) the chosen mode actually uses are ever sealed and stored — a `password`
    // supplied alongside `auth_type: KEY` is silently ignored, the same "accepted but irrelevant"
    // treatment `super::hooks::CreateHookPayload::hmac_secret` gives a secret sent for a hook that
    // is not `HMAC_ONLY`.
    let seal_required = |val: Option<&str>, msg: &str| {
        let raw = val
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::InvalidInput(msg.to_owned()))?;
        seal_secret(&state.cipher, raw, "an SSH credential secret")
    };
    let (encrypted_private_key, encrypted_passphrase, encrypted_password) = match payload.auth_type
    {
        SshAuthType::Key => {
            let key_sealed = seal_required(
                payload.private_key.as_deref(),
                "private_key is required when auth_type is KEY",
            )?;
            let pass_sealed = payload
                .passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|p| seal_secret(&state.cipher, p, "an SSH credential secret"))
                .transpose()?;
            (Some(key_sealed), pass_sealed, None)
        }
        SshAuthType::Password => (
            None,
            None,
            Some(seal_required(
                payload.password.as_deref(),
                "password is required when auth_type is PASSWORD",
            )?),
        ),
    };

    let now = crate::time_serde::now_utc();
    let model = ssh_credential::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name.clone()),
        auth_type: Set(payload.auth_type),
        encrypted_private_key: Set(encrypted_private_key),
        encrypted_passphrase: Set(encrypted_passphrase),
        encrypted_password: Set(encrypted_password),
        owner_key_id: Set(Some(key.id)),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let created = map_unique_conflict(model.insert(&state.db).await, || {
        format!("An SSH credential named '{name}' already exists")
    })?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_CREDENTIAL_CREATE",
        Some(created.name.clone()),
        Some(format!(
            "Created SSH credential {} ({:?})",
            format_reference(&created.name, created.id),
            created.auth_type
        )),
    )
    .await?;

    Ok(Json(build_credential_view(&key, created)))
}

/// Handles `GET /api/ssh-credentials`.
pub(crate) async fn list_ssh_credentials(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    guard_ssh_manage_standing(&key)?;
    let query = if key.is_master {
        SshCredential::find()
    } else {
        SshCredential::find().filter(ssh_credential::Column::OwnerKeyId.eq(key.id))
    };
    let models = query
        .order_by_asc(ssh_credential::Column::Name)
        .all(&state.db)
        .await?;
    Ok(Json(
        models
            .into_iter()
            .map(|m| build_credential_view(&key, m))
            .collect::<Vec<_>>(),
    ))
}

/// Handles `GET /api/ssh-credentials/{id}`.
pub(crate) async fn get_ssh_credential(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    guard_ssh_manage_standing(&key)?;
    let model = SshCredential::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if !key.is_master && model.owner_key_id != Some(key.id) {
        return Err(AppError::NotFound);
    }
    Ok(Json(build_credential_view(&key, model)))
}

/// Handles `PUT /api/ssh-credentials/{id}`.
pub(crate) async fn update_ssh_credential(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpdateSshCredentialPayload>,
) -> Result<impl IntoResponse, AppError> {
    let model = load_managed_ssh_credential(
        &state.db,
        &key,
        id,
        "Only master or the credential owner can manage this SSH credential",
    )
    .await?;

    let requested_owner = super::guards::resolve_requested_owner_key_id(
        &state.db,
        &key,
        payload.owner_key_id,
        "an SSH credential's",
    )
    .await?;

    let effective_auth_type = payload.auth_type.unwrap_or(model.auth_type);
    // Whichever field the *other* mode used is unconditionally cleared, not carried over — the same
    // "the new mode's field must come from this request" rule `api::hooks::update_hook` applies to
    // `ssh_target_id` when `execution_type` flips to `LOCAL`.
    let (encrypted_private_key, encrypted_passphrase, encrypted_password) =
        match effective_auth_type {
            SshAuthType::Key => (
                effective_sealed_secret(
                    &state.cipher,
                    payload.private_key.as_deref(),
                    model.encrypted_private_key.as_deref(),
                )?,
                effective_sealed_secret(
                    &state.cipher,
                    payload.passphrase.as_deref(),
                    model.encrypted_passphrase.as_deref(),
                )?,
                None,
            ),
            SshAuthType::Password => (
                None,
                None,
                effective_sealed_secret(
                    &state.cipher,
                    payload.password.as_deref(),
                    model.encrypted_password.as_deref(),
                )?,
            ),
        };
    match effective_auth_type {
        SshAuthType::Key if encrypted_private_key.is_none() => {
            return Err(AppError::InvalidInput(
                "private_key cannot be cleared while auth_type is KEY".to_owned(),
            ));
        }
        SshAuthType::Password if encrypted_password.is_none() => {
            return Err(AppError::InvalidInput(
                "password cannot be cleared while auth_type is PASSWORD".to_owned(),
            ));
        }
        _ => {}
    }

    let mut changes: Vec<String> = Vec::new();
    let mut active: ssh_credential::ActiveModel = model.into();
    set_trimmed(&mut changes, "name", payload.name, &mut active.name)?;
    if payload.auth_type.is_some() {
        changes.push(format!("auth_type={effective_auth_type:?}"));
    }
    active.auth_type = Set(effective_auth_type);
    active.encrypted_private_key = Set(encrypted_private_key);
    active.encrypted_passphrase = Set(encrypted_passphrase);
    active.encrypted_password = Set(encrypted_password);
    if payload.private_key.is_some() || payload.passphrase.is_some() || payload.password.is_some() {
        changes.push("secret material".to_owned());
    }
    if let Some(owner) = requested_owner {
        changes.push(format!("owner_key_id={owner}"));
        active.owner_key_id = Set(Some(owner));
    }
    active.updated_at = Set(crate::time_serde::now_utc());

    let updated = map_unique_conflict(active.update(&state.db).await, || {
        "Another SSH credential already uses that name".to_owned()
    })?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_CREDENTIAL_UPDATE",
        Some(updated.name.clone()),
        Some(format!(
            "Updated SSH credential {} [{}]",
            format_reference(&updated.name, id),
            changes.join(", ")
        )),
    )
    .await?;

    Ok(Json(build_credential_view(&key, updated)))
}

/// Handles `DELETE /api/ssh-credentials/{id}`.
pub(crate) async fn delete_ssh_credential(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let model = load_managed_ssh_credential(
        &state.db,
        &key,
        id,
        "Only master or the credential owner can delete this SSH credential",
    )
    .await?;

    let blocking = select_cols::<SshTarget, String>(
        &state.db,
        ssh_target::Column::Name,
        ssh_target::Column::CredentialId.eq(id),
    )
    .await?;
    if !blocking.is_empty() {
        return Err(AppError::Conflict(format!(
            "Cannot delete SSH credential '{}': still used by target(s): {}",
            model.name,
            blocking.join(", ")
        )));
    }

    SshCredential::delete_by_id(id).exec(&state.db).await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_CREDENTIAL_DELETE",
        Some(model.name.clone()),
        Some(format!(
            "Deleted SSH credential {}",
            format_reference(&model.name, id)
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

// ─────────────────────────────────────────────────────────────
// SSH targets
// ─────────────────────────────────────────────────────────────

/// Payload for creating an SSH target.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSshTargetPayload {
    /// Unique, human-readable label.
    pub name: String,
    /// Hostname or IP address.
    pub host: String,
    /// TCP port. Defaults to `22`.
    pub port: Option<i32>,
    /// The remote account to authenticate as.
    pub username: String,
    /// The credential to authenticate with.
    pub credential_id: Uuid,
    /// The pinned host key fingerprint, in `SHA256:<base64>` form — typically the value
    /// `POST /api/ssh-targets/fetch-fingerprint` returned and the operator confirmed out of band.
    /// `None` leaves the target unpinned, which [`crate::ssh::SshConnectionSpec`] refuses to connect
    /// with at all.
    pub host_key_fingerprint: Option<String>,
}

/// Payload for updating an SSH target. Every field is optional; omitted fields are left untouched.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSshTargetPayload {
    /// New name.
    pub name: Option<String>,
    /// New host.
    pub host: Option<String>,
    /// New port.
    pub port: Option<i32>,
    /// New username.
    pub username: Option<String>,
    /// New credential.
    pub credential_id: Option<Uuid>,
    /// New pinned fingerprint. Send `""` to unpin (refuses every future connection until a new one
    /// is set).
    pub host_key_fingerprint: Option<String>,
    /// New owner (`RBAC_MODEL.md` §3: master-only).
    pub owner_key_id: Option<Uuid>,
}

/// An SSH target plus the resolved name of the credential it authenticates with, so a listing needs
/// no follow-up request to render meaningfully.
#[derive(Serialize)]
pub struct SshTargetView {
    /// Target ID.
    pub id: Uuid,
    /// Target name.
    pub name: String,
    /// Hostname or IP address.
    pub host: String,
    /// TCP port.
    pub port: i32,
    /// The remote account authenticated as.
    pub username: String,
    /// The credential this target authenticates with.
    pub credential_id: Uuid,
    /// That credential's name, resolved for display.
    pub credential_name: String,
    /// The pinned host key fingerprint, or `None` if unpinned.
    pub host_key_fingerprint: Option<String>,
    /// The key that created or owns this target.
    pub owner_key_id: Option<Uuid>,
    /// Whether the calling key is master or the owner of this target.
    pub is_owner: bool,
    /// Whether the calling key is permitted to use this target in a hook.
    pub can_use_in_hook: bool,
    /// Creation timestamp.
    #[serde(with = "crate::time_serde")]
    pub created_at: time::PrimitiveDateTime,
    /// Last-update timestamp.
    #[serde(with = "crate::time_serde")]
    pub updated_at: time::PrimitiveDateTime,
}

async fn fetch_credential_name(
    db: &sea_orm::DatabaseConnection,
    credential_id: Uuid,
) -> Result<String, AppError> {
    // `credential_id` cannot dangle in practice (`ON DELETE RESTRICT`), but degrading to
    // `(unknown)` avoids ever panicking on inconsistent rows.
    Ok(select_col::<SshCredential, String>(
        db,
        ssh_credential::Column::Name,
        ssh_credential::Column::Id.eq(credential_id),
    )
    .await?
    .unwrap_or_else(|| "(unknown)".to_owned()))
}

fn make_target_view(
    key: &api_key::Model,
    model: ssh_target::Model,
    credential_name: String,
    can_use_in_hook: bool,
) -> SshTargetView {
    let is_owner = key.is_master || model.owner_key_id == Some(key.id);
    SshTargetView {
        id: model.id,
        name: model.name,
        host: model.host,
        port: model.port,
        username: model.username,
        credential_id: model.credential_id,
        credential_name,
        host_key_fingerprint: model.host_key_fingerprint,
        owner_key_id: model.owner_key_id,
        is_owner,
        can_use_in_hook,
        created_at: model.created_at,
        updated_at: model.updated_at,
    }
}

/// Handles `POST /api/ssh-targets`.
pub(crate) async fn create_ssh_target(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateSshTargetPayload>,
) -> Result<impl IntoResponse, AppError> {
    guard_ssh_manage_standing(&key)?;

    let name = require_non_empty(&payload.name, "name is required")?;
    let host = require_non_empty(&payload.host, "host is required")?;
    let username = require_non_empty(&payload.username, "username is required")?;
    let port = payload.port.unwrap_or(22);
    validate_port(port)?;
    if let Some(fingerprint) = &payload.host_key_fingerprint {
        validate_host_key_fingerprint(fingerprint)?;
    }
    let credential_name =
        load_owned_credential_name(&state.db, &key, payload.credential_id).await?;

    let now = crate::time_serde::now_utc();
    let model = ssh_target::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name.clone()),
        host: Set(host.clone()),
        port: Set(port),
        username: Set(username.clone()),
        credential_id: Set(payload.credential_id),
        host_key_fingerprint: Set(payload.host_key_fingerprint),
        owner_key_id: Set(Some(key.id)),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let created = map_unique_conflict(model.insert(&state.db).await, || {
        format!("An SSH target named '{name}' already exists")
    })?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_TARGET_CREATE",
        Some(created.name.clone()),
        Some(format!(
            "Created SSH target {} -> {username}@{host}:{port}",
            format_reference(&created.name, created.id)
        )),
    )
    .await?;

    Ok(Json(make_target_view(&key, created, credential_name, true)))
}

/// Handles `GET /api/ssh-targets`.
pub(crate) async fn list_ssh_targets(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_ssh && !key.can_manage_hooks {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }
    let mut q = SshTarget::find().order_by_asc(ssh_target::Column::Name);
    if !key.is_master {
        let permitted = select_cols::<ApiKeySshTargetPermission, Uuid>(
            &state.db,
            api_key_ssh_target_permission::Column::SshTargetId,
            Condition::all()
                .add(api_key_ssh_target_permission::Column::ApiKeyId.eq(key.id))
                .add(api_key_ssh_target_permission::Column::CanUseInHook.eq(true)),
        )
        .await?;
        let mut cond = Condition::any().add(ssh_target::Column::OwnerKeyId.eq(key.id));
        if !permitted.is_empty() {
            cond = cond.add(ssh_target::Column::Id.is_in(permitted));
        }
        q = q.filter(cond);
    }
    let models = q.all(&state.db).await?;
    if models.is_empty() {
        return Ok(Json(Vec::<SshTargetView>::new()));
    }

    let credentials = load_id_name_map::<SshCredential>(
        &state.db,
        ssh_credential::Column::Id,
        ssh_credential::Column::Name,
        models.iter().map(|m| m.credential_id),
    )
    .await?;

    // Every target returned above is either owned by `key` (or master), or selected via an
    // explicit `can_use_in_hook = true` grant.
    let views = models
        .into_iter()
        .map(|model| {
            let credential_name = credentials
                .get(&model.credential_id)
                .cloned()
                .unwrap_or_else(|| "(unknown)".to_owned());
            make_target_view(&key, model, credential_name, true)
        })
        .collect::<Vec<_>>();
    Ok(Json(views))
}

/// Handles `GET /api/ssh-targets/{id}`.
pub(crate) async fn get_ssh_target(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_ssh && !key.can_manage_hooks {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }
    let model = SshTarget::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if !key.is_master && model.owner_key_id != Some(key.id) {
        let has_perm = select_col::<ApiKeySshTargetPermission, bool>(
            &state.db,
            api_key_ssh_target_permission::Column::CanUseInHook,
            Condition::all()
                .add(api_key_ssh_target_permission::Column::ApiKeyId.eq(key.id))
                .add(api_key_ssh_target_permission::Column::SshTargetId.eq(id)),
        )
        .await?
        .is_some_and(|can| can);
        if !has_perm {
            return Err(AppError::NotFound);
        }
    }
    let credential_name = fetch_credential_name(&state.db, model.credential_id).await?;
    Ok(Json(make_target_view(&key, model, credential_name, true)))
}

/// Handles `PUT /api/ssh-targets/{id}`.
pub(crate) async fn update_ssh_target(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpdateSshTargetPayload>,
) -> Result<impl IntoResponse, AppError> {
    let model = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can manage this SSH target",
    )
    .await?;

    let requested_owner = super::guards::resolve_requested_owner_key_id(
        &state.db,
        &key,
        payload.owner_key_id,
        "an SSH target's",
    )
    .await?;

    if let Some(port) = payload.port {
        validate_port(port)?;
    }
    if let Some(fingerprint) = payload.host_key_fingerprint.as_deref()
        && !fingerprint.is_empty()
    {
        validate_host_key_fingerprint(fingerprint)?;
    }
    let updated_cred_name = match payload.credential_id {
        Some(credential_id) => {
            Some(load_owned_credential_name(&state.db, &key, credential_id).await?)
        }
        None => None,
    };

    let (mut active, mut changes) = apply_ssh_target_update(model, payload)?;
    if let Some(owner) = requested_owner {
        changes.push(format!("owner_key_id={owner}"));
        active.owner_key_id = Set(Some(owner));
    }

    let updated = map_unique_conflict(active.update(&state.db).await, || {
        "Another SSH target already uses that name".to_owned()
    })?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_TARGET_UPDATE",
        Some(updated.name.clone()),
        Some(format!(
            "Updated SSH target {} [{}]",
            format_reference(&updated.name, id),
            changes.join(", ")
        )),
    )
    .await?;

    let credential_name = match updated_cred_name {
        Some(name) => name,
        None => fetch_credential_name(&state.db, updated.credential_id).await?,
    };
    Ok(Json(make_target_view(&key, updated, credential_name, true)))
}

fn apply_ssh_target_update(
    model: ssh_target::Model,
    payload: UpdateSshTargetPayload,
) -> Result<(ssh_target::ActiveModel, Vec<String>), AppError> {
    let mut changes: Vec<String> = Vec::new();
    let mut active: ssh_target::ActiveModel = model.into();
    set_trimmed(&mut changes, "name", payload.name, &mut active.name)?;
    set_trimmed(&mut changes, "host", payload.host, &mut active.host)?;
    if let Some(port) = payload.port {
        changes.push(format!("port={port}"));
        active.port = Set(port);
    }
    set_trimmed(
        &mut changes,
        "username",
        payload.username,
        &mut active.username,
    )?;
    if let Some(credential_id) = payload.credential_id {
        changes.push(format!("credential_id={credential_id}"));
        active.credential_id = Set(credential_id);
    }
    if let Some(fingerprint) = payload.host_key_fingerprint {
        changes.push("host_key_fingerprint".to_owned());
        active.host_key_fingerprint = Set(non_empty(fingerprint));
    }
    active.updated_at = Set(crate::time_serde::now_utc());

    Ok((active, changes))
}

/// Handles `DELETE /api/ssh-targets/{id}`.
pub(crate) async fn delete_ssh_target(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let model = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can delete this SSH target",
    )
    .await?;

    // Arbitrage 4: hooks referencing this target are deactivated rather than deleted.
    let now = crate::time_serde::now_utc();
    let affected = Hook::update_many()
        .col_expr(hook::Column::IsActive, Expr::value(false))
        .col_expr(
            hook::Column::DisabledReason,
            Expr::value(Some(format!("SSH target '{}' was deleted", model.name))),
        )
        .col_expr(hook::Column::SshTargetId, Expr::value(Option::<Uuid>::None))
        .col_expr(hook::Column::UpdatedAt, Expr::value(now))
        .filter(hook::Column::SshTargetId.eq(id))
        .exec(&state.db)
        .await?;

    SshTarget::delete_by_id(id).exec(&state.db).await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_TARGET_DELETE",
        Some(model.name.clone()),
        Some(format!(
            "Deleted SSH target {} (deactivated {} referencing hook(s))",
            format_reference(&model.name, id),
            affected.rows_affected
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The result of a connectivity test — always `200`, success or failure alike, matching
/// `super::executions::test_hook`'s established "a probe's outcome is data, not an error" contract.
#[derive(Serialize)]
pub struct TestSshConnectionResponse {
    /// Whether the connection and authentication succeeded.
    pub success: bool,
    /// A human-readable outcome description.
    pub message: String,
}

/// Handles `POST /api/ssh-targets/{id}/test-connection` — connects, verifies the pinned host key,
/// authenticates, and disconnects, without running anything.
pub(crate) async fn test_ssh_target_connection(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let target = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can test this SSH target",
    )
    .await?;
    let credential = SshCredential::find_by_id(target.credential_id)
        .one(&state.db)
        .await?
        .ok_or(AppError::Internal)?;

    let spec = match crate::ssh::SshConnectionSpec::from_target_and_credential(
        &state.cipher,
        &target,
        &credential,
    ) {
        Ok(spec) => spec,
        // An unpinned target (`AppError::InvalidInput`) is exactly the kind of "why it can't be
        // tested" fact this endpoint exists to report, not a malformed *request* — the request
        // (a bare target id) was perfectly well-formed.
        Err(AppError::InvalidInput(message)) => {
            return Ok(Json(TestSshConnectionResponse {
                success: false,
                message,
            }));
        }
        Err(err) => return Err(err),
    };

    match crate::ssh::test_connection(&spec, SSH_PROBE_TIMEOUT).await {
        Ok(()) => Ok(Json(TestSshConnectionResponse {
            success: true,
            message: "Connected and authenticated successfully".to_owned(),
        })),
        Err(e) => Ok(Json(TestSshConnectionResponse {
            success: false,
            message: e.to_string(),
        })),
    }
}

/// Payload for `POST /api/ssh-targets/fetch-fingerprint`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchFingerprintPayload {
    /// Hostname or IP address to connect to.
    pub host: String,
    /// TCP port. Defaults to `22`.
    pub port: Option<i32>,
}

/// The result of a fingerprint fetch — always `200`, matching [`TestSshConnectionResponse`]'s
/// contract.
#[derive(Serialize)]
pub struct FetchFingerprintResponse {
    /// Whether a host key was successfully observed.
    pub success: bool,
    /// The observed fingerprint, `SHA256:<base64>`, when `success` is `true`.
    pub fingerprint: Option<String>,
    /// A human-readable failure description, when `success` is `false`.
    pub message: Option<String>,
}

/// Handles `POST /api/ssh-targets/fetch-fingerprint` — the one step in this deployment's
/// trust-on-first-use model: connects to a bare `host:port` (no target needs to exist yet), records
/// whatever host key it offers, and disconnects without authenticating.
pub(crate) async fn fetch_ssh_host_fingerprint(
    Extension(key): Extension<api_key::Model>,
    StrictJson(payload): StrictJson<FetchFingerprintPayload>,
) -> Result<impl IntoResponse, AppError> {
    guard_ssh_manage_standing(&key)?;
    let host = require_non_empty(&payload.host, "host is required")?;
    let port = validate_port(payload.port.unwrap_or(22))?;

    match crate::ssh::fetch_host_key_fingerprint(&host, port, SSH_PROBE_TIMEOUT).await {
        Ok(fingerprint) => Ok(Json(FetchFingerprintResponse {
            success: true,
            fingerprint: Some(fingerprint),
            message: None,
        })),
        Err(e) => Ok(Json(FetchFingerprintResponse {
            success: false,
            fingerprint: None,
            message: Some(e.to_string()),
        })),
    }
}

// ─────────────────────────────────────────────────────────────
// SSH target permissions
// ─────────────────────────────────────────────────────────────

/// Payload for granting or updating target permissions for an API key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSshTargetPermissionPayload {
    /// API key ID to grant rights to.
    pub api_key_id: Uuid,
    /// Whether the key can assign this target to its hooks.
    pub can_use_in_hook: bool,
}

/// View of an assigned target permission.
#[derive(Serialize)]
pub struct SshTargetPermissionView {
    /// The API key ID.
    pub api_key_id: Uuid,
    /// The API key's name, resolved for display.
    pub api_key_name: String,
    /// Whether the key can use this target in hooks.
    pub can_use_in_hook: bool,
    /// Grant timestamp.
    #[serde(with = "crate::time_serde")]
    pub created_at: time::PrimitiveDateTime,
}

/// Handles `GET /api/ssh-targets/{id}/permissions`.
pub(crate) async fn list_ssh_target_permissions(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let _target = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can view target permissions",
    )
    .await?;

    let rows = ApiKeySshTargetPermission::find()
        .filter(api_key_ssh_target_permission::Column::SshTargetId.eq(id))
        .find_also_related(ApiKey)
        .all(&state.db)
        .await?;

    let views = rows
        .into_iter()
        .map(|(perm, key_model)| SshTargetPermissionView {
            api_key_id: perm.api_key_id,
            api_key_name: key_model.map_or_else(|| "(unknown)".to_owned(), |k| k.name),
            can_use_in_hook: perm.can_use_in_hook,
            created_at: perm.created_at,
        })
        .collect::<Vec<_>>();

    Ok(Json(views))
}

/// Handles `POST /api/ssh-targets/{id}/permissions`.
pub(crate) async fn grant_ssh_target_permission(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<GrantSshTargetPermissionPayload>,
) -> Result<impl IntoResponse, AppError> {
    let target = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can manage target permissions",
    )
    .await?;

    let (target_key_name, target_is_master): (String, bool) =
        ApiKey::find_by_id(payload.api_key_id)
            .select_only()
            .columns([api_key::Column::Name, api_key::Column::IsMaster])
            .into_tuple()
            .one(&state.db)
            .await?
            .ok_or_else(|| {
                AppError::InvalidInput("api_key_id does not name an existing API key".to_owned())
            })?;
    if super::keys::key_visibility(&state.db, &key, payload.api_key_id)
        .await?
        .is_none()
    {
        return Err(AppError::InvalidInput(
            "api_key_id does not name an existing API key".to_owned(),
        ));
    }
    if target_is_master {
        return Err(AppError::InvalidInput(
            "Cannot configure M:N permissions on a master key".to_owned(),
        ));
    }

    let now = crate::time_serde::now_utc();
    let existing = ApiKeySshTargetPermission::find_by_id((payload.api_key_id, id))
        .one(&state.db)
        .await?;

    let perm_model = if let Some(m) = existing {
        let mut active: api_key_ssh_target_permission::ActiveModel = m.into();
        active.can_use_in_hook = Set(payload.can_use_in_hook);
        active.update(&state.db).await?
    } else {
        let active = api_key_ssh_target_permission::ActiveModel {
            api_key_id: Set(payload.api_key_id),
            ssh_target_id: Set(id),
            can_use_in_hook: Set(payload.can_use_in_hook),
            created_at: Set(now),
        };
        active.insert(&state.db).await?
    };

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_TARGET_PERMISSION_GRANT",
        Some(target.name.clone()),
        Some(format!(
            "Set can_use_in_hook={} for key {} on target {}",
            payload.can_use_in_hook,
            format_reference(&target_key_name, payload.api_key_id),
            format_reference(&target.name, id)
        )),
    )
    .await?;

    Ok(Json(SshTargetPermissionView {
        api_key_id: perm_model.api_key_id,
        api_key_name: target_key_name,
        can_use_in_hook: perm_model.can_use_in_hook,
        created_at: perm_model.created_at,
    }))
}

/// Handles `DELETE /api/ssh-targets/{id}/permissions/{api_key_id}`.
pub(crate) async fn revoke_ssh_target_permission(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath((id, api_key_id)): StrictPath<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let target = load_managed_ssh_target(
        &state.db,
        &key,
        id,
        "Only master or the target owner can manage target permissions",
    )
    .await?;

    ApiKeySshTargetPermission::delete_by_id((api_key_id, id))
        .exec(&state.db)
        .await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "SSH_TARGET_PERMISSION_REVOKE",
        Some(target.name.clone()),
        Some(format!(
            "Revoked SSH target permission for key {} on target {}",
            api_key_id,
            format_reference(&target.name, id)
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_port_range() {
        assert!(validate_port(1).is_ok());
        assert!(validate_port(22).is_ok());
        assert!(validate_port(65535).is_ok());
        assert!(validate_port(0).is_err());
        assert!(validate_port(65536).is_err());
        assert!(validate_port(-1).is_err());
    }

    #[test]
    fn validates_host_key_fingerprint_shape() {
        assert!(validate_host_key_fingerprint("SHA256:abcDEF12+/34").is_ok());
        assert!(validate_host_key_fingerprint("MD5:aa:bb:cc").is_err());
        assert!(validate_host_key_fingerprint("SHA256:").is_err());
        assert!(validate_host_key_fingerprint("not-a-fingerprint").is_err());
        assert!(validate_host_key_fingerprint("SHA256:has space").is_err());
    }

    #[test]
    fn effective_secret_seals_clears_or_keeps() {
        let cipher = SecretCipher::Plaintext;
        // Supplied: sealed fresh, and recoverable.
        let sealed = effective_sealed_secret(&cipher, Some("hunter2"), None).unwrap();
        assert_eq!(cipher.open(sealed.as_deref().unwrap()).unwrap(), "hunter2");
        // Empty string: cleared.
        assert_eq!(
            effective_sealed_secret(&cipher, Some(""), sealed.as_deref()).unwrap(),
            None
        );
        // Absent: existing value kept untouched.
        assert_eq!(
            effective_sealed_secret(&cipher, None, sealed.as_deref()).unwrap(),
            sealed
        );
    }
}
