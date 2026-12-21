//! API key lifecycle, identity, and per-hook grants.
//!
//! Holds `GET /api/auth/me` as well as key CRUD, because the coupling audit showed the two share
//! their view types: [`HookPermissionView`] and `load_hook_permissions` are used by the identity
//! response and by the key listing alike, and "what does this key hold" is the same question in
//! both. Splitting them would have put one type in a module and its only two callers in another.
//!
//! Also holds the §6 cascade: deleting a key walks its subtree, inventories everything those keys
//! own, and refuses until the caller resolves each entity explicitly.
//!
//! # Why the §4 key-visibility helpers live here rather than in [`super::guards`]
//!
//! `guards.rs` is one module because `RBAC_MODEL.md`'s rules are cross-cutting and splitting one by
//! caller would put a single sentence of the specification in three files. §4's *key-subtree*
//! visibility is the one part that does not fit that argument: it is consulted by exactly one domain
//! — this one — and `KeyVisibility`, `descendant_key_ids`, `managed_hook_ids`, `key_visibility` and
//! `load_administrable_key` form a closed cluster calling only each other. Moving them therefore
//! cannot scatter a rule; it just puts it where its only consumer is.
//!
//! All five are **module-private**, which is what makes "only this domain uses it" a fact the
//! compiler checks rather than a claim in a comment. If a second domain ever needs one, the build
//! breaks and the choice becomes explicit: widen the visibility and accept that it is cross-domain
//! after all, or move the cluster back. Both are better than it drifting.

use axum::{
    Extension,
    extract::{Json, State},
    response::IntoResponse,
};

use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, Condition, EntityTrait, JoinType, QueryFilter, QueryOrder, QuerySelect,
    RelationTrait, TransactionTrait,
    sea_query::{Expr, OnConflict},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::entities::{
    api_key, api_key::HmacMode, api_key_hook_permission, hook, prelude::*, ssh_credential,
    ssh_target,
};
use crate::error::AppError;
use crate::extract::{OptionalStrictJson, StrictJson, StrictPath};
use crate::middleware::ClientIp;
use crate::state::AppState;

use super::guards::{
    guard_canonical_v1_for_key_management, guard_delegated_hook_grant,
    guard_hook_manage_conjunction, guard_master_for_privileged_hook,
    guard_master_self_edit_is_bound_ips_only, guard_master_to_administer,
    guard_master_to_grant_scopes, has_permission_admin_standing, hook_permission,
    is_permission_reduction, refuse_master_lifecycle_action,
};
use super::support::{
    create_audit_log, describe_hmac_mode, format_reference, generate_random_key, hash_key,
    mint_signing_pair, non_empty, resolve_hook, select_col, select_cols, soft_delete_hooks_where,
    validate_bound_ips, validate_concurrency,
};

// ─────────────────────────────────────────────────────────────
// §4 key-subtree visibility
// ─────────────────────────────────────────────────────────────
//
// "How much of *another key* may this caller see" — see the module header for why these are here
// and not in `guards.rs`, and `AGENT.MD` §0 for the boundary it draws.
//
// They are authorization logic and are held to `guards.rs`'s discipline regardless of which file
// they sit in: each returns `Result<_, AppError>`, none writes anything, and the `None`/`404` answer
// is §4's oracle discipline — it must be indistinguishable from what a nonexistent id produces, so
// every caller propagates it unchanged rather than turning it into a `403`.
//
// §4's *hook* visibility deliberately stayed in `guards.rs`: three domains consult it.

/// How much of a key another key is entitled to see (`RBAC_MODEL.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyVisibility {
    /// **Own subtree.** "A parent sees its own key subtree in full, minus raw secrets — its
    /// daughters, their granted rights, and their bound IPs." Also covers the caller itself.
    Full,
    /// **Shared resource, minimal form.** "A parent sees, in minimal form only, any key holding a
    /// permission row on a resource it manages: id, name, and that key's rights on that resource
    /// alone. Global flags, bound IPs, and unrelated resource memberships remain hidden."
    ///
    /// The sentence that gives this scope its shape is the next one: "A single shared resource must
    /// never become a keyhole into another parent's whole configuration."
    Minimal,
}

/// Every key descended from `root`, transitively, **excluding `root` itself**.
///
/// Breadth-first over `parent_key_id`, one indexed query per level rather than one per key. The
/// `seen` set is not an optimization: `parent_key_id` carries no database-level constraint
/// preventing a cycle (see the migration's note on why there is no FK), and a cycle here would spin
/// forever inside a request handler.
async fn descendant_key_ids(
    db: &sea_orm::DatabaseConnection,
    root: Uuid,
) -> Result<std::collections::HashSet<Uuid>, AppError> {
    let mut seen: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut frontier = vec![root];

    while !frontier.is_empty() {
        let children = select_cols::<ApiKey, Uuid>(
            db,
            api_key::Column::Id,
            api_key::Column::ParentKeyId.is_in(frontier),
        )
        .await?;

        frontier = children
            .into_iter()
            .filter(|id| *id != root && seen.insert(*id))
            .collect();
    }

    Ok(seen)
}

/// The hooks this key holds a `can_manage` row on — the resources whose *other* holders it is
/// entitled to see in minimal form.
async fn managed_hook_ids(
    db: &sea_orm::DatabaseConnection,
    key_id: Uuid,
) -> Result<std::collections::HashSet<Uuid>, AppError> {
    Ok(select_cols::<ApiKeyHookPermission, Uuid>(
        db,
        api_key_hook_permission::Column::HookId,
        Condition::all()
            .add(api_key_hook_permission::Column::ApiKeyId.eq(key_id))
            .add(api_key_hook_permission::Column::CanManage.eq(true)),
    )
    .await?
    .into_iter()
    .collect())
}

/// How much of `target_id` the caller may see, or `None` for "not visible at all".
///
/// `None` is the answer that has to be handled carefully by every caller: under §4's oracle
/// discipline it must produce exactly what a nonexistent id produces, never a `403` that confirms
/// the id is real.
pub(super) async fn key_visibility(
    db: &sea_orm::DatabaseConnection,
    caller: &api_key::Model,
    target_id: Uuid,
) -> Result<Option<KeyVisibility>, AppError> {
    // "Master: full visibility over all keys, resources, dispatch targets, and configuration."
    if caller.is_master || caller.id == target_id {
        return Ok(Some(KeyVisibility::Full));
    }

    // Own subtree, transitively. Note this reads `parent_key_id` for *visibility scoping*, which is
    // the one use R3 explicitly sanctions — "`parent_key_id` exists solely for cascading deletion
    // and visibility scoping" — and never to decide whether an action is permitted.
    if descendant_key_ids(db, caller.id)
        .await?
        .contains(&target_id)
    {
        return Ok(Some(KeyVisibility::Full));
    }

    // Shared resource: does the target hold a row on any hook the caller manages?
    let managed = managed_hook_ids(db, caller.id).await?;
    if !managed.is_empty()
        && select_col::<ApiKeyHookPermission, Uuid>(
            db,
            api_key_hook_permission::Column::Id,
            Condition::all()
                .add(api_key_hook_permission::Column::ApiKeyId.eq(target_id))
                .add(api_key_hook_permission::Column::HookId.is_in(managed)),
        )
        .await?
        .is_some()
    {
        return Ok(Some(KeyVisibility::Minimal));
    }

    Ok(None)
}

/// Loads a key the caller is entitled to *administer*, or `404`.
///
/// Administering the key entity — updating, deleting, rotating it — needs
/// [`KeyVisibility::Full`]: the caller's own subtree, or master. A key met only through a shared
/// resource is visible in minimal form and is **not** administrable; §4 gives that scope precisely
/// "id, name, and that key's rights on that resource alone", which is a window, not a handle.
///
/// Every refusal is `404`, matching what a key id that does not exist produces. A `403` here would
/// turn `PUT /api/keys/{uuid}` into a key-enumeration oracle for any `can_manage_keys` holder.
async fn load_administrable_key(
    db: &sea_orm::DatabaseConnection,
    caller: &api_key::Model,
    id: Uuid,
) -> Result<api_key::Model, AppError> {
    let target = ApiKey::find_by_id(id)
        .one(db)
        .await?
        .ok_or(AppError::NotFound)?;
    if let Some(KeyVisibility::Full) = key_visibility(db, caller, target.id).await? {
        Ok(target)
    } else {
        tracing::warn!(
            key = %caller.prefix,
            target = %id,
            "§4: key outside the caller's administrable scope; refused as nonexistent"
        );
        Err(AppError::NotFound)
    }
}

// ─────────────────────────────────────────────────────────────
// Auth
// ─────────────────────────────────────────────────────────────

/// A single hook permission grant, as reported to the caller.
#[derive(Serialize)]
pub struct HookPermissionView {
    /// Hook ID.
    pub hook_id: Uuid,
    /// Hook name.
    pub hook_name: String,
    /// Whether the key may execute the hook.
    pub can_execute: bool,
    /// Whether the key may edit or delete the hook.
    pub can_manage: bool,
    /// Whether the key may read the hook's execution records.
    ///
    /// Reported so a caller can tell why it can or cannot see history without guessing. The
    /// dashboard renders it as a `V` badge alongside `X` and `M`, and the §4 status split depends on
    /// callers being able to read their own rows: a `403` rather than a `404` on a manage route is
    /// only non-leaking because `GET /api/auth/me` already told the caller what it holds.
    pub can_view_execution: bool,
}

/// Flags serialized as top-level fields on the enclosing response.
#[derive(Serialize)]
pub struct KeyManagementScopes {
    /// Global key management scope.
    pub can_manage_keys: bool,
    /// Global hook creation scope.
    pub can_manage_hooks: bool,
    /// Global SSH management scope.
    pub can_manage_ssh: bool,
}

/// Identity and permission payload returned to the client.
#[derive(Serialize)]
pub struct MeResponse {
    /// API Key ID.
    pub id: Uuid,
    /// Key name.
    pub name: String,
    /// First 8 characters of the key, for display.
    pub prefix: String,
    /// Public key identifier used for signature auth, if this key has one.
    pub key_id: Option<String>,
    /// Signature verification mode this key's requests are checked under.
    pub hmac_mode: HmacMode,
    /// Configured `CANONICAL_V1` template override, or `None` for the service-wide default. Always
    /// `None` while `can_manage_keys` is `true` — see `guards::guard_canonical_v1_for_key_management`.
    pub canonical_template: Option<String>,
    /// Bound CIDRs.
    pub bound_ips: Option<String>,
    /// Simultaneous execution budget.
    pub max_concurrent_jobs: i32,
    /// Master status.
    pub is_master: bool,
    /// Global management scopes.
    #[serde(flatten)]
    pub management_scopes: KeyManagementScopes,
    /// Granular per-hook permissions.
    pub hook_permissions: Vec<HookPermissionView>,
    /// Whether this deployment can actually reach a hook set to `auth_mode = NONE` keylessly — see
    /// `system::SettingsResponse::keyless_hooks_allowed`, which this mirrors. Surfaced here too
    /// (not only in `GET /api/settings`, master-only) because a non-master `can_manage_hooks`
    /// holder still needs this fact to decide whether offering `NONE` in the hook-creation form
    /// means anything on this deployment.
    pub keyless_hooks_allowed: bool,
}

async fn load_hook_permission_rows(
    db: &sea_orm::DatabaseConnection,
    key_ids: &[Uuid],
) -> Result<std::collections::HashMap<Uuid, Vec<HookPermissionView>>, AppError> {
    if key_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let rows: Vec<(Uuid, Uuid, bool, bool, bool, String)> = ApiKeyHookPermission::find()
        .select_only()
        .columns([
            api_key_hook_permission::Column::ApiKeyId,
            api_key_hook_permission::Column::HookId,
            api_key_hook_permission::Column::CanExecute,
            api_key_hook_permission::Column::CanManage,
            api_key_hook_permission::Column::CanViewExecution,
        ])
        .column(hook::Column::Name)
        .join(
            JoinType::InnerJoin,
            api_key_hook_permission::Relation::Hook.def(),
        )
        .filter(api_key_hook_permission::Column::ApiKeyId.is_in(key_ids.iter().copied()))
        .into_tuple()
        .all(db)
        .await?;

    let mut by_key: std::collections::HashMap<Uuid, Vec<HookPermissionView>> =
        std::collections::HashMap::new();
    for (api_key_id, hook_id, can_execute, can_manage, can_view_execution, hook_name) in rows {
        by_key
            .entry(api_key_id)
            .or_default()
            .push(HookPermissionView {
                hook_id,
                hook_name,
                can_execute,
                can_manage,
                can_view_execution,
            });
    }
    Ok(by_key)
}

/// Builds the per-hook permission views for one key.
pub(crate) async fn load_hook_permissions(
    db: &sea_orm::DatabaseConnection,
    key_id: Uuid,
) -> Result<Vec<HookPermissionView>, AppError> {
    Ok(load_hook_permission_rows(db, &[key_id])
        .await?
        .remove(&key_id)
        .unwrap_or_default())
}

/// Handles `GET /api/auth/me` — the identity and scope payload the SPA renders its tabs from.
pub(crate) async fn get_me(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    let hook_permissions = load_hook_permissions(&state.db, key.id).await?;

    Ok(Json(MeResponse {
        id: key.id,
        name: key.name,
        prefix: key.prefix,
        key_id: key.key_id,
        hmac_mode: key.hmac_mode,
        canonical_template: key.canonical_template,
        bound_ips: key.bound_ips,
        max_concurrent_jobs: key.max_concurrent_jobs,
        is_master: key.is_master,
        management_scopes: KeyManagementScopes {
            can_manage_keys: key.can_manage_keys,
            can_manage_hooks: key.can_manage_hooks,
            can_manage_ssh: key.can_manage_ssh,
        },
        hook_permissions,
        keyless_hooks_allowed: !state.config.require_signed_requests,
    }))
}

// ─────────────────────────────────────────────────────────────
// Admin CRUD — API keys
// ─────────────────────────────────────────────────────────────

/// Payload for creating an API key.
///
/// Carries **no `is_master` field**, per `RBAC_MODEL.md` §5: master status is not settable through
/// any endpoint, and the only key that ever holds it is the one [`crate::main`] mints at bootstrap
/// against an empty table.
///
/// `deny_unknown_fields` is what turns that omission into an actual refusal rather than a silent
/// one. Serde ignores unknown fields by default, so without it `{"name":"x","is_master":true}`
/// would return `200` and a perfectly ordinary key — leaving the caller believing it had minted a
/// master, and leaving an operator reading the audit log with no record that anyone tried. Strict
/// deserialization makes the attempt an explicit `400` naming the field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApiKeyPayload {
    /// Human-readable name.
    pub name: String,
    /// Comma-separated CIDR allowlist.
    pub bound_ips: Option<String>,
    /// Simultaneous execution budget. Defaults to 10.
    pub max_concurrent_jobs: Option<i32>,
    /// Signature verification mode. `CANONICAL_V1` is the only accepted value; present so a client
    /// can state its intent explicitly, but there is nothing else to select.
    ///
    /// **Fixed for the key's entire life.** Set here or never; `UpdateApiKeyPayload` carries no
    /// `hmac_mode` field at all, so there is no request that can change it later.
    pub hmac_mode: Option<HmacMode>,
    /// Override of the `CANONICAL_V1` canonical string this key signs over. Omit (or send `null`)
    /// for the service-wide default, `{method}\n{path}\n{timestamp}\n{body}`.
    ///
    /// **Refused outright when `can_manage_keys` is also requested** — see
    /// `guards::guard_canonical_v1_for_key_management`. Unlike `hmac_mode`, this field **is**
    /// mutable later through `UpdateApiKeyPayload`, for any key that is not (and does not become) a
    /// `can_manage_keys` holder.
    pub canonical_template: Option<String>,
    /// Global key-management scope.
    pub can_manage_keys: Option<bool>,
    /// Global hook-creation scope.
    pub can_manage_hooks: Option<bool>,
    /// Global SSH-management scope.
    pub can_manage_ssh: Option<bool>,
    /// Whether to mint a `key_id` + `signing_secret` pair for this key at all. Defaults to `true`
    /// (every key minted this way until now). Set `false` for a plain `X-API-Key`-only credential
    /// that never signs — the standard-API-key-only mode `key_id`'s own doc comment already
    /// anticipated ("`None` only for keys issued before signing secrets existed"): this is simply
    /// the create-time path back to that shape, rather than something reachable only by predating a
    /// feature. **Refused (`400`) together with `can_manage_keys = true`**: such a key must always
    /// sign (`middleware::authenticate_bearer_key`), so it cannot be minted with nothing to sign
    /// with.
    pub generate_signing_secret: Option<bool>,
}

/// Response after creating an API key — the only time the secrets are ever available.
#[derive(Serialize)]
pub struct CreateApiKeyResponse {
    /// Internal UUID.
    pub id: Uuid,
    /// The raw key string. Shown once; only its hash is stored.
    pub plaintext_key: String,
    /// Public key identifier, for display and log correlation. Not a secret, and not a credential:
    /// it stays retrievable from `GET /api/keys` afterwards and is never sent as an auth header.
    /// `None` when `generate_signing_secret: false` was requested — a plain bearer-only key.
    pub key_id: Option<String>,
    /// The HMAC signing secret. Shown **once**; only its encrypted form is stored, and no endpoint
    /// will ever return it again. `POST /api/keys/{id}/regenerate-secret` is the only way to obtain
    /// a new one — including a bearer-only key's *first* one, minted after the fact. `None` for the
    /// same reason as `key_id`.
    pub signing_secret: Option<String>,
    /// Key name.
    pub name: String,
    /// Bound CIDRs.
    pub bound_ips: Option<String>,
}

/// Public-safe summary of an API key. Deliberately omits `key_hash`: the hash of a live secret has
/// no reason to leave the server, even for a trusted admin UI.
#[derive(Serialize)]
pub struct ApiKeySummary {
    /// Key ID.
    pub id: Uuid,
    /// Key name.
    pub name: String,
    /// First 8 characters of the plaintext key, for display.
    pub prefix: String,
    /// Public key identifier used for signature auth. Safe to display — it is not a credential.
    /// `None` for keys issued before signature auth existed; rotating mints one.
    pub key_id: Option<String>,
    /// Whether a signing secret exists for this key. The secret itself is deliberately absent:
    /// it left the server once, at creation, and no listing will ever hand it back.
    pub has_signing_secret: bool,
    /// Signature verification mode.
    pub hmac_mode: HmacMode,
    /// Configured `CANONICAL_V1` template override, or `None` for the service-wide default.
    pub canonical_template: Option<String>,
    /// Bound CIDRs.
    pub bound_ips: Option<String>,
    /// Simultaneous execution budget.
    pub max_concurrent_jobs: i32,
    /// Master flag.
    pub is_master: bool,
    /// Global management scopes.
    #[serde(flatten)]
    pub management_scopes: KeyManagementScopes,
    /// The key that created this one, for display only. `RBAC_MODEL.md` R3: "Rights are never
    /// derived from key lineage" — this is shown so an operator can see the key tree, never
    /// consulted by any guard. `None` for the bootstrap master and every key issued before lineage
    /// was recorded. Deliberately absent from [`MinimalApiKeyView`]: §4's shared-resource scope
    /// discloses only "id, name, and that key's rights on that resource alone", and lineage is not
    /// on that list.
    pub parent_key_id: Option<Uuid>,
    /// Creation timestamp.
    #[serde(with = "crate::time_serde")]
    pub created_at: time::PrimitiveDateTime,
    /// Per-hook permissions held by this key.
    pub hook_permissions: Vec<HookPermissionView>,
}

/// Builds the public-safe summary for a single key, shared by every endpoint that returns key
/// details so the shape stays consistent.
/// The minimal form §4 permits a parent to see of a key it meets only through a shared resource:
/// "id, name, and that key's rights on that resource alone."
///
/// A separate type rather than an `ApiKeySummary` with fields blanked out, so that adding a field
/// to the full summary cannot silently widen this one. The compiler has to be told, every time.
#[derive(Serialize)]
pub struct MinimalApiKeyView {
    /// Key ID.
    pub id: Uuid,
    /// Key name.
    pub name: String,
    /// This key's rights **on the shared hooks only** — never its other memberships.
    pub hook_permissions: Vec<HookPermissionView>,
    /// Marks the entry as abridged, so a client can tell "no global scopes" from "not shown".
    /// Without it a minimal view is indistinguishable from a key that genuinely holds nothing.
    pub partial: bool,
}

/// One entry in a key listing, at whichever detail §4 entitles the caller to.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ApiKeyView {
    /// Own subtree, or master.
    Full(Box<ApiKeySummary>),
    /// Met only through a shared resource.
    Minimal(MinimalApiKeyView),
}

pub(crate) async fn build_api_key_summary(
    db: &sea_orm::DatabaseConnection,
    model: api_key::Model,
) -> Result<ApiKeySummary, AppError> {
    let hook_permissions = load_hook_permissions(db, model.id).await?;
    Ok(api_key_summary(model, hook_permissions))
}

fn api_key_summary(
    model: api_key::Model,
    hook_permissions: Vec<HookPermissionView>,
) -> ApiKeySummary {
    ApiKeySummary {
        id: model.id,
        name: model.name,
        prefix: model.prefix,
        key_id: model.key_id,
        has_signing_secret: model.signing_secret.is_some(),
        hmac_mode: model.hmac_mode,
        canonical_template: model.canonical_template,
        bound_ips: model.bound_ips,
        max_concurrent_jobs: model.max_concurrent_jobs,
        is_master: model.is_master,
        management_scopes: KeyManagementScopes {
            can_manage_keys: model.can_manage_keys,
            can_manage_hooks: model.can_manage_hooks,
            can_manage_ssh: model.can_manage_ssh,
        },
        parent_key_id: model.parent_key_id,
        created_at: model.created_at,
        hook_permissions,
    }
}

fn mint_bearer_credential() -> (String, String, String) {
    let plaintext_key = generate_random_key();
    let key_hash = hash_key(&plaintext_key);
    let prefix = plaintext_key.chars().take(8).collect();
    (plaintext_key, key_hash, prefix)
}

enum RotationKind {
    Full,
    BearerOnly,
    SigningOnly,
}

async fn rotate_key_material(
    state: &AppState,
    caller: &api_key::Model,
    client_ip: std::net::IpAddr,
    id: Uuid,
    kind: RotationKind,
) -> Result<axum::response::Response, AppError> {
    if !caller.is_master && !caller.can_manage_keys {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }
    let action = match kind {
        RotationKind::Full => "rotate",
        RotationKind::BearerOnly | RotationKind::SigningOnly => "regenerate",
    };
    let target = load_administrable_key(&state.db, caller, id).await?;
    guard_master_to_administer(caller, &target, action)?;
    refuse_master_lifecycle_action(&target, action)?;
    let reference = format_reference(&target.name, id);
    let name = target.name.clone();

    let mut active: api_key::ActiveModel = target.into();
    let bearer = (!matches!(kind, RotationKind::SigningOnly)).then(|| {
        let (plaintext_key, key_hash, prefix) = mint_bearer_credential();
        active.key_hash = Set(key_hash);
        active.prefix = Set(prefix);
        plaintext_key
    });
    let signing = if matches!(kind, RotationKind::BearerOnly) {
        None
    } else {
        let (key_id, signing_secret, sealed_secret) = mint_signing_pair(&state.cipher)?;
        active.key_id = Set(Some(key_id.clone()));
        active.signing_secret = Set(Some(sealed_secret));
        Some((key_id, signing_secret))
    };
    active.updated_at = Set(crate::time_serde::now_utc());
    active.update(&state.db).await?;

    let (audit_action, detail, response) = match (bearer, signing) {
        (Some(plaintext_key), Some((key_id, signing_secret))) => (
            "KEY_ROTATE",
            format!("Rotated secret for key {reference}"),
            Json(RotateKeyResponse {
                id,
                plaintext_key,
                key_id,
                signing_secret,
            })
            .into_response(),
        ),
        (Some(plaintext_key), None) => (
            "KEY_REGENERATE_KEY",
            format!(
                "Regenerated the bearer API key for {reference}; its signing secret is unchanged"
            ),
            Json(RegenerateKeyResponse { id, plaintext_key }).into_response(),
        ),
        (None, Some((key_id, signing_secret))) => (
            "KEY_REGENERATE_SECRET",
            format!(
                "Regenerated the signing secret for {reference}; its bearer API key is unchanged"
            ),
            Json(RegenerateSecretResponse {
                id,
                key_id,
                signing_secret,
            })
            .into_response(),
        ),
        (None, None) => return Err(AppError::Internal),
    };

    create_audit_log(
        &state.db,
        caller,
        client_ip,
        audit_action,
        Some(name),
        Some(detail),
    )
    .await?;
    Ok(response)
}

/// Handles `POST /api/keys`.
pub(crate) async fn create_api_key(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateApiKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_keys {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }

    // Checked before any field validation, for the same reason `run_as_user` is in the hook
    // handlers: an escalation attempt must surface as `403` rather than be masked by a `400` about
    // some unrelated field in the same payload.
    guard_master_to_grant_scopes(
        &key,
        payload.can_manage_keys,
        payload.can_manage_hooks,
        payload.can_manage_ssh,
    )?;

    // A `can_manage_keys` holder must always sign (`middleware::authenticate_bearer_key`), so it
    // cannot be minted with nothing to sign with. Checked ahead of the other field validation,
    // alongside the guard above, for the same "authorization-shaped refusals surface first" reason.
    let wants_signing_pair = payload.generate_signing_secret.unwrap_or(true);
    if payload.can_manage_keys.unwrap_or(false) && !wants_signing_pair {
        return Err(AppError::InvalidInput(
            "can_manage_keys requires a signing secret: generate_signing_secret cannot be false \
             for a key that manages other keys, since such a key must always sign."
                .to_owned(),
        ));
    }

    // Computed here, ahead of the other field validation below, so the mandatory-CANONICAL_V1
    // guard can run in the same "authorization before validation" position as the guard above —
    // and so it is set exactly once, since `hmac_mode` is immutable from here on.
    let hmac_mode = payload.hmac_mode.unwrap_or_default();
    let canonical_template = payload.canonical_template.clone().filter(|s| !s.is_empty());
    guard_canonical_v1_for_key_management(
        payload.can_manage_keys.unwrap_or(false),
        hmac_mode,
        canonical_template.as_deref(),
    )?;

    if let Some(bound_ips) = &payload.bound_ips {
        validate_bound_ips(bound_ips)?;
    }
    let max_concurrent_jobs = payload.max_concurrent_jobs.unwrap_or(10);
    validate_concurrency(max_concurrent_jobs)?;

    let (plaintext_key, key_hash, prefix) = mint_bearer_credential();
    // `None` all around for a bearer-only key — the same shape `key_id`'s doc comment already
    // describes for "keys issued before signing secrets existed", now reachable by request instead
    // of only by predating the feature.
    let (key_id, signing_secret, sealed_secret) = if wants_signing_pair {
        mint_signing_pair(&state.cipher).map(|(a, b, c)| (Some(a), Some(b), Some(c)))?
    } else {
        (None, None, None)
    };
    let id = Uuid::new_v4();
    let now = crate::time_serde::now_utc();

    let model = api_key::ActiveModel {
        id: Set(id),
        key_hash: Set(key_hash),
        name: Set(payload.name.clone()),
        prefix: Set(prefix),
        key_id: Set(key_id.clone()),
        signing_secret: Set(sealed_secret),
        hmac_mode: Set(hmac_mode),
        canonical_template: Set(canonical_template),
        bound_ips: Set(payload.bound_ips.clone()),
        max_concurrent_jobs: Set(max_concurrent_jobs),
        // Hard-wired, not read from the payload. There is no field to read, and the database's
        // `master_marker` unique index would reject the row even if there were.
        is_master: Set(false),
        // Lineage and ownership both start at the creator. They may diverge later — master can
        // reassign ownership (§3) — but lineage never changes, because §6's cascade has to be able
        // to answer "which keys came from this one" long after custody has moved.
        parent_key_id: Set(Some(key.id)),
        can_manage_keys: Set(payload.can_manage_keys.unwrap_or(false)),
        can_manage_hooks: Set(payload.can_manage_hooks.unwrap_or(false)),
        can_manage_ssh: Set(payload.can_manage_ssh.unwrap_or(false)),
        created_at: Set(now),
        updated_at: Set(now),
    };
    ApiKey::insert(model).exec(&state.db).await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "KEY_CREATE",
        Some(payload.name.clone()),
        Some(format!(
            "Created key {} ({})",
            format_reference(&payload.name, id),
            if wants_signing_pair {
                describe_hmac_mode(hmac_mode).to_owned()
            } else {
                "bearer-only, no signing secret".to_owned()
            }
        )),
    )
    .await?;

    Ok(Json(CreateApiKeyResponse {
        id,
        plaintext_key,
        key_id,
        signing_secret,
        name: payload.name,
        bound_ips: payload.bound_ips,
    }))
}

/// Handles `GET /api/keys`.
pub(crate) async fn list_api_keys(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_keys {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }

    // §4. Previously this returned a full `ApiKeySummary` — global flags, `bound_ips`, and every
    // hook membership — for *every key in the deployment* to any `can_manage_keys` holder. One
    // shared hook was enough to read another parent's entire configuration, which is precisely the
    // "keyhole" §4 names.
    let (subtree, managed, shared_holders, query) = if key.is_master {
        (
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            ApiKey::find(),
        )
    } else {
        let subtree = descendant_key_ids(&state.db, key.id).await?;
        let managed = managed_hook_ids(&state.db, key.id).await?;
        let shared_holders: std::collections::HashSet<Uuid> = if managed.is_empty() {
            std::collections::HashSet::new()
        } else {
            select_cols::<ApiKeyHookPermission, Uuid>(
                &state.db,
                api_key_hook_permission::Column::ApiKeyId,
                api_key_hook_permission::Column::HookId.is_in(managed.iter().copied()),
            )
            .await?
            .into_iter()
            .collect()
        };
        let visible_ids: std::collections::HashSet<Uuid> = [key.id]
            .into_iter()
            .chain(subtree.iter().copied())
            .chain(shared_holders.iter().copied())
            .collect();
        (
            subtree,
            managed,
            shared_holders,
            ApiKey::find().filter(api_key::Column::Id.is_in(visible_ids)),
        )
    };
    let keys = query
        .order_by_asc(api_key::Column::CreatedAt)
        .all(&state.db)
        .await?;

    let target_key_ids: Vec<Uuid> = keys.iter().map(|m| m.id).collect();
    let mut permissions_by_key = load_hook_permission_rows(&state.db, &target_key_ids).await?;

    let mut views = Vec::with_capacity(keys.len());
    for model in keys {
        if key.is_master || model.id == key.id || subtree.contains(&model.id) {
            let hook_permissions = permissions_by_key.remove(&model.id).unwrap_or_default();
            views.push(ApiKeyView::Full(Box::new(api_key_summary(
                model,
                hook_permissions,
            ))));
        } else if shared_holders.contains(&model.id) {
            let perms = permissions_by_key
                .remove(&model.id)
                .unwrap_or_default()
                .into_iter()
                .filter(|p| managed.contains(&p.hook_id))
                .collect();
            views.push(ApiKeyView::Minimal(MinimalApiKeyView {
                id: model.id,
                name: model.name,
                hook_permissions: perms,
                partial: true,
            }));
        }
    }
    Ok(Json(views))
}

/// Payload for updating an existing API key. Excludes `is_master`: promoting or demoting master
/// status is deliberately not exposed through a generic update endpoint (`RBAC_MODEL.md` §5).
///
/// Strict for the same reason as [`CreateApiKeyPayload`] — an `is_master` here must be refused
/// aloud, not dropped on the floor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateApiKeyPayload {
    /// New name.
    pub name: Option<String>,
    /// New bound CIDRs.
    pub bound_ips: Option<String>,
    /// New concurrency budget.
    pub max_concurrent_jobs: Option<i32>,
    // No `hmac_mode`, deliberately. It is fixed at creation and immutable for the rest of the key's
    // life — see the module note on `CreateApiKeyPayload`'s `hmac_mode` field for why. Removed from
    // the payload type rather than accepted-and-ignored, for the same reason `is_master` is absent:
    // `deny_unknown_fields` above is what turns an attempt to change it into a `400` naming the
    // field, instead of a silently no-op `200` that leaves the caller believing it took effect.
    /// New `CANONICAL_V1` template override. Send `""` to reset to the service-wide default;
    /// omitting the field leaves the current value untouched. Refused (`400`) if the *effective*
    /// `can_manage_keys` (this payload's, else the target's current value) is `true` — see
    /// `guards::guard_canonical_v1_for_key_management`.
    pub canonical_template: Option<String>,
    /// New key-management scope.
    pub can_manage_keys: Option<bool>,
    /// New hook-creation scope.
    pub can_manage_hooks: Option<bool>,
    /// New SSH-management scope.
    pub can_manage_ssh: Option<bool>,
}

/// Handles `PUT /api/keys/{id}`.
pub(crate) async fn update_api_key(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpdateApiKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_keys {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }

    let target = load_administrable_key(&state.db, &key, id).await?;

    // Editing a master key is master-only: `bound_ips` alone would otherwise let a key manager
    // widen (or strand) the network binding of the system's root credential.
    guard_master_to_administer(&key, &target, "update")?;
    // ...and even for the master itself, `bound_ips` is the *only* field it reaches.
    guard_master_self_edit_is_bound_ips_only(&key, &target, &payload)?;
    // `UpdateApiKeyPayload` deliberately carries no `is_master` field, so promotion is impossible
    // through this route regardless; the other global scopes still need the gate.
    guard_master_to_grant_scopes(
        &key,
        payload.can_manage_keys,
        payload.can_manage_hooks,
        payload.can_manage_ssh,
    )?;

    // The *effective* can_manage_keys after this update, against the target's current — and, since
    // `hmac_mode` is immutable, permanent — signature mode. An omitted `can_manage_keys` in the
    // payload means "leave it as it is", so the target's own current value is the fallback rather
    // than `false`; using `false` here would let this guard be bypassed by simply not mentioning
    // the field on a key that already (illegitimately) held both.
    let effective_can_manage_keys = payload.can_manage_keys.unwrap_or(target.can_manage_keys);
    // Same "effective" reasoning for `canonical_template`: the payload's, if it named one
    // (non-empty), else whatever the target already has.
    let effective_canonical_template = super::support::effective_optional_str(
        payload.canonical_template.as_deref(),
        target.canonical_template.as_deref(),
    );
    guard_canonical_v1_for_key_management(
        effective_can_manage_keys,
        target.hmac_mode,
        effective_canonical_template,
    )?;

    if let Some(bound_ips) = &payload.bound_ips {
        validate_bound_ips(bound_ips)?;
    }
    if let Some(jobs) = payload.max_concurrent_jobs {
        validate_concurrency(jobs)?;
    }

    let mut active: api_key::ActiveModel = target.into();
    macro_rules! set_if_some {
        ($field:ident, $val:expr) => {
            if let Some(v) = $val {
                active.$field = Set(v);
            }
        };
    }
    set_if_some!(name, payload.name);
    set_if_some!(bound_ips, payload.bound_ips.map(Some));
    set_if_some!(max_concurrent_jobs, payload.max_concurrent_jobs);
    set_if_some!(
        canonical_template,
        payload.canonical_template.map(non_empty)
    );
    set_if_some!(can_manage_keys, payload.can_manage_keys);
    set_if_some!(can_manage_hooks, payload.can_manage_hooks);
    set_if_some!(can_manage_ssh, payload.can_manage_ssh);
    active.updated_at = Set(crate::time_serde::now_utc());
    let updated = active.update(&state.db).await?;

    // Uses the post-update name: if this call renamed the key, that is what a reader will
    // recognize it by later.
    let reference = format_reference(&updated.name, id);
    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "KEY_UPDATE",
        Some(updated.name.clone()),
        Some(format!("Updated key {reference}")),
    )
    .await?;

    Ok(Json(build_api_key_summary(&state.db, updated).await?))
}

/// One entity a key subtree owns, as reported by the pre-flight inventory (`RBAC_MODEL.md` §6:
/// "type, id, name, and current owner").
#[derive(Serialize)]
pub struct OwnedEntity {
    /// What kind of thing this is: `"hook"`, `"ssh_target"`, or `"ssh_credential"`.
    #[serde(rename = "type")]
    pub entity_type: &'static str,
    /// The entity's id, and the key a resolution is addressed to.
    pub id: Uuid,
    /// Human-readable name, so an operator can decide without a second lookup.
    pub name: String,
    /// The key inside the doomed subtree that currently owns it.
    pub current_owner: Uuid,
}

/// One key scheduled for deletion by the cascade.
#[derive(Serialize)]
pub struct DoomedKey {
    /// Key id.
    pub id: Uuid,
    /// Key name.
    pub name: String,
}

/// What the caller wants done with one inventoried entity.
///
/// Externally tagged on `action` so the two arms read as `{"action":"delete"}` and
/// `{"action":"reassign","to":"<key-id>"}`. There is deliberately no "leave it" arm: §6 requires
/// every entity to carry an *explicit* resolution, and "do nothing" would silently orphan it —
/// which is the outcome the inventory exists to prevent.
#[derive(Deserialize, Clone, Copy)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntityResolution {
    /// Move the entity to the trash. Soft, like every other deletion in this service, so execution
    /// history survives and the 92-day purge remains the only thing that destroys it.
    Delete,
    /// Hand the entity to another key, which must exist and must not itself be in the subtree.
    Reassign {
        /// The new owner.
        to: Uuid,
    },
}

/// Optional body for `DELETE /api/keys/{id}`, carrying the resolution map on resubmission.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeleteApiKeyPayload {
    /// One entry per inventoried entity, keyed by its id. Partial maps are refused.
    #[serde(default)]
    pub resolutions: std::collections::HashMap<Uuid, EntityResolution>,
}

/// The machine-readable half of the refusal §6 specifies, merged into the `409 Conflict` body.
///
/// Carries no `error` field: the human-readable sentence is
/// [`AppError::ConflictWithDetails::message`], which renders it into the same `error` key every
/// other refusal in the service uses. Keeping the message out of this struct is what stops the two
/// from drifting into a body with two summaries, or none.
///
/// These fields land at the **top level** of the response — `{"error":…, "subtree":[…],
/// "inventory":[…]}` — because `AppError` merges an object `details` into the envelope rather than
/// nesting it. That wire shape predates this refactor and is asserted by
/// `s6_deletion_is_refused_until_every_owned_entity_is_resolved`.
#[derive(Serialize)]
pub(crate) struct InventoryRefusalDetails {
    /// Every key the cascade would remove, so the caller sees the true blast radius rather than
    /// just the id it named.
    subtree: Vec<DoomedKey>,
    /// Everything owned by any key in that subtree, each needing an explicit resolution.
    inventory: Vec<OwnedEntity>,
}

/// Walks the subtree rooted at `root` and collects everything any key in it owns.
///
/// §6 is specific that the walk covers "the entire subtree being deleted", not just the named key.
/// A daughter's hooks have to appear, or they are stranded silently — which is the failure the
/// inventory exists to prevent, and the one a naive "what does *this* key own" query produces.
pub(crate) async fn collect_subtree_inventory(
    db: &sea_orm::DatabaseConnection,
    root: Uuid,
) -> Result<(Vec<Uuid>, Vec<DoomedKey>, Vec<OwnedEntity>), AppError> {
    let mut subtree = vec![root];
    subtree.extend(descendant_key_ids(db, root).await?);

    let doomed = ApiKey::find()
        .select_only()
        .columns([api_key::Column::Id, api_key::Column::Name])
        .filter(api_key::Column::Id.is_in(subtree.iter().copied()))
        .order_by_asc(api_key::Column::CreatedAt)
        .into_tuple::<(Uuid, String)>()
        .all(db)
        .await?
        .into_iter()
        .map(|(id, name)| DoomedKey { id, name })
        .collect();

    // Soft-deleted hooks are included on purpose. A hook in the trash is still recoverable and
    // still owned; letting the cascade leave it ownerless would quietly make it master-only
    // forever, which is a decision the operator never made.
    let mut inventory: Vec<OwnedEntity> = Hook::find()
        .select_only()
        .columns([
            hook::Column::Id,
            hook::Column::Name,
            hook::Column::OwnerKeyId,
        ])
        .filter(hook::Column::OwnerKeyId.is_in(subtree.iter().copied()))
        .order_by_asc(hook::Column::Name)
        .into_tuple::<(Uuid, String, Option<Uuid>)>()
        .all(db)
        .await?
        .into_iter()
        .filter_map(|(id, name, owner_key_id)| {
            owner_key_id.map(|current_owner| OwnedEntity {
                entity_type: "hook",
                id,
                name,
                current_owner,
            })
        })
        .collect();

    inventory.extend(
        SshTarget::find()
            .select_only()
            .columns([
                ssh_target::Column::Id,
                ssh_target::Column::Name,
                ssh_target::Column::OwnerKeyId,
            ])
            .filter(ssh_target::Column::OwnerKeyId.is_in(subtree.iter().copied()))
            .order_by_asc(ssh_target::Column::Name)
            .into_tuple::<(Uuid, String, Option<Uuid>)>()
            .all(db)
            .await?
            .into_iter()
            .filter_map(|(id, name, owner_key_id)| {
                owner_key_id.map(|current_owner| OwnedEntity {
                    entity_type: "ssh_target",
                    id,
                    name,
                    current_owner,
                })
            }),
    );

    inventory.extend(
        SshCredential::find()
            .select_only()
            .columns([
                ssh_credential::Column::Id,
                ssh_credential::Column::Name,
                ssh_credential::Column::OwnerKeyId,
            ])
            .filter(ssh_credential::Column::OwnerKeyId.is_in(subtree.iter().copied()))
            .order_by_asc(ssh_credential::Column::Name)
            .into_tuple::<(Uuid, String, Option<Uuid>)>()
            .all(db)
            .await?
            .into_iter()
            .filter_map(|(id, name, owner_key_id)| {
                owner_key_id.map(|current_owner| OwnedEntity {
                    entity_type: "ssh_credential",
                    id,
                    name,
                    current_owner,
                })
            }),
    );

    Ok((subtree, doomed, inventory))
}

async fn validate_reassignments(
    db: &sea_orm::DatabaseConnection,
    caller: &api_key::Model,
    subtree: &[Uuid],
    resolutions: &std::collections::HashMap<Uuid, EntityResolution>,
) -> Result<(), AppError> {
    // Validate every reassignment *before* applying any of them, so a bad target in the middle of
    // the map cannot leave the subtree half-resolved and half-deleted.
    let doomed_ids: std::collections::HashSet<Uuid> = subtree.iter().copied().collect();
    let mut reassignments = Vec::new();
    let mut target_ids = std::collections::HashSet::new();
    for (&entity_id, resolution) in resolutions {
        if let &EntityResolution::Reassign { to } = resolution {
            if doomed_ids.contains(&to) {
                return Err(AppError::InvalidInput(format!(
                    "cannot reassign '{entity_id}' to '{to}': that key is inside the subtree being deleted"
                )));
            }
            target_ids.insert(to);
            reassignments.push((entity_id, to));
        }
    }
    if target_ids.is_empty() {
        return Ok(());
    }

    let existing_ids: std::collections::HashSet<Uuid> = select_cols::<ApiKey, Uuid>(
        db,
        api_key::Column::Id,
        api_key::Column::Id.is_in(target_ids),
    )
    .await?
    .into_iter()
    .collect();
    // Match `KeyVisibility::Full` scope (`caller.id` or `descendant_key_ids`) for non-master
    // callers, computed once to avoid both N+1 queries and per-target timing differences.
    // Out-of-scope targets return the exact same error as nonexistent keys (§4 oracle discipline).
    let visible_ids: Option<std::collections::HashSet<Uuid>> = if caller.is_master {
        None
    } else {
        let mut allowed = descendant_key_ids(db, caller.id).await?;
        allowed.insert(caller.id);
        Some(allowed)
    };
    for (entity_id, to) in reassignments {
        let exists = existing_ids.contains(&to);
        let in_scope = visible_ids
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&to));
        if !exists || !in_scope {
            if exists {
                tracing::warn!(
                    key = %caller.prefix,
                    target = %to,
                    "§4: reassignment target outside the caller's full-visibility scope; refused as nonexistent"
                );
            }
            return Err(AppError::InvalidInput(format!(
                "cannot reassign '{entity_id}' to '{to}': no such API key"
            )));
        }
    }

    Ok(())
}

#[derive(Default)]
struct KeyDeletionResolutionCounts {
    deleted_hooks: u64,
    reassigned_hooks: u64,
    deleted_targets: u64,
    reassigned_targets: u64,
    deleted_credentials: u64,
    reassigned_credentials: u64,
}

async fn apply_key_deletion_resolutions(
    txn: &sea_orm::DatabaseTransaction,
    caller_id: Uuid,
    inventory: &[OwnedEntity],
    resolutions: &std::collections::HashMap<Uuid, EntityResolution>,
) -> Result<KeyDeletionResolutionCounts, AppError> {
    let now = crate::time_serde::now_utc();
    let entity_meta: std::collections::HashMap<Uuid, (&'static str, &str)> = inventory
        .iter()
        .map(|e| (e.id, (e.entity_type, e.name.as_str())))
        .collect();

    let mut hooks_to_delete: Vec<Uuid> = Vec::new();
    let mut hooks_by_assignee: std::collections::HashMap<Uuid, Vec<Uuid>> =
        std::collections::HashMap::new();
    let mut targets_to_delete: Vec<(Uuid, &str)> = Vec::new();
    let mut targets_by_assignee: std::collections::HashMap<Uuid, Vec<Uuid>> =
        std::collections::HashMap::new();
    let mut creds_to_delete: Vec<(Uuid, &str)> = Vec::new();
    let mut creds_by_assignee: std::collections::HashMap<Uuid, Vec<Uuid>> =
        std::collections::HashMap::new();

    for (entity_id, resolution) in resolutions {
        let Some(&(entity_type, name)) = entity_meta.get(entity_id) else {
            continue;
        };
        match (entity_type, resolution) {
            ("hook", EntityResolution::Delete) => hooks_to_delete.push(*entity_id),
            ("hook", EntityResolution::Reassign { to }) => {
                hooks_by_assignee.entry(*to).or_default().push(*entity_id);
            }
            ("ssh_target", EntityResolution::Delete) => targets_to_delete.push((*entity_id, name)),
            ("ssh_target", EntityResolution::Reassign { to }) => {
                targets_by_assignee.entry(*to).or_default().push(*entity_id);
            }
            ("ssh_credential", EntityResolution::Delete) => {
                creds_to_delete.push((*entity_id, name));
            }
            ("ssh_credential", EntityResolution::Reassign { to }) => {
                creds_by_assignee.entry(*to).or_default().push(*entity_id);
            }
            _ => {}
        }
    }

    let mut counts = KeyDeletionResolutionCounts::default();

    if !hooks_to_delete.is_empty() {
        counts.deleted_hooks =
            soft_delete_hooks_where(txn, caller_id, now, hook::Column::Id.is_in(hooks_to_delete))
                .await?;
    }
    for (to, hook_ids) in hooks_by_assignee {
        counts.reassigned_hooks += Hook::update_many()
            .col_expr(hook::Column::OwnerKeyId, Expr::value(Some(to)))
            .col_expr(hook::Column::UpdatedAt, Expr::value(now))
            .filter(hook::Column::Id.is_in(hook_ids))
            .exec(txn)
            .await?
            .rows_affected;
    }

    if !targets_to_delete.is_empty() || !targets_by_assignee.is_empty() {
        let (deleted_targets, reassigned_targets) =
            apply_ssh_target_resolutions(txn, now, &targets_to_delete, targets_by_assignee).await?;
        counts.deleted_targets = deleted_targets;
        counts.reassigned_targets = reassigned_targets;
    }

    if !creds_to_delete.is_empty() || !creds_by_assignee.is_empty() {
        let (deleted_credentials, reassigned_credentials) =
            apply_ssh_credential_resolutions(txn, now, &creds_to_delete, creds_by_assignee).await?;
        counts.deleted_credentials = deleted_credentials;
        counts.reassigned_credentials = reassigned_credentials;
    }

    Ok(counts)
}

async fn apply_ssh_target_resolutions(
    txn: &sea_orm::DatabaseTransaction,
    now: time::PrimitiveDateTime,
    targets_to_delete: &[(Uuid, &str)],
    targets_by_assignee: std::collections::HashMap<Uuid, Vec<Uuid>>,
) -> Result<(u64, u64), AppError> {
    let mut deleted = 0u64;
    if !targets_to_delete.is_empty() {
        for &(target_id, target_name) in targets_to_delete {
            Hook::update_many()
                .col_expr(hook::Column::IsActive, Expr::value(false))
                .col_expr(
                    hook::Column::DisabledReason,
                    Expr::value(Some(format!("SSH target '{target_name}' was deleted"))),
                )
                .col_expr(hook::Column::SshTargetId, Expr::value(Option::<Uuid>::None))
                .col_expr(hook::Column::UpdatedAt, Expr::value(now))
                .filter(hook::Column::SshTargetId.eq(target_id))
                .exec(txn)
                .await?;
        }
        let target_ids: Vec<Uuid> = targets_to_delete.iter().map(|&(id, _)| id).collect();
        deleted = SshTarget::delete_many()
            .filter(ssh_target::Column::Id.is_in(target_ids))
            .exec(txn)
            .await?
            .rows_affected;
    }

    let mut reassigned = 0u64;
    for (to, target_ids) in targets_by_assignee {
        reassigned += SshTarget::update_many()
            .col_expr(ssh_target::Column::OwnerKeyId, Expr::value(Some(to)))
            .col_expr(ssh_target::Column::UpdatedAt, Expr::value(now))
            .filter(ssh_target::Column::Id.is_in(target_ids))
            .exec(txn)
            .await?
            .rows_affected;
    }

    Ok((deleted, reassigned))
}

async fn apply_ssh_credential_resolutions(
    txn: &sea_orm::DatabaseTransaction,
    now: time::PrimitiveDateTime,
    creds_to_delete: &[(Uuid, &str)],
    creds_by_assignee: std::collections::HashMap<Uuid, Vec<Uuid>>,
) -> Result<(u64, u64), AppError> {
    let mut deleted = 0u64;
    if !creds_to_delete.is_empty() {
        for &(cred_id, cred_name) in creds_to_delete {
            let blocking = SshTarget::find()
                .select_only()
                .column(ssh_target::Column::Name)
                .filter(ssh_target::Column::CredentialId.eq(cred_id))
                .into_tuple::<String>()
                .all(txn)
                .await?;
            if !blocking.is_empty() {
                return Err(AppError::Conflict(format!(
                    "Cannot delete SSH credential '{cred_name}': still used by target(s): {}",
                    blocking.join(", ")
                )));
            }
        }
        let cred_ids: Vec<Uuid> = creds_to_delete.iter().map(|&(id, _)| id).collect();
        deleted = SshCredential::delete_many()
            .filter(ssh_credential::Column::Id.is_in(cred_ids))
            .exec(txn)
            .await?
            .rows_affected;
    }

    let mut reassigned = 0u64;
    for (to, cred_ids) in creds_by_assignee {
        reassigned += SshCredential::update_many()
            .col_expr(ssh_credential::Column::OwnerKeyId, Expr::value(Some(to)))
            .col_expr(ssh_credential::Column::UpdatedAt, Expr::value(now))
            .filter(ssh_credential::Column::Id.is_in(cred_ids))
            .exec(txn)
            .await?
            .rows_affected;
    }

    Ok((deleted, reassigned))
}

/// Handles `DELETE /api/keys/{id}` — cascading deletion with the §6 pre-flight inventory.
///
/// # Two-step by design
///
/// The first request is a question, not a command. If the subtree owns anything, the service
/// refuses with `409` and the full inventory; the caller resubmits with a resolution for every
/// listed entity. §6 requires that shape because the alternative — deleting and letting the
/// resources fall where they may — violates "data is never destroyed implicitly" in one direction
/// and silently strands resources in the other.
///
/// A subtree owning nothing deletes in one request, as before.
///
/// # Why the resolution map must be total
///
/// "Deletion executes only when every entity in the inventory carries an explicit resolution;
/// partial maps are refused." A partial map is almost always a stale one — the caller resolved the
/// inventory it was shown, and something was created in between. Applying it would delete the keys
/// and orphan whatever arrived late, which is precisely the outcome this whole mechanism exists to
/// make impossible.
pub(crate) async fn delete_api_key(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    OptionalStrictJson(payload): OptionalStrictJson<DeleteApiKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    if !key.is_master && !key.can_manage_keys {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }
    if id == key.id {
        return Err(AppError::Forbidden("Cannot delete yourself".to_owned()));
    }

    // Fetched before deleting (rather than relying on rows_affected) so the name is still
    // available for the audit entry below.
    let target = load_administrable_key(&state.db, &key, id).await?;
    guard_master_to_administer(&key, &target, "delete")?;
    refuse_master_lifecycle_action(&target, "delete")?;
    let reference = format_reference(&target.name, id);
    let name = target.name.clone();

    let (subtree, doomed, inventory) = collect_subtree_inventory(&state.db, id).await?;

    // A resolution naming something not in the inventory is a mistake worth surfacing rather than
    // ignoring: it usually means the caller is replaying a map built against a different subtree.
    let inventoried: std::collections::HashSet<Uuid> = inventory.iter().map(|e| e.id).collect();
    if let Some(stray) = payload
        .resolutions
        .keys()
        .find(|k| !inventoried.contains(k))
    {
        return Err(AppError::InvalidInput(format!(
            "resolution supplied for '{stray}', which this key subtree does not own"
        )));
    }

    let unresolved_count = inventory
        .iter()
        .filter(|e| !payload.resolutions.contains_key(&e.id))
        .count();
    if unresolved_count > 0 {
        tracing::info!(
            key = %key.prefix,
            target = %target.prefix,
            owned = inventory.len(),
            unresolved = unresolved_count,
            "§6: key deletion refused pending an ownership resolution map"
        );

        let details = serde_json::to_value(InventoryRefusalDetails {
            subtree: doomed,
            inventory,
        })
        .map_err(|e| {
            // Unreachable in practice — both fields are plain `Serialize` structs of owned data —
            // but serialising is fallible and `AGENT.MD` forbids unwrapping on a request path.
            tracing::error!("Failed to serialise the §6 inventory refusal: {e}");
            AppError::Internal
        })?;

        return Err(AppError::ConflictWithDetails {
            message: format!(
                "Deletion refused: this key subtree owns {} entit{} with no resolution. Resubmit \
                 with a 'resolutions' map naming, for every id below, either \
                 {{\"action\":\"delete\"}} or {{\"action\":\"reassign\",\"to\":\"<key-id>\"}}.",
                unresolved_count,
                if unresolved_count == 1 { "y" } else { "ies" }
            ),
            details,
        });
    }

    validate_reassignments(&state.db, &key, &subtree, &payload.resolutions).await?;

    let txn = state.db.begin().await?;
    let counts =
        apply_key_deletion_resolutions(&txn, key.id, &inventory, &payload.resolutions).await?;

    // The cascade itself. Permission rows follow via the schema's existing `ON DELETE CASCADE`, and
    // `executions.api_key_id` is `ON DELETE SET NULL`, so run history survives its author — which
    // is what makes the audit trail worth keeping.
    let result = ApiKey::delete_many()
        .filter(api_key::Column::Id.is_in(subtree.iter().copied()))
        .exec(&txn)
        .await?;
    if result.rows_affected == 0 {
        return Err(AppError::NotFound);
    }
    txn.commit().await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "KEY_DELETE",
        Some(name),
        Some(format!(
            "Deleted key {reference} and {} descendant key(s); {} hook(s) reassigned, {} hook(s) moved to the trash; {} SSH target(s) reassigned, {} deleted; {} SSH credential(s) reassigned, {} deleted",
            subtree.len().saturating_sub(1),
            counts.reassigned_hooks,
            counts.deleted_hooks,
            counts.reassigned_targets,
            counts.deleted_targets,
            counts.reassigned_credentials,
            counts.deleted_credentials,
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// Response after rotating an API key's secrets.
#[derive(Serialize)]
pub struct RotateKeyResponse {
    /// Internal UUID.
    pub id: Uuid,
    /// The new plaintext key. Shown only once — only its hash is stored.
    pub plaintext_key: String,
    /// The new public key identifier.
    pub key_id: String,
    /// The new HMAC signing secret. Shown only once.
    pub signing_secret: String,
}

/// Handles `POST /api/keys/{id}/rotate` — issues a new secret, immediately invalidating the old
/// one (its hash is overwritten, not kept alongside).
pub(crate) async fn rotate_api_key(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    rotate_key_material(&state, &key, client_ip.0, id, RotationKind::Full).await
}

/// Response after regenerating only an API key's bearer credential.
#[derive(Serialize)]
pub struct RegenerateKeyResponse {
    /// Internal UUID.
    pub id: Uuid,
    /// The new plaintext `X-API-Key`. Shown only once — only its hash is stored.
    pub plaintext_key: String,
}

/// Handles `POST /api/keys/{id}/regenerate-key` — issues a new bearer `X-API-Key`, leaving the
/// signing pair (`key_id` + `signing_secret`) untouched.
///
/// Distinct from [`rotate_api_key`] (`POST /api/keys/{id}/rotate`), which replaces *both* halves at
/// once, and from [`regenerate_secret`] below, its narrower counterpart on the other half. A caller
/// signing with the old secret keeps working immediately after this — only the header value
/// changes — which is the point of splitting it out: "this specific credential string leaked" and
/// "this key may be compromised, replace everything" are different incidents with different blast
/// radii, and forcing the wider one every time either happens means re-provisioning every
/// integration that relies on the (unaffected) signing secret for no reason.
pub(crate) async fn regenerate_key(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    rotate_key_material(&state, &key, client_ip.0, id, RotationKind::BearerOnly).await
}

/// Response after regenerating only an API key's HMAC signing pair.
#[derive(Serialize)]
pub struct RegenerateSecretResponse {
    /// Internal UUID.
    pub id: Uuid,
    /// The new public key identifier.
    pub key_id: String,
    /// The new HMAC signing secret. Shown only once.
    pub signing_secret: String,
}

/// Handles `POST /api/keys/{id}/regenerate-secret` — issues a new `key_id` + `signing_secret` pair,
/// leaving the bearer `X-API-Key` untouched.
///
/// [`regenerate_key`]'s mirror image, and [`rotate_api_key`]'s other narrower counterpart. A caller
/// presenting the existing `X-API-Key` unsigned (or signed with the *new* secret once it has it)
/// keeps working; only a caller still signing with the old secret is cut over. `key_id` is
/// regenerated alongside the secret rather than held fixed, matching how the pair is minted
/// everywhere else (creation, full rotation) — the two have shared a lifecycle since
/// [`crate::api::support::mint_signing_pair`] was introduced, and giving this one endpoint a
/// different rule would be a special case with no benefit: `key_id` is a display identifier, not a
/// credential, so nothing depends on it surviving a secret regeneration.
pub(crate) async fn regenerate_secret(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    rotate_key_material(&state, &key, client_ip.0, id, RotationKind::SigningOnly).await
}

/// Input for granting a key rights over a hook.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookPermInput {
    /// Target hook, by UUID *or* name (a plain string, so a name here never trips Axum's
    /// deserialization). Provide this or `hook_name`, not both.
    pub hook_id: Option<String>,
    /// Target hook, by name. Equivalent to putting a name in `hook_id`; kept as a separate field
    /// for callers that prefer an explicit one.
    pub hook_name: Option<String>,
    /// Permission to execute the hook.
    pub can_execute: bool,
    /// Permission to manage the hook.
    pub can_manage: bool,
    /// Permission to read the hook's execution records.
    ///
    /// `#[serde(default)]` rather than a required field, and the default is `false`. A client
    /// written before this verb existed sends a body without it and must keep working — and must
    /// keep working by granting *less*, never more. Defaulting to `true` would have meant every
    /// pre-existing integration silently started handing out history access on its next grant.
    ///
    /// Note this makes an omitted field indistinguishable from an explicit `false`, which is correct
    /// for a grant endpoint that writes the whole row: `POST` here is "these are the rights", not
    /// "change these rights".
    #[serde(default)]
    pub can_view_execution: bool,
}

/// Handles `POST /api/keys/{id}/permissions` — grants or updates one key's rights over one hook.
pub(crate) async fn update_key_hook_permissions(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<HookPermInput>,
) -> Result<impl IntoResponse, AppError> {
    // Both halves of R2, as far as they can be known before the payload is parsed: the global flag,
    // and a manage row on *some* hook. Which hook is not known yet, so
    // `guard_hook_manage_conjunction` re-asks the second half against the resolved hook below.
    // A caller failing this can pass neither, which is what makes refusing here safe rather than
    // merely early — and it must happen before the `find_by_id`, or the endpoint reports `404` for
    // a key id that does not exist and `403` for one that does.
    if !has_permission_admin_standing(&state.db, &key).await? {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }

    // Permission routes accept a *minimally* visible target too, and must: §4's shared-resource
    // scope exists so a parent managing a hook can see who else holds rights on it, and R6 lets it
    // revoke them. Administering the key *entity* still needs full visibility
    // ([`load_administrable_key`]); this is administering one row of a hook it manages.
    let (target_name, target_is_master): (String, bool) = ApiKey::find_by_id(id)
        .select_only()
        .columns([api_key::Column::Name, api_key::Column::IsMaster])
        .into_tuple()
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    if key_visibility(&state.db, &key, id).await?.is_none() {
        return Err(AppError::NotFound);
    }
    if target_is_master {
        return Err(AppError::InvalidInput(
            "Cannot configure M:N permissions on a master key".to_owned(),
        ));
    }

    let identifier = match (payload.hook_id.as_deref(), payload.hook_name.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(AppError::InvalidInput(
                "Provide either hook_id or hook_name, not both".to_owned(),
            ));
        }
        (None, None) => {
            return Err(AppError::InvalidInput(
                "Either hook_id or hook_name is required".to_owned(),
            ));
        }
        (Some(v), None) | (None, Some(v)) => v,
    };
    let hook_model = resolve_hook(&state.db, identifier).await?;

    // **R6 endpoint parity.** A `POST` that only turns verbs *off* reaches the same end state as
    // `DELETE .../permissions/{hook}`, so the model classifies it as a revocation "regardless of
    // which endpoint it arrives at". Holding the two routes to different standards achieves
    // nothing: the stricter one is one request away from being routed around.
    let existing = hook_permission(&state.db, id, hook_model.id).await?;
    let reduction = is_permission_reduction(
        existing.as_ref(),
        payload.can_execute,
        payload.can_manage,
        payload.can_view_execution,
    );

    if key.is_master {
        // Master bypasses both R1 and R2.
    } else if reduction {
        // R6: manage authority on the resource is the whole requirement. The revoker need not hold
        // the verb being removed, and self-revocation is permitted — reducing your own row cannot
        // raise anyone's authority, so there is nothing for it to prove.
        guard_hook_manage_conjunction(&state.db, &key, hook_model.id).await?;
    } else {
        // R7: R1 and R2 together. Self-granting is refused outright rather than left to R1 to
        // reduce to a no-op — the intent is escalation even when the arithmetic happens to fail,
        // and it deserves its own audit line and its own message.
        if id == key.id {
            tracing::warn!(
                key = %key.prefix,
                hook = %hook_model.name,
                "Non-master key attempted to grant itself hook permissions"
            );
            return Err(AppError::Forbidden(
                "Only master API keys can grant themselves hook permissions".to_owned(),
            ));
        }
        guard_delegated_hook_grant(
            &state.db,
            &key,
            &hook_model,
            payload.can_execute,
            payload.can_manage,
            payload.can_view_execution,
        )
        .await?;
    }

    if !key.is_master {
        // Rights over a *privileged* hook are the elevation itself, so distributing them stays
        // master-only even for a caller who legitimately manages the hook and holds both verbs.
        guard_master_for_privileged_hook(&key, &hook_model, "grant permissions on")?;
    }

    upsert_hook_permission(&state.db, id, hook_model.id, &payload).await?;

    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "KEY_PERM_UPDATE",
        Some(hook_model.name.clone()),
        Some(format!(
            "Updated permissions for key {}",
            format_reference(&target_name, id)
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::OK)
}

async fn upsert_hook_permission(
    db: &sea_orm::DatabaseConnection,
    id: Uuid,
    hook_id: Uuid,
    payload: &HookPermInput,
) -> Result<(), AppError> {
    let perm = api_key_hook_permission::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(id),
        hook_id: Set(hook_id),
        can_execute: Set(payload.can_execute),
        can_manage: Set(payload.can_manage),
        can_view_execution: Set(payload.can_view_execution),
        created_at: Set(crate::time_serde::now_utc()),
    };
    ApiKeyHookPermission::insert(perm)
        .on_conflict(
            OnConflict::columns([
                api_key_hook_permission::Column::ApiKeyId,
                api_key_hook_permission::Column::HookId,
            ])
            // Every verb the payload carries must appear here. A column left out of this list is
            // silently unwritable on any *update* — the insert path would set it and the conflict
            // path would leave the old value, so revoking it through this endpoint would appear to
            // succeed and change nothing.
            .update_columns([
                api_key_hook_permission::Column::CanExecute,
                api_key_hook_permission::Column::CanManage,
                api_key_hook_permission::Column::CanViewExecution,
            ])
            .to_owned(),
        )
        .exec_without_returning(db)
        .await?;

    Ok(())
}

/// Handles `DELETE /api/keys/{id}/permissions/{hook_identifier}` — removes a key's grant over one
/// hook. The identifier may be the hook's UUID or its name.
pub(crate) async fn revoke_key_hook_permission(
    State(state): State<AppState>,
    Extension(key): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath((id, hook_identifier)): StrictPath<(Uuid, String)>,
) -> Result<impl IntoResponse, AppError> {
    // Same standing check as the grant path, for the same reason: a caller with no administrative
    // role at all must not be able to probe key UUIDs by reading `404` instead of `403`.
    if !has_permission_admin_standing(&state.db, &key).await? {
        return Err(AppError::Forbidden("Permission denied".to_owned()));
    }

    let hook_model = resolve_hook(&state.db, &hook_identifier).await?;

    // **R6, scoped by R2.** Manage authority over this hook is the whole requirement — and under R2
    // that authority is the conjunction, the same bar the grant path applies. What R6 removes,
    // relative to granting, is everything *above* that bar:
    //
    // - **No per-verb proportionality.** The revoker need not hold the verb being removed. Turning a
    //   flag off is a request for `false`, and `false` exceeds nothing, so there is no authority to
    //   prove. Granting needs proof because it can manufacture a capability that was withheld.
    // - **Self-revocation is permitted.** Reducing your own row cannot raise anyone's authority.
    //
    // The two routes must agree about who may act. [`update_key_hook_permissions`] classifies an
    // all-`false` write as a revocation and applies exactly this rule, so neither path can be used
    // to route around the other.
    if !key.is_master {
        guard_hook_manage_conjunction(&state.db, &key, hook_model.id).await?;
    }

    let result = ApiKeyHookPermission::delete_many()
        .filter(
            Condition::all()
                .add(api_key_hook_permission::Column::ApiKeyId.eq(id))
                .add(api_key_hook_permission::Column::HookId.eq(hook_model.id)),
        )
        .exec(&state.db)
        .await?;

    if result.rows_affected == 0 {
        return Err(AppError::NotFound);
    }

    let target_name =
        select_col::<ApiKey, String>(&state.db, api_key::Column::Name, api_key::Column::Id.eq(id))
            .await?
            .ok_or(AppError::NotFound)?;
    create_audit_log(
        &state.db,
        &key,
        client_ip.0,
        "KEY_PERM_REVOKE",
        Some(hook_model.name),
        Some(format!(
            "Revoked permissions for key {}",
            format_reference(&target_name, id)
        )),
    )
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}
