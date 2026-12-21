//! Simply Hook Executor — a secure hook execution daemon.
//!
//! Exposes the Axum router ([`create_app`]), the shared application state, the safe script
//! execution engine, and the background log retention worker. The binary in `main.rs` is a thin
//! wrapper around these pieces so integration tests can drive the exact same router.

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, post, put},
};
use tokio::sync::mpsc;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

/// Hard ceiling on the size of any request body this daemon will buffer, in bytes (3 MiB).
///
/// Applied as an explicit [`DefaultBodyLimit`] over the whole router rather than left to Axum's
/// implicit 2 MiB default, for three reasons:
///
/// - **It is a security boundary, so it should be stated.** Every execute/webhook handler takes the
///   body as [`axum::body::Bytes`] and every admin handler as `Json<T>`; both buffer the entire
///   payload in memory before a handler ever runs. Without a bound, `max_concurrent_jobs` limits
///   concurrent *processes* while doing nothing about concurrent *allocations*.
/// - **It must agree with the signature verification buffer.** `middleware::auth_middleware` reads
///   the raw body to recompute the HMAC and refuses anything larger than this same constant. Two
///   independently-chosen limits would mean a band of sizes accepted by one layer and refused by
///   the other, which is exactly the kind of gap that turns into a parser-differential bug.
/// - **The default is version-dependent.** Axum's built-in limit is a documented default, not a
///   guarantee; pinning it here means an upgrade cannot silently widen the exposure.
///
/// A body over the limit is rejected with `413 Payload Too Large` before it is read to completion.
///
/// 3 MiB was originally the figure converged with `simply_ip_vault`. **It is no longer shared**:
/// that service has since made its ceiling runtime-configurable (`MAX_BODY_SIZE_MIB`, defaulting to
/// 10 MiB) and derives its constant from that default. The divergence is accepted and recorded in
/// `scripts/verify_convergence.sh` — it runs in the conservative direction, and nothing this daemon
/// accepts needs a 10 MiB body. A limit an operator can raise is a limit an operator can raise by
/// mistake.
///
/// It is applied as a single router-wide layer with **no per-route override** — a route permitted to
/// raise it would reintroduce exactly the differential this constant exists to remove, and would do
/// so at whichever route someone judged special enough to deserve the exception.
pub const MAX_REQUEST_BODY_BYTES: usize = 3 * 1024 * 1024;

pub mod api;
pub mod config;
pub mod crypto;
pub mod db;
pub mod entities;
pub mod error;
pub mod executor;
pub mod extract;
pub mod master;
pub mod middleware;
pub mod migration;
pub mod replay;
pub mod retention;
pub mod ssh;
pub mod state;
pub mod time_serde;

use state::AppState;

/// Builds the complete Axum router.
///
/// Every `/api/*` route sits behind [`middleware::auth_middleware`] — a valid `X-API-Key` is always
/// mandatory — **except** the three hook-invocation routes (`POST /api/hooks/{id}/execute`,
/// `POST /api/hooks/{id}/test`, and `POST /webhook/{identifier}`), which sit behind
/// [`middleware::invocation_auth_middleware`] instead: the only routes in this daemon that may
/// authorize a caller presenting no key at all, governed per-hook by `hook::AuthMode`. The public
/// surface beyond that is exactly three things: the static SPA served from `static/`, and the
/// `/health` and `/ready` probes — see [`api::health`] for why those two must not require a
/// credential.
pub fn create_app(state: AppState) -> Router {
    let admin_routes = admin_routes(&state);

    // The two routes that actually run a hook, split from `admin_routes` because they alone may
    // accept a caller presenting no `X-API-Key` at all — see [`middleware::invocation_auth_middleware`].
    // Every other `/api/*` route stays behind the always-mandatory-bearer-key `auth_middleware`
    // above.
    let hook_invocation_routes = Router::new()
        .route(
            "/hooks/{identifier}/execute",
            post(api::execute_hook_endpoint),
        )
        .route("/hooks/{identifier}/test", post(api::test_hook))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::invocation_auth_middleware,
        ));

    let api_routes = admin_routes.merge(hook_invocation_routes);

    // Webhook-facing alias of the execute endpoint, for third-party senders posting their own
    // flat JSON to a fixed URL. Behind the same dual-path middleware as the two routes above, for
    // the same reason: a third-party sender is exactly the caller `HMAC_ONLY` and `NONE` exist for.
    let webhook_routes = Router::new()
        .route("/{identifier}", post(api::webhook_execute))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::invocation_auth_middleware,
        ));

    // Monitoring probes, mounted on the root router *outside* both nests so no `from_fn_with_state`
    // auth layer is in their path. That placement is the mechanism, not a convenience: an
    // orchestrator has no API key, and a liveness check that needs one fails precisely when the
    // credential store is what broke. See [`api::health`] for why liveness and readiness are
    // separate routes rather than one endpoint with a flag.
    //
    // Both are also mounted before the `ServeDir` fallback, so a file that happened to be named
    // `static/health` could never shadow the probe.
    let probe_routes = Router::new()
        .route("/health", get(api::health_check))
        .route("/ready", get(api::readiness_check))
        // `/healthz` and `/readyz` are the Kubernetes-idiomatic spellings and cost nothing to
        // accept; a chart that defaults to one of them works without being edited.
        .route("/healthz", get(api::health_check))
        .route("/readyz", get(api::readiness_check));

    Router::new()
        .fallback_service(ServeDir::new("static"))
        .merge(probe_routes)
        .nest("/api", api_routes)
        .nest("/webhook", webhook_routes)
        // Applied outside the nests so it covers `/api/*`, `/webhook/*`, and the static fallback
        // alike — an unauthenticated POST at the SPA's own path is bounded by the same ceiling as
        // an authenticated one, so the limit cannot be sidestepped by aiming at a route that never
        // reaches the auth middleware.
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn(
            middleware::security_headers_middleware,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn admin_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/me", get(api::get_me))
        // Hooks
        .route("/hooks", post(api::create_hook))
        .route("/hooks", get(api::list_hooks))
        .route("/hooks/{identifier}", get(api::get_hook))
        .route("/hooks/{identifier}", put(api::update_hook))
        // PATCH is accepted as a synonym: every field of `UpdateHookPayload` is already optional,
        // so the handler's semantics are partial-update either way.
        .route(
            "/hooks/{identifier}",
            axum::routing::patch(api::update_hook),
        )
        .route("/hooks/{identifier}", delete(api::delete_hook))
        // Trash management. Both are master-only; see the handlers.
        .route("/hooks/{identifier}/restore", post(api::restore_hook))
        // Hook parameters
        .route(
            "/hooks/{identifier}/parameters",
            get(api::list_hook_parameters),
        )
        .route(
            "/hooks/{identifier}/parameters",
            post(api::create_hook_parameter),
        )
        .route(
            "/hooks/{identifier}/parameters/{param_id}",
            put(api::update_hook_parameter),
        )
        .route(
            "/hooks/{identifier}/parameters/{param_id}",
            delete(api::delete_hook_parameter),
        )
        // API keys
        .route("/keys", post(api::create_api_key))
        .route("/keys", get(api::list_api_keys))
        .route("/keys/{id}", put(api::update_api_key))
        // PATCH as a synonym for PUT, matching the hook routes: every `UpdateApiKeyPayload` field
        // is optional, so the handler is partial-update under either verb.
        .route("/keys/{id}", axum::routing::patch(api::update_api_key))
        .route("/keys/{id}", delete(api::delete_api_key))
        .route("/keys/{id}/rotate", post(api::rotate_api_key))
        .route("/keys/{id}/regenerate-key", post(api::regenerate_key))
        .route("/keys/{id}/regenerate-secret", post(api::regenerate_secret))
        .route(
            "/keys/{id}/permissions",
            post(api::update_key_hook_permissions),
        )
        .route(
            "/keys/{id}/permissions/{hook_identifier}",
            delete(api::revoke_key_hook_permission),
        )
        // Execution history
        .route("/executions", get(api::list_executions))
        .route("/executions", delete(api::purge_executions))
        .route("/executions/{id}", get(api::get_execution))
        .route("/executions/{id}", delete(api::delete_execution))
        // Observability
        .route("/audit-logs", get(api::list_audit_logs))
        .route("/settings", get(api::get_settings))
        // System maintenance
        .route("/system/purge-hooks", post(api::purge_deleted_hooks))
        .merge(ssh_routes())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth_middleware,
        ))
}

fn ssh_routes() -> Router<AppState> {
    Router::new()
        // SSH credentials
        .route("/ssh-credentials", post(api::create_ssh_credential))
        .route("/ssh-credentials", get(api::list_ssh_credentials))
        .route("/ssh-credentials/{id}", get(api::get_ssh_credential))
        .route("/ssh-credentials/{id}", put(api::update_ssh_credential))
        .route("/ssh-credentials/{id}", delete(api::delete_ssh_credential))
        // SSH targets
        .route("/ssh-targets", post(api::create_ssh_target))
        .route("/ssh-targets", get(api::list_ssh_targets))
        // Fixed path ahead of `/{id}` in registration order so it is never shadowed by the dynamic
        // segment — Axum matches static segments first regardless, but the order here documents the
        // intent for a reader.
        .route(
            "/ssh-targets/fetch-fingerprint",
            post(api::fetch_ssh_host_fingerprint),
        )
        .route("/ssh-targets/{id}", get(api::get_ssh_target))
        .route("/ssh-targets/{id}", put(api::update_ssh_target))
        .route("/ssh-targets/{id}", delete(api::delete_ssh_target))
        .route(
            "/ssh-targets/{id}/test-connection",
            post(api::test_ssh_target_connection),
        )
        .route(
            "/ssh-targets/{id}/permissions",
            get(api::list_ssh_target_permissions),
        )
        .route(
            "/ssh-targets/{id}/permissions",
            post(api::grant_ssh_target_permission),
        )
        .route(
            "/ssh-targets/{id}/permissions/{api_key_id}",
            delete(api::revoke_ssh_target_permission),
        )
}

/// Spawns the background log retention worker for `state`.
///
/// Returns the shutdown sender alongside the worker's join handle: dropping the sender asks the
/// worker to stop, and awaiting the handle confirms it has. `main` holds both so graceful
/// shutdown never cuts a sweep off mid-delete.
#[must_use]
pub fn spawn_retention_worker(state: &AppState) -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<()>(1);
    let db = state.db.clone();
    let config = state.config.clone();
    let handle = tokio::spawn(async move {
        retention::run_retention_worker(db, config, rx).await;
    });
    (tx, handle)
}
