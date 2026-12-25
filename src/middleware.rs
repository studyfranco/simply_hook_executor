//! Authentication middleware: API key verification, CIDR binding enforcement, and optional
//! HMAC-SHA256 request signing.

use axum::{body::Body, extract::State, http::Request, middleware::Next, response::Response};
use ipnet::IpNet;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

// Client-address resolution lives in `crate::config` alongside the `TRUSTED_PROXIES` parsing it
// depends on, mirroring the layout of the reference `simply_ip_vault` implementation so the two can
// be diffed against each other.
use crate::config::resolve_client_ip;
// The HMAC itself lives in `crate::crypto`, beside the secret it consumes and the cipher that
// protects that secret at rest. This module decides *when* a signature is required and what a
// caller is told when one fails; it no longer implements the primitive.
use crate::crypto::{
    SIGNATURE_PREFIX, SignatureRejection, canonical_v1_payload, render_canonical_template,
    verify_signature, verify_signature_with_prefix,
};
use crate::entities::hook::{self, AuthMode};
use crate::entities::prelude::ApiKey;
use crate::error::AppError;
use crate::state::AppState;

/// Header carrying the caller's secret key. The single, canonical way a caller identifies itself —
/// every request resolves its key record by hashing this value and matching `api_keys.key_hash`.
const API_KEY_HEADER: &str = "X-API-Key";
/// Header carrying the `sha256=<hex>` request signature. This is the **key-level** signature
/// header; a hook's own `HMAC_ONLY` `auth_mode` may configure a different header
/// (`hook::Model::signature_header`, checked in [`invocation_auth_middleware`]) for its keyless
/// senders, independent of this constant.
const SIGNATURE_HEADER: &str = "X-Signature-256";
/// Header carrying the Unix-seconds timestamp a signature was computed at.
const TIMESTAMP_HEADER: &str = "X-Timestamp";
/// Default signature header for a hook whose `auth_mode` is [`AuthMode::HmacOnly`] and which has
/// not overridden [`crate::entities::hook::Model::signature_header`].
pub const HMAC_ONLY_DEFAULT_HEADER: &str = "X-Signature-256";
/// Largest request body that will be buffered in order to verify a signature. Signed payloads are
/// small JSON documents; the bound stops an attacker from forcing unbounded buffering just by
/// attaching a signature header.
///
/// Deliberately the *same* constant the router enforces via `DefaultBodyLimit`
/// ([`crate::MAX_REQUEST_BODY_BYTES`]) rather than an independently-chosen number. If this were the
/// larger of the two, a body between the limits would be fully buffered and HMAC'd here only to be
/// rejected by the extractor afterwards — paying the memory cost of a payload the daemon had
/// already decided not to accept.
const MAX_SIGNED_BODY_BYTES: usize = crate::MAX_REQUEST_BODY_BYTES;

async fn read_bounded_body(
    req: Request<Body>,
) -> Result<(axum::http::request::Parts, axum::body::Bytes), AppError> {
    let (parts, body) = req.into_parts();
    if parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|len| len > MAX_SIGNED_BODY_BYTES as u64)
    {
        return Err(AppError::BodyRejected(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            "Request body too large to verify".to_owned(),
        ));
    }
    let bytes = axum::body::to_bytes(body, MAX_SIGNED_BODY_BYTES)
        .await
        .map_err(|_| {
            AppError::BodyRejected(
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large to verify".to_owned(),
            )
        })?;
    Ok((parts, bytes))
}

/// Strict Content-Security-Policy matching the bundled zero-build vanilla SPA (no inline scripts,
/// no inline styles, no external runtime assets, no framing).
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; \
frame-ancestors 'none'";

/// Adds defense-in-depth HTTP security response headers (`Content-Security-Policy`,
/// `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`) to every response if not
/// already set by an inner handler.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers
        .entry(axum::http::header::CONTENT_SECURITY_POLICY)
        .or_insert(axum::http::HeaderValue::from_static(
            CONTENT_SECURITY_POLICY,
        ));
    headers
        .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(axum::http::HeaderValue::from_static("nosniff"));
    headers
        .entry(axum::http::header::REFERRER_POLICY)
        .or_insert(axum::http::HeaderValue::from_static("no-referrer"));
    headers
        .entry(axum::http::header::X_FRAME_OPTIONS)
        .or_insert(axum::http::HeaderValue::from_static("DENY"));
    if is_api {
        headers
            .entry(axum::http::header::CACHE_CONTROL)
            .or_insert(axum::http::HeaderValue::from_static("no-store"));
    }
    response
}

/// The resolved client IP for the current request — the rightmost non-proxy `X-Forwarded-For` hop,
/// `X-Real-IP`, or the raw TCP peer address, per [`crate::config::resolve_client_ip`]. Inserted into
/// request extensions so downstream handlers can attribute audit log entries to a real client
/// address without re-deriving it. A dedicated newtype (rather than a bare
/// `Extension<std::net::IpAddr>`) avoids ever silently colliding with some other, unrelated
/// `IpAddr` extension in the future.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub std::net::IpAddr);

/// Rejects a timestamp outside the anti-replay window.
///
/// The check is symmetric: a timestamp too far in the *future* is refused as well as one too far
/// in the past. A forward-dated request would otherwise remain replayable for as long as its skew
/// allows, which is exactly what the window exists to prevent.
fn validate_timestamp(raw: &str, max_age_seconds: i64) -> Result<(), AppError> {
    let presented: i64 = raw.trim().parse().map_err(|_| {
        AppError::Unauthorized(format!(
            "{TIMESTAMP_HEADER} must be a Unix timestamp in seconds"
        ))
    })?;

    let skew = time::OffsetDateTime::now_utc()
        .unix_timestamp()
        .abs_diff(presented);
    if !u64::try_from(max_age_seconds).is_ok_and(|max_age| skew <= max_age) {
        return Err(AppError::Unauthorized(format!(
            "Request timestamp is outside the permitted {max_age_seconds}s window (off by {skew}s); \
             check the client's clock, or re-sign the request"
        )));
    }

    Ok(())
}

/// Rejects a stale `X-Timestamp` before the database is consulted, returning the header unchanged.
///
/// # Why this runs before the key lookup
///
/// A timestamp is self-contained: parsing it and comparing it against the server clock needs
/// nothing from `api_keys`. Checking it only after the lookup meant every request carrying a stale
/// or malformed one — a capture replayed hours later, a client with a broken clock, a scanner
/// spraying garbage — first cost an indexed query. Rejecting here makes that traffic free to serve,
/// which is the principle rather than the micro-optimization: the checks that cost us nothing
/// belong in front of the ones that do, so an unauthenticated caller cannot choose how much work
/// we perform on its behalf.
///
/// # Scope: requests carrying a signature, not every request carrying a timestamp
///
/// The window is applied only when [`SIGNATURE_HEADER`] is present alongside the timestamp. A bare
/// `X-Timestamp` with no signature is not a signed request at all — enforcing a window over it would
/// reject ordinary unsigned bearer traffic that happens to carry a stray header, for a value that is
/// not part of any signed material and buys nothing.
///
/// # This is an optimization, not the guarantee
///
/// The authoritative window check stays in the `CANONICAL_V1` branch below and runs unconditionally
/// there. It would be reachable-but-skipped only if that branch ever accepted a signature header
/// this function does not look at — and a security property must not rest on an invariant held two
/// functions apart. Re-parsing an integer is worth not having that footgun.
///
/// `Ok(None)` means no header was sent. Whether *that* is an error depends on `hmac_mode`, so the
/// judgement stays with the caller. The returned value is the header text **exactly as received**,
/// never a re-serialized integer: it is fed to the HMAC verbatim, so normalizing it (stripping a
/// leading zero, trimming padding) would invalidate a signature the client computed correctly over
/// the bytes it actually sent.
fn prevalidate_timestamp_header(
    headers: &axum::http::HeaderMap,
    max_age_seconds: i64,
) -> Result<Option<String>, AppError> {
    let Some(raw) = headers.get(TIMESTAMP_HEADER).and_then(|h| h.to_str().ok()) else {
        return Ok(None);
    };

    if headers.contains_key(SIGNATURE_HEADER) {
        validate_timestamp(raw, max_age_seconds)?;
    }

    Ok(Some(raw.to_owned()))
}

/// Turns a [`SignatureRejection`] into what the caller is told.
///
/// This is the half of signature verification that is genuinely this module's business:
/// [`crate::crypto::verify_signature`] decides *whether* a signature holds, and this decides what a
/// failure is worth saying out loud.
///
/// The three client-facing variants are named precisely, because a malformed header is a mistake the
/// sender can fix and obscuring it helps nobody — an integrator who forgot the `sha256=` tag would
/// otherwise be told only "invalid signature" and go looking for a key mismatch. What must *not* be
/// distinguished is why a well-formed signature failed: [`SignatureRejection::Mismatch`] covers a
/// tampered body, a wrong secret and a wrong-width tag alike, and it is deliberately a single
/// message.
///
/// [`SignatureRejection::KeyUnusable`] is the odd one out and becomes a `500`. It means this
/// service's own stored secret could not be used as HMAC key material, which is an operator fault;
/// reporting it as `401` would blame the caller for a server defect and hide the real problem.
fn reject_signature(rejection: SignatureRejection, key_prefix: &str) -> AppError {
    match rejection {
        SignatureRejection::MissingPrefix => {
            AppError::Unauthorized("Signature must be formatted as sha256=<hex>".to_owned())
        }
        SignatureRejection::MalformedHex => {
            AppError::Unauthorized("Signature is not valid hexadecimal".to_owned())
        }
        SignatureRejection::Mismatch => {
            AppError::Unauthorized("Invalid request signature".to_owned())
        }
        SignatureRejection::KeyUnusable => {
            tracing::error!(key = %key_prefix, "Stored signing secret is unusable as HMAC key material");
            AppError::Internal
        }
    }
}

/// Recovers a key's signing secret from storage, ready to verify a signature against.
///
/// A key with no secret (issued before signature auth existed) cannot verify anything, and is told
/// so specifically — that is a configuration problem the operator can fix by rotating, not a
/// credential problem worth obscuring. A secret that fails to *decrypt*, by contrast, means the
/// daemon's `SIGNING_SECRET_KEY` no longer matches what wrote the row: an operator emergency,
/// logged loudly and reported as a generic server error rather than as "your signature is wrong".
fn recover_signing_secret(
    state: &AppState,
    key_record: &crate::entities::api_key::Model,
) -> Result<String, AppError> {
    let stored = key_record.signing_secret.as_deref().ok_or_else(|| {
        AppError::Unauthorized(
            "This API key has no signing secret; rotate it to obtain one".to_owned(),
        )
    })?;

    state.cipher.open(stored).map_err(|e| {
        tracing::error!(
            key = %key_record.prefix,
            "Failed to decrypt a stored signing secret: {e}"
        );
        AppError::Internal
    })
}

/// Recovers an `HMAC_ONLY` hook's own signing secret, the [`hook::Model`] counterpart of
/// [`recover_signing_secret`]. An `HmacOnly` hook is guaranteed a secret by
/// `validate_and_seal_hmac_secret` (`api/hooks.rs`) at write time, so the missing-secret case here
/// is unreachable in practice; it is still reported as `AppError::Internal` rather than unwrapped,
/// matching this crate's rule against panicking on a path an attacker can reach.
fn recover_hook_secret(state: &AppState, target: &hook::Model) -> Result<String, AppError> {
    let stored = target.hmac_secret.as_deref().ok_or_else(|| {
        tracing::error!(hook = %target.name, "HMAC_ONLY hook has no hmac_secret");
        AppError::Internal
    })?;

    state.cipher.open(stored).map_err(|e| {
        tracing::error!(hook = %target.name, "Failed to decrypt a stored hook hmac_secret: {e}");
        AppError::Internal
    })
}

/// Extracts a hook identifier from a request path already stripped of its router-nest prefix
/// (`Router::nest` strips `/api` or `/webhook` before an inner layer's middleware observes the URI —
/// see [`authenticate_bearer_key`]'s `OriginalUri` comment for the general mechanism). Recognizes
/// exactly the shapes the two invocation-route groups produce:
///
/// - `/hooks/{identifier}/execute` or `/hooks/{identifier}/test` (from the `/api` nest)
/// - `/{identifier}` (from the `/webhook` nest)
///
/// Anything else — including every administrative `/api/*` route, which never reaches this
/// middleware — returns `None`.
fn hook_identifier_from_path(path: &str) -> Option<&str> {
    let mut segments = path.trim_start_matches('/').split('/');
    match (
        segments.next()?,
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (identifier, None, None, None) if !identifier.is_empty() => Some(identifier),
        ("hooks", Some(identifier), Some("execute" | "test"), None) => Some(identifier),
        _ => None,
    }
}

/// The **one** `401` body every authentication failure on an invocation route collapses into —
/// `{"error": "Unauthorized"}`, verbatim. Covers both directions this middleware can fail a
/// caller:
///
/// - **Keyless**: not eligible to proceed without an `X-API-Key` — whether that is because none
///   was sent, the hook does not exist, or the hook exists but its `auth_mode` demands a key.
/// - **Keyed**: the presented `X-API-Key` does not name a real key, or its signature (or
///   timestamp) does not verify.
///
/// See [`invocation_auth_middleware`]'s doc comment for why every one of these is deliberately told
/// apart from none of the others: an attacker probing these three routes must learn nothing beyond
/// "not authenticated", whether it holds no credential, a guessed one, or a stolen one it cannot
/// yet prove.
fn invocation_unauthorized() -> AppError {
    AppError::Unauthorized("Unauthorized".to_owned())
}

/// Collapses every [`AppError::Unauthorized`] from [`authenticate_bearer_key`] into
/// [`invocation_unauthorized`]'s fixed body, for [`invocation_auth_middleware`]'s keyed path. Every
/// other variant — [`AppError::Forbidden`] (`bound_ips`), [`AppError::InvalidInput`] (oversized
/// body), [`AppError::Internal`] — passes through unchanged: those are not part of the oracle this
/// exists to close, and folding them in too would blur genuinely different failure classes
/// together (a `403` for a network restriction is not "not authenticated").
fn uniformize_keyed_auth_failure(err: AppError) -> AppError {
    match err {
        AppError::Unauthorized(_) => invocation_unauthorized(),
        other => other,
    }
}

/// Whether `headers` carries anything that looks like signature material — for the keyless path's
/// "reject unexpected signing" check against a hook whose `auth_mode` (`ApiKeyOnly` or `NoAuth`)
/// does not use one. Checks the fixed [`SIGNATURE_HEADER`] as well as the target's own configured
/// `signature_header`, if it has one — stale configuration from a hook once switched away from
/// `HMAC_ONLY` should still be caught, not silently ignored.
fn signature_material_present(headers: &axum::http::HeaderMap, target: &hook::Model) -> bool {
    headers.contains_key(SIGNATURE_HEADER)
        || target
            .signature_header
            .as_deref()
            .is_some_and(|h| headers.contains_key(h))
}

/// Authenticates a presented `X-API-Key`, verifying its signature (when one is required or
/// presented) and its `bound_ips` binding.
///
/// This is the whole of what [`auth_middleware`] does after resolving the client IP and confirming
/// an `X-API-Key` header exists — pulled out so [`invocation_auth_middleware`]'s keyed branch can
/// share it exactly, rather than keeping a second copy that could drift. See `auth_middleware`'s doc
/// comment for the full step-by-step rationale (timestamp-before-lookup, network-check-last); this
/// function performs the same steps in the same order.
///
/// Returns the request with its body restored (rebuilt, if a signature required buffering it) and
/// the authenticated, master-pin-resolved [`crate::entities::api_key::Model`] — both **not yet**
/// inserted into extensions, so the caller decides how to expose them.
async fn authenticate_bearer_key(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    presented_key: &str,
    client_ip: std::net::IpAddr,
    req: Request<Body>,
) -> Result<
    (
        Request<Body>,
        crate::entities::api_key::Model,
        Option<Vec<u8>>,
    ),
    AppError,
> {
    // Freshness before the database. A stale or malformed timestamp on a signed request is refused
    // here rather than after a query an unauthenticated caller provoked — see
    // [`prevalidate_timestamp_header`]. Its *absence* cannot be judged yet: that depends on the
    // key's `hmac_mode`, which is what the lookup below is for.
    let presented_timestamp =
        prevalidate_timestamp_header(headers, state.config.signature_max_age_seconds)?;

    let key_hash = crate::api::support::hash_key(presented_key);

    let mut key_record = ApiKey::find()
        .filter(crate::entities::api_key::Column::KeyHash.eq(key_hash))
        .one(&state.db)
        .await
        .map_err(AppError::DbError)?
        .ok_or(AppError::Unauthorized("Invalid API Key".to_owned()))?;

    // The authenticated principal is *derived*, not copied out of the row. A key whose `is_master`
    // column says `true` but which is not the identity this process pinned at boot is demoted here,
    // once, before any handler sees it — so the dozens of `key.is_master` reads downstream stay
    // correct without each having to remember to compare an id. See [`crate::master`] for why the
    // check lives at this choke point rather than at the decision sites.
    state
        .master_pin
        .authenticate(&state.db, &mut key_record)
        .await;

    // Signature verification requires the raw body, which means buffering it and rebuilding the
    // request. That only happens when a signature is actually presented — unsigned requests keep
    // streaming through untouched.
    //
    // `X-Hub-Signature-256` is never honoured here: it was the alternate header `BODY_ONLY` keys
    // accepted, and that mode is retired (see `HmacMode`'s doc comment). A caller wanting that
    // header's semantics now targets a hook whose `auth_mode` is `HMAC_ONLY`
    // (`invocation_auth_middleware`'s keyless path) instead of a key.
    let signature = headers
        .get(SIGNATURE_HEADER)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned);

    // The bearer key is itself the credential, so a signature is optional by default — when
    // present it must still verify, adding request integrity on top. `REQUIRE_SIGNED_REQUESTS`
    // promotes it to mandatory across every authenticated route.
    //
    // A `can_manage_keys` holder is additionally, unconditionally required to sign, regardless of
    // that global setting. It is the credential that can mint, delegate to, and administer every
    // other key — the highest-value target short of Master — and `guards::
    // guard_canonical_v1_for_key_management` guarantees any such key is `hmac_mode = CANONICAL_V1`,
    // so this can only ever demand what the key is already capable of presenting. A stolen
    // `X-API-Key` for such a key is not enough on its own to use it; a captured signed request
    // still cannot be replayed, since CANONICAL_V1's anti-replay window applies as it does to any
    // other mandatory-signature request.
    //
    // Master is deliberately excluded, even though its `can_manage_keys` column also reads `true`.
    // `RBAC_MODEL.md` §1's Tiers table names Master and Parent as distinct tiers — Master "bypasses
    // scoping" outright rather than being a Parent that happens to hold every scope — and that
    // column's value on the master row is an artifact of bootstrap, not a grant this policy is
    // about. Master already carries stronger, independent hardening (immutable except `bound_ips`,
    // unrotatable, undeletable); folding it into this rule too would make every authenticated route
    // in the entire test suite — which uses Master as its default identity throughout — newly
    // require signing, a change far outside this rule's actual target.
    let signature_required = state.config.require_signed_requests
        || (key_record.can_manage_keys && !key_record.is_master);

    let (req, recorded_digest) = match signature {
        Some(signature) => {
            // CANONICAL_V1 binds the timestamp into the signed material and enforces the replay
            // window — the only mode a key can be in, so a timestamp is unconditionally required
            // once a signature is presented. The authoritative window check runs here rather than
            // relying solely on `prevalidate_timestamp_header`'s pre-check: that check is an
            // optimization (reject cheap garbage before the database), not the guarantee, and a
            // security property must not rest on an invariant held two functions apart.
            let timestamp = presented_timestamp.ok_or_else(|| {
                AppError::Unauthorized(format!(
                    "A signed request must include an {TIMESTAMP_HEADER} header"
                ))
            })?;
            validate_timestamp(&timestamp, state.config.signature_max_age_seconds)?;

            let secret = recover_signing_secret(state, &key_record)?;

            let (parts, bytes) = read_bounded_body(req).await?;

            // The canonical string a keyed signature is verified against, in precedence order:
            //
            // 1. The **target hook's** `canonical_template`, when the invocation route resolved one
            //    and its own `auth_mode` is `CANONICAL_V1` — the specific endpoint's declared
            //    expectation wins, matching `AuthMode::CanonicalV1`'s doc comment.
            // 2. The **key's own** `canonical_template`, when it has set one — a general
            //    customization that applies to every route this key signs, not only invocations.
            // 3. The service-wide default, `crypto::canonical_v1_payload`.
            //
            // Every route outside the three invocation routes only ever reaches step 2 or 3, since
            // `InvocationHook` is only ever inserted by `invocation_auth_middleware`.
            let template = match &parts.extensions.get::<InvocationHook>() {
                Some(InvocationHook(hook)) if hook.auth_mode == AuthMode::CanonicalV1 => {
                    hook.canonical_template.as_deref()
                }
                _ => None,
            }
            .or(key_record.canonical_template.as_deref());

            // The signature covers the method and full request target as well as the timestamp and
            // body, so a captured signature cannot be replayed against a different route — a signed
            // `GET /api/hooks` cannot become a `DELETE /api/hooks/{id}`.
            //
            // `OriginalUri` is essential here, not a nicety: `Router::nest("/api", ..)` strips the
            // prefix from the URI inner layers observe, so `parts.uri` would read `/hooks/x` while
            // the client signed `/api/hooks/x`. Signing must use the target the client actually
            // requested, which is what `OriginalUri` preserves.
            let original_uri = parts
                .extensions
                .get::<axum::extract::OriginalUri>()
                .map_or(&parts.uri, |original| &original.0);
            let path_and_query = original_uri.path_and_query().map_or_else(
                || original_uri.path(),
                axum::http::uri::PathAndQuery::as_str,
            );
            let base = match template {
                Some(template) => render_canonical_template(
                    template,
                    parts.method.as_str(),
                    path_and_query,
                    &timestamp,
                    &bytes,
                ),
                None => {
                    canonical_v1_payload(parts.method.as_str(), path_and_query, &timestamp, &bytes)
                }
            };

            let digest = verify_signature(&secret, &base, &signature)
                .map_err(|rejection| reject_signature(rejection, &key_record.prefix))?;

            // Single-use enforcement, and only now that the digest is proven authentic. Recording
            // an unverified signature would let anyone who merely *observed* a request burn it
            // before the legitimate client's copy arrived — turning replay protection into a
            // denial-of-service primitive aimed at the client it exists to protect.
            if !state.replay_guard.check_and_record(key_record.id, &digest) {
                tracing::warn!(
                    key = %key_record.prefix,
                    "Rejected replay: this signature was already used inside the {}s window",
                    state.config.signature_max_age_seconds
                );
                return Err(AppError::Unauthorized(
                    "This signature has already been used; sign a fresh request".to_owned(),
                ));
            }

            (Request::from_parts(parts, Body::from(bytes)), Some(digest))
        }
        None if signature_required => {
            return Err(AppError::Unauthorized(format!(
                "This request must be signed: send {SIGNATURE_HEADER} and {TIMESTAMP_HEADER}"
            )));
        }
        None => (req, None),
    };

    check_client_network(&key_record, client_ip)?;
    Ok((req, key_record, recorded_digest))
}

fn check_client_network(
    key_record: &crate::entities::api_key::Model,
    client_ip: std::net::IpAddr,
) -> Result<(), AppError> {
    // ── Authorization ────────────────────────────────────────────────────────────────────────
    // Everything above authenticates: it establishes *who* is calling. Only now, with that
    // settled, is the caller's source network checked.
    //
    // The order is load-bearing, not stylistic. Running the network check first meant a caller
    // holding nothing but a leaked `X-API-Key` — no signing secret, so unable to authenticate —
    // could still distinguish `403 Client IP not allowed` from `401 Invalid request signature`,
    // and thereby learn whether a key it had merely found is bound to networks excluding it. That
    // is a map of the deployment's network topology handed to someone who cannot authenticate.
    // Authenticate, then authorize: an unauthenticated caller now gets `401` for every key, and
    // learns nothing from it beyond "not authenticated".
    let bound_ips_str = key_record.bound_ips.as_deref().unwrap_or("");
    let mut has_entries = false;
    let mut any_match = false;
    for raw in bound_ips_str
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let net = raw
            .parse::<IpNet>()
            .or_else(|_| {
                raw.parse::<std::net::IpAddr>()
                    .map(|ip| IpNet::from(crate::config::normalize_ip(ip)))
            })
            .map_err(|_| {
                tracing::error!("Invalid CIDR in database: {:?}", key_record.bound_ips);
                AppError::Internal
            })?;
        has_entries = true;
        any_match |= net.contains(&client_ip);
    }

    // An empty `bound_ips` means "unrestricted" and is the only way to opt out. A key that names
    // ranges is held to them **whatever its scopes** — `is_master` used to bypass this check, which
    // meant the single most valuable credential in the system was also the only one whose network
    // restriction was decorative while the dashboard displayed it as enforced. A master key that
    // should reach the API from anywhere expresses that by leaving `bound_ips` empty (or listing
    // `0.0.0.0/0,::/0`), not by having the check skipped behind its back.
    if has_entries && !any_match {
        tracing::warn!(
            key = %key_record.prefix,
            is_master = key_record.is_master,
            "Access denied: client IP {} not in bound networks {:?}",
            client_ip,
            key_record.bound_ips
        );
        return Err(AppError::Forbidden("Client IP not allowed".to_owned()));
    }

    Ok(())
}

async fn run_keyed_request(
    state: &AppState,
    mut req: Request<Body>,
    key_record: crate::entities::api_key::Model,
    client_ip: std::net::IpAddr,
    recorded_digest: Option<Vec<u8>>,
    next: Next,
) -> Result<Response, AppError> {
    let key_id = key_record.id;
    req.extensions_mut().insert(ClientIp(client_ip));
    req.extensions_mut().insert(key_record);

    let res = next.run(req).await;
    if res.status().is_server_error()
        && let Some(digest) = recorded_digest
    {
        state.replay_guard.unrecord(key_id, &digest);
    }

    Ok(res)
}

/// Enforces API key authentication, CIDR binding, and (when present) body signing for every
/// administrative `/api/*` route — everything except the three hook-invocation routes, which sit
/// behind [`invocation_auth_middleware`] instead.
///
/// # Ordering: cheapest first, then authenticate, then authorize
///
/// 1. Resolve the client IP — no I/O beyond a possibly-cached DNS lookup.
/// 2. Require an `X-API-Key` header to exist. No query yet; this is a header read.
/// 3. **Validate `X-Timestamp` on a signed request.** Self-contained, so a stale or malformed
///    timestamp is refused before it can cost a database round-trip.
/// 4. Look up the key by `key_hash` — the first query, and the first step an unauthenticated caller
///    can make us pay for.
/// 5. Verify the HMAC (`CANONICAL_V1` also requires that step 3 found a header).
/// 6. Reject a signature already used inside the window.
/// 7. **Only then** check `bound_ips`.
///
/// Steps 3 and 7 are both load-bearing and neither may drift. Moving step 3 back after the lookup
/// hands an unauthenticated caller a free query per request. Moving step 7 forward lets a caller
/// holding nothing but a leaked `X-API-Key` distinguish `403 Client IP not allowed` from `401`, and
/// so learn whether a key it merely found is bound to networks excluding it — a map of the
/// deployment's topology handed to someone who has proven nothing. Both failures must look identical
/// until the caller has proven it holds the signing secret. Steps 3-7 live in
/// [`authenticate_bearer_key`], shared with [`invocation_auth_middleware`]'s keyed branch.
///
/// On success the authenticated [`crate::entities::api_key::Model`] and the resolved [`ClientIp`]
/// are placed in the request's extensions for handlers to consume.
pub(crate) async fn auth_middleware(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    // Forwarding headers are consulted only when the TCP peer is a configured trusted proxy;
    // otherwise the peer address itself is authoritative. See [`crate::config::resolve_client_ip`].
    //
    // `resolved()` is what turns a hostname entry into addresses. It is awaited per request so a
    // container that moved is picked up within the DNS reuse window rather than at the next
    // restart; with no hostnames configured it is a refcount bump and touches neither lock nor
    // resolver.
    let trusted_proxies = state.config.trusted_proxies.resolved().await;
    let client_ip = resolve_client_ip(addr.ip(), &headers, &trusted_proxies);

    // One canonical way to name yourself: the bearer API key. It is hashed and matched against
    // `api_keys.key_hash`, which is the only key lookup path in the system.
    //
    // The specific "provide an X-API-Key header" message is fine here, unlike on the three
    // invocation routes (`invocation_unauthorized`): every `/api/*` administrative route already
    // requires a key unconditionally, with no keyless path to protect an oracle around, so naming
    // the missing header is only ever a diagnostic, never a disclosure.
    let presented_key = headers
        .get(API_KEY_HEADER)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            AppError::Unauthorized(format!(
                "Missing credentials: provide an {API_KEY_HEADER} header"
            ))
        })?;

    let (req, key_record, recorded_digest) =
        authenticate_bearer_key(&state, &headers, presented_key, client_ip, req).await?;

    run_keyed_request(&state, req, key_record, client_ip, recorded_digest, next).await
}

/// Carries the target hook into request extensions when [`invocation_auth_middleware`] has already
/// resolved it (either to serve a keyless request, or to make it available to
/// [`authenticate_bearer_key`]'s `canonical_template` override) — so the handler at the end of the
/// chain, and the keyed-signature branch above, are not left re-querying it.
#[derive(Clone)]
struct InvocationHook(hook::Model);

/// Enforces authentication for the three hook-invocation routes — `POST /api/hooks/{id}/execute`,
/// `POST /api/hooks/{id}/test`, and `POST /webhook/{identifier}` — which alone, among every route
/// this daemon exposes, may accept a caller presenting **no** `X-API-Key` at all.
///
/// # Two paths, chosen by whether `X-API-Key` is present
///
/// **Keyed** (the header is present): identical to [`auth_middleware`] — delegates to
/// [`authenticate_bearer_key`], so a real credential authenticates and is authorized exactly as on
/// every other route, with `guard_execute`'s per-key `can_execute` check still enforced by the
/// handler afterwards. The target hook's `auth_mode` is **not consulted** for this caller: holding a
/// valid, permitted key is always sufficient, regardless of what the hook additionally accepts from
/// callers with none. A failure to *authenticate* (unknown key, bad signature, stale timestamp) is
/// reported through [`invocation_unauthorized`]'s single fixed body, same as the keyless path below
/// — see that function's doc comment. A failure to *authorize* (a genuinely valid key lacking
/// `can_execute`) is **not** folded in: `guard_execute` still answers its own `403` with its own
/// message, exactly as on every other route, since that caller has already proven it holds a real
/// credential and telling it "unauthenticated" would be false.
///
/// **Keyless** (no header): the target hook is resolved from the request path, and its `auth_mode`
/// decides what happens next —
///
/// - `CANONICAL_V1` or `ApiKeyOnly`: refused, identically to a missing key on any other route. Both
///   modes mean "a key is required here"; they exist to record different operator intent about what
///   a *keyed* caller is expected to present (see [`AuthMode`]), not to open a keyless path.
/// - `HmacOnly`: accepted if the configured signature header carries a valid HMAC-SHA256 signature
///   over the raw body, verified against the hook's own [`hook::Model::hmac_secret`] — never a
///   key's. No timestamp, so **no anti-replay protection**; this is the GitHub/Forgejo/GitLab
///   third-party webhook shape.
/// - `NoAuth`: accepted outright, but **only** when `REQUIRE_SIGNED_REQUESTS` is `false`, **and**
///   only when the request carries no signature material at all — see the next paragraph.
///
/// # Unexpected signature material is refused, not silently ignored
///
/// A keyless request against an `ApiKeyOnly` or `NoAuth` hook that nonetheless carries something
/// that looks like a signature (`X-Signature-256`, or the hook's own configured
/// `signature_header`) is refused outright by [`signature_material_present`], rather than accepted
/// with the header quietly ignored. For `ApiKeyOnly` this changes nothing observable — that mode
/// refuses every keyless caller regardless — but for `NoAuth` it closes a real gap: without this
/// check, a caller sending a stale or garbage signature to an otherwise-open `NONE` hook would
/// still succeed, which is "unexpected input silently accepted" exactly where this codebase's
/// posture everywhere else is "fail loud".
///
/// # Why lookup failures and mode mismatches are told apart from nothing
///
/// A keyless caller that cannot proceed — no such hook, a hook requiring a key, a `NoAuth` hook
/// currently blocked by `REQUIRE_SIGNED_REQUESTS`, or unexpected signature material on a mode that
/// does not use one — receives the **exact same** `401` a missing `X-API-Key` gets everywhere else
/// in this API, and the exact same body a *keyed* caller's failed authentication gets too (see
/// [`invocation_unauthorized`]). Distinguishing any of these would let a caller — with no
/// credential, a guessed one, or a stolen one it cannot yet prove — enumerate which hook names
/// exist, which are configured for public access, or whether a key string is real, by nothing more
/// than probing responses. That is the same oracle `RBAC_MODEL.md` §4 and the
/// authenticate-then-authorize ordering exist to close off elsewhere, extended here to the one
/// surface that now accepts callers with no credential at all. The one place this daemon
/// *does* distinguish is once a caller has presented signature material for an `HmacOnly` hook: a
/// malformed or non-matching signature is reported as such, exactly as an invalid signature is on
/// every keyed route — a caller that already knows to try signing something has proven it knows more
/// than a bare prober does.
pub(crate) async fn invocation_auth_middleware(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let trusted_proxies = state.config.trusted_proxies.resolved().await;
    let client_ip = resolve_client_ip(addr.ip(), &headers, &trusted_proxies);

    let identifier = hook_identifier_from_path(req.uri().path());

    if let Some(presented_key) = headers.get(API_KEY_HEADER).and_then(|h| h.to_str().ok()) {
        // The keyed path consults the target hook too, but only for the `canonical_template`
        // override — never to decide *whether* to authenticate, which a valid key always does
        // on its own. Resolution failures here are silently ignored rather than propagated: an
        // unresolvable hook is the handler's `404` to report, not this middleware's.
        if let Some(identifier) = identifier
            && let Ok(target) = crate::api::support::resolve_hook(&state.db, identifier).await
        {
            req.extensions_mut().insert(InvocationHook(target));
        }

        let (req, key_record, recorded_digest) =
            authenticate_bearer_key(&state, &headers, presented_key, client_ip, req)
                .await
                .map_err(uniformize_keyed_auth_failure)?;
        run_keyed_request(&state, req, key_record, client_ip, recorded_digest, next).await
    } else {
        let identifier = identifier.ok_or_else(invocation_unauthorized)?;
        let target = crate::api::support::resolve_hook(&state.db, identifier)
            .await
            .map_err(|_| invocation_unauthorized())?;

        // Task 3 / defense in depth: a keyless caller presenting signature material against a
        // mode that does not use one is a confused (or probing) request shape, refused outright
        // rather than silently accepted with the material ignored. `CANONICAL_V1`/`ApiKeyOnly`
        // are unaffected in practice — they are refused unconditionally below regardless — but
        // `NoAuth` is: without this check, a stray signature header on an otherwise-open `NONE`
        // hook would simply be ignored and the request would still succeed, which is "silently
        // accepted" exactly where this codebase's posture elsewhere is "fail loud on the
        // unexpected".
        if matches!(target.auth_mode, AuthMode::ApiKeyOnly | AuthMode::NoAuth)
            && signature_material_present(&headers, &target)
        {
            return Err(invocation_unauthorized());
        }

        match target.auth_mode {
            AuthMode::CanonicalV1 | AuthMode::ApiKeyOnly => Err(invocation_unauthorized()),
            AuthMode::NoAuth => {
                if state.config.require_signed_requests {
                    return Err(invocation_unauthorized());
                }
                req.extensions_mut().insert(ClientIp(client_ip));
                Ok(next.run(req).await)
            }
            AuthMode::HmacOnly => {
                let header_name = target
                    .signature_header
                    .as_deref()
                    .unwrap_or(HMAC_ONLY_DEFAULT_HEADER);
                let prefix = target
                    .signature_prefix
                    .as_deref()
                    .unwrap_or(SIGNATURE_PREFIX);
                // Absence of the configured header looks identical to a missing `X-API-Key`
                // everywhere else — see this function's doc comment on oracle discipline. Only
                // once *some* signature material is presented do format/mismatch errors start
                // being reported specifically.
                let provided = headers
                    .get(header_name)
                    .and_then(|h| h.to_str().ok())
                    .ok_or_else(invocation_unauthorized)?;

                let secret = recover_hook_secret(&state, &target)?;
                let (parts, bytes) = read_bounded_body(req).await?;
                verify_signature_with_prefix(&secret, &bytes, provided, prefix)
                    .map_err(|rejection| reject_signature(rejection, &target.name))?;

                let mut req = Request::from_parts(parts, Body::from(bytes));
                req.extensions_mut().insert(ClientIp(client_ip));
                Ok(next.run(req).await)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_every_shape_the_invocation_routes_actually_produce() {
        assert_eq!(
            hook_identifier_from_path("/hooks/echo_hook/execute"),
            Some("echo_hook")
        );
        assert_eq!(
            hook_identifier_from_path("/hooks/echo_hook/test"),
            Some("echo_hook")
        );
        assert_eq!(hook_identifier_from_path("/echo_hook"), Some("echo_hook"));
        assert_eq!(
            hook_identifier_from_path("/hooks/9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d/execute"),
            Some("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d")
        );
    }

    #[test]
    fn refuses_shapes_no_invocation_route_produces() {
        assert_eq!(hook_identifier_from_path("/"), None);
        assert_eq!(hook_identifier_from_path(""), None);
        assert_eq!(hook_identifier_from_path("/hooks/x/parameters"), None);
        assert_eq!(hook_identifier_from_path("/hooks/x/execute/extra"), None);
    }

    /// A bare single segment (`/keys`, `/executions`, ...) is indistinguishable, by shape alone,
    /// from a webhook-nest hook identifier (`/webhook/{identifier}` strips to exactly this). That
    /// is not a real ambiguity: this function is only ever called from within
    /// `invocation_auth_middleware`, which is mounted on nothing but the `/webhook` nest and the two
    /// `/hooks/{id}/execute|test` routes — a request for `/api/keys` never reaches this middleware
    /// at all, since `/api/keys` sits behind `auth_middleware` on a wholly separate `Router`. A hook
    /// legitimately named `keys` is exactly as reachable through the webhook alias as any other name.
    #[test]
    fn a_bare_segment_is_read_as_a_webhook_alias_not_an_admin_route() {
        assert_eq!(hook_identifier_from_path("/keys"), Some("keys"));
    }

    #[test]
    fn timestamps_inside_the_window_are_accepted() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(validate_timestamp(&now.to_string(), 300).is_ok());
        assert!(validate_timestamp(&(now - 299).to_string(), 300).is_ok());
        // Symmetric: modest forward skew is tolerated for clients whose clocks run fast.
        assert!(validate_timestamp(&(now + 299).to_string(), 300).is_ok());
        assert!(validate_timestamp(&format!("  {now}  "), 300).is_ok());
    }

    #[test]
    fn timestamps_outside_the_window_are_rejected() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();

        let stale = validate_timestamp(&(now - 301).to_string(), 300)
            .expect_err("a stale timestamp must be rejected");
        assert!(matches!(stale, AppError::Unauthorized(_)));

        // A forward-dated request would otherwise stay replayable for the length of the skew.
        assert!(validate_timestamp(&(now + 301).to_string(), 300).is_err());
        assert!(validate_timestamp(&(now - 86_400).to_string(), 300).is_err());

        // Malformed values are rejected rather than defaulting to "now".
        for malformed in ["", "not-a-number", "17e9", "1700000000.5", "-"] {
            assert!(
                validate_timestamp(malformed, 300).is_err(),
                "{malformed:?} should be rejected"
            );
        }
    }

    /// Builds a header map carrying an optional timestamp and an optional signature header.
    fn headers_with(
        timestamp: Option<&str>,
        signature_header: Option<&'static str>,
    ) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        if let Some(value) = timestamp {
            headers.insert(
                TIMESTAMP_HEADER,
                value.parse().expect("a valid header value"),
            );
        }
        if let Some(name) = signature_header {
            headers.insert(name, "sha256=00".parse().expect("a valid header value"));
        }
        headers
    }

    /// An absent header is not an error *here*: whether it is required depends on the key's
    /// `hmac_mode`, which this function deliberately runs before fetching.
    #[test]
    fn an_absent_timestamp_defers_the_verdict_rather_than_deciding_it() {
        let headers = headers_with(None, Some(SIGNATURE_HEADER));
        assert_eq!(
            prevalidate_timestamp_header(&headers, 300).expect("absence is not a failure"),
            None
        );
    }

    /// The value is returned byte-for-byte, because it is fed to the HMAC verbatim. Normalizing it
    /// here — trimming the padding, dropping a leading zero — would invalidate a signature the
    /// client computed correctly over the bytes it actually sent.
    #[test]
    fn a_valid_timestamp_is_returned_exactly_as_received() {
        let padded = format!("  {}  ", time::OffsetDateTime::now_utc().unix_timestamp());
        let headers = headers_with(Some(&padded), Some(SIGNATURE_HEADER));
        assert_eq!(
            prevalidate_timestamp_header(&headers, 300).expect("inside the window"),
            Some(padded.clone()),
            "the header text must survive validation unchanged"
        );
    }

    /// The point of the reordering: a signed request whose timestamp cannot pass is refused with no
    /// key record in hand, which is to say before the database is touched at all.
    #[test]
    fn a_stale_or_malformed_timestamp_fails_without_a_key_record() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();

        for rejected in [
            (now - 301).to_string(),
            (now + 301).to_string(),
            (now - 86_400).to_string(),
            "not-a-number".to_owned(),
            "1700000000.5".to_owned(),
            String::new(),
        ] {
            let headers = headers_with(Some(&rejected), Some(SIGNATURE_HEADER));
            let error = prevalidate_timestamp_header(&headers, 300)
                .expect_err("a timestamp outside the window must be refused");
            assert!(
                matches!(error, AppError::Unauthorized(_)),
                "{rejected:?} must be a 401, not a 400: authentication is what failed"
            );
        }
    }

    /// The pre-check is scoped to requests carrying [`SIGNATURE_HEADER`], not merely a timestamp —
    /// a stray `X-Timestamp` alongside an unrelated header is unsigned bearer traffic, and a window
    /// enforced over it would reject an ordinary request for a value that is not part of any signed
    /// material.
    #[test]
    fn a_stray_timestamp_without_a_canonical_signature_is_carried_not_judged() {
        let ancient = "1";

        for shape in [None, Some("X-Some-Other-Header")] {
            let headers = headers_with(Some(ancient), shape);
            assert_eq!(
                prevalidate_timestamp_header(&headers, 300)
                    .expect("an unsigned request is not window-checked here"),
                Some(ancient.to_owned()),
                "{shape:?}: the header is passed through untouched"
            );
        }

        // ...whereas the same value alongside `X-Signature-256` is the canonical shape, and is
        // held to the window.
        let canonical = headers_with(Some(ancient), Some(SIGNATURE_HEADER));
        assert!(prevalidate_timestamp_header(&canonical, 300).is_err());
    }
}
