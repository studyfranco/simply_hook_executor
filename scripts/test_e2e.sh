#!/usr/bin/env bash
#
# End-to-end test suite for simply_hook_executor.
#
# Builds the project, boots a fresh instance against a throwaway SQLite database with a
# deterministic bootstrap master key (via INITIAL_MASTER_KEY — no log-scraping), and drives the
# whole HTTP API with curl + jq: hook lifecycle CRUD (including duplicate-name 409 and flexible
# UUID-or-name addressing), hook parameter contracts (defaults, requiredness, unknown-key
# rejection), real script execution with stdout/stderr capture and exit-code recording, the
# dry-run /test preview, environment isolation (env_clear + ALLOWED_ENV_VARS passthrough +
# HOOK_PARAM_* injection), positional CLI arguments, shell-injection safety, the RBAC matrix
# across an execute-only / manage-only / no-access key set, creator auto-provisioning, per-key
# concurrency throttling (429), per-hook timeouts with process-group SIGKILL (137), HMAC-SHA256
# body signing, the /webhook/{name} alias, bound-IP CIDR enforcement, key lifecycle
# (create/update/rotate/delete), execution history filtering/detail/deletion/purge, audit log
# generation + pagination + enrichment, the master-only settings endpoint, stored-XSS payload
# round-tripping (plus the SPA's text-node rendering invariant), CLI-flag-shaped argument injection
# against both argv and the sudo boundary, the killpg process-escape boundary (in-group vs setsid),
# and the 3 MiB request body ceiling. Every request is logged with a timestamp, method, full URL,
# color-coded status, and jq-formatted body.
#
# Usage: ./scripts/test_e2e.sh
# Requires: curl, jq, cargo.
# Optional: openssl (only for the HMAC signing section; without it that one section is skipped).
#
# Port selection: honors $PORT if set (and fails fast if that exact port is busy, since an
# explicit request should not be silently overridden); otherwise starts at 3000 and scans upward
# for the first free port, so concurrent runs and a locally-running instance never collide.
# $BIND_HOST (default 127.0.0.1) picks the interface — the suite binds loopback rather than every
# interface so a test server is never briefly exposed to the network.
#
# Exit code: 0 if every check passed, 1 otherwise.

set -uo pipefail
# Not using `set -e`: assertions on purpose expect non-2xx responses (400/401/403/404/409/429), so
# a non-zero curl/jq exit inside a check must not abort the whole run.

# ── Working-directory guard ──────────────────────────────────────────────────
#
# This suite `cd`s around, builds with cargo, and reads fixtures by relative path. Run from the
# wrong directory it does not fail loudly — it silently exercises *something else*, or skips work
# and reports a green run over checks that never executed. A previous session lost time to exactly
# that shape of false positive, so the check is first and unconditional.
#
# Two assertions rather than one. The directory name catches an inherited `cd` from another repo;
# the marker files catch the case the name alone would wave through — a directory that happens to
# be called `simply_hook_executor` but is not this checkout (a stale copy, an extracted archive, a
# sibling worktree). Either failing means the run cannot be trusted, so neither is a warning.
if [[ "$(basename "$PWD")" != "simply_hook_executor" ]]; then
  echo "ERROR: Script must be executed from the simply_hook_executor repository root." >&2
  echo "       Current directory: $PWD" >&2
  exit 1
fi
for marker in Cargo.toml AGENT.MD docs/contracts/RBAC_MODEL.md src/main.rs scripts/test_e2e.sh; do
  if [[ ! -e "$marker" ]]; then
    echo "ERROR: '$PWD' is named simply_hook_executor but is not this repository." >&2
    echo "       Expected to find '$marker' and did not." >&2
    exit 1
  fi
done

# ── Configuration ────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
# 127.0.0.1 rather than "localhost": avoids any IPv6 (::1) resolution first-try delay, and keeps
# the test server off every other interface.
BIND_HOST="${BIND_HOST:-127.0.0.1}"
# Empty unless the caller pinned one; resolved to a concrete port in Preflight below.
REQUESTED_PORT="${PORT:-}"
SERVER_PORT=""
BASE_URL=""
# Deterministic bootstrap secret: passed to the server as INITIAL_MASTER_KEY so this script never
# needs to scrape the master key back out of the (buffered, redirected) server log.
#
# Exactly 64 hex characters, and that is now enforced rather than conventional: the daemon validates
# INITIAL_MASTER_KEY as 64 ASCII hex digits and exits non-zero otherwise (see
# `config::validate_initial_master_key`). The previous value here was a 43-character English phrase,
# which the daemon would now refuse to start on. Deterministic-but-well-formed is the point — a fixed
# value the suite knows up front, in the shape the service actually issues.
MASTER_KEY="e2e0000000000000000000000000000000000000000000000000000000000e2e"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/simply_hook_executor_e2e.XXXXXX")"
DB_PATH="$WORK_DIR/e2e.db"
SERVER_LOG="$WORK_DIR/server.log"
RESP_BODY_FILE="$WORK_DIR/resp_body"
# Populated by `envelope_call` only; declared here because `set -u` makes an unset name fatal.
RESP_CTYPE=""
HOOK_DIR="$WORK_DIR/hooks"
SERVER_PID=""
# Second, short-lived instance booted by §30 with TRUSTED_PROXIES unset, so the suite can cover
# both sides of the forwarding-header trust decision in one run.
STRICT_SERVER_PID=""
STRICT_BASE_URL=""
# Third, short-lived instance booted by §45, which exists to be shut down. Declared here rather than
# in the section because `cleanup` runs from an EXIT trap that can fire long before §45 does, and
# under `set -u` an unset name there would turn any earlier failure into a confusing trap error.
SHUTDOWN_SERVER_PID=""

PASS_COUNT=0
FAIL_COUNT=0
# Sections that could not run for want of an optional host dependency. Reported in the summary so a
# partial run never looks like a complete one — see `skip`.
SKIP_COUNT=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
DIM='\033[2m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Helpers ──────────────────────────────────────────────────────────────────
#
# Every diagnostic/progress function below writes to STDERR, never STDOUT. This is deliberate,
# not cosmetic: helper functions like `create_scoped_key` (further down) need to hand a real
# value back to the caller via plain global variables, and several `check_jq` calls parse
# `$RESP_BODY` via `$(...)` command substitution elsewhere in the script. Command/process
# substitution captures *only* stdout, so if timestamps/status lines/PASS-FAIL/response-body
# output went to stdout too, they'd contaminate any captured value. Keeping stdout pristine and
# routing everything else to stderr is the robust fix — a terminal shows both streams interleaved
# anyway, so a normal run of this script looks identical either way.

ts() { date +"%H:%M:%S.%3N"; }

log() { echo -e "$(ts) ${CYAN}[INFO]${RESET} $*" >&2; }
warn() { echo -e "$(ts) ${YELLOW}[WARN]${RESET} $*" >&2; }
err() { echo -e "$(ts) ${RED}[ERROR]${RESET} $*" >&2; }

log_section() {
    echo "" >&2
    echo -e "$(ts) ${BOLD}${MAGENTA}=== $* ===${RESET}" >&2
}

status_color() {
    case "$1" in
        2??) echo -n "$GREEN" ;;
        400|401|403|404|409|422|429) echo -n "$YELLOW" ;;
        4??) echo -n "$YELLOW" ;;
        5??) echo -n "$RED" ;;
        *) echo -n "$RESET" ;;
    esac
}

# Pretty-prints $RESP_BODY (JSON via jq when possible, indented under the request line above).
print_response_body() {
    if [ -z "$RESP_BODY" ]; then
        echo -e "$(ts)          ${DIM}(empty body)${RESET}" >&2
        return
    fi
    local body_len="${#RESP_BODY}"
    if [ "$body_len" -gt 16384 ]; then
        echo -e "$(ts)          ${DIM}(body omitted from log: ${body_len} bytes)${RESET}" >&2
        return
    fi
    local formatted
    if formatted=$(echo "$RESP_BODY" | jq . 2>/dev/null); then
        while IFS= read -r line; do
            echo -e "$(ts)          ${DIM}${line}${RESET}" >&2
        done <<< "$formatted"
    else
        echo -e "$(ts)          ${DIM}${RESP_BODY}${RESET}" >&2
    fi
}

# The canonical string is METHOD \n PATH_AND_QUERY \n TIMESTAMP \n RAW_BODY, keyed on the key's
# *signing secret* (never the bearer API key). printf '%b' is not used: the components must be
# joined with real newlines and nothing else interpreted. Defined up here, ahead of every section
# that calls `api_call`, because auto-signing (below) needs it from the very first request.
sign_canonical() {
    local secret="$1" method="$2" path="$3" ts="$4" body="$5"
    printf '%s\n%s\n%s\n%s' "$method" "$path" "$ts" "$body" \
        | openssl dgst -sha256 -hmac "$secret" -r | cut -d' ' -f1
}

# Maps a plaintext API key to its signing secret, populated only for keys that hold
# `can_manage_keys` (see `register_manager_key` below). `api_call` consults it automatically, so
# every ordinary call site stays unsigned-by-default and needs no manual conversion — the one
# server-side rule this exists to satisfy is that a `can_manage_keys` holder must always sign,
# regardless of `REQUIRE_SIGNED_REQUESTS`. Master is deliberately never registered here: it is
# excluded from that rule (RBAC_MODEL.md §1 treats it as a distinct tier, not a Parent), and this
# suite's default caller is Master, so signing it by accident would defeat the "still accepts
# unsigned bearer traffic" checks in §35.
declare -A KEY_SIGNING_SECRET

# Monotonically non-decreasing signing timestamp. Plain `date +%s` has 1-second resolution, and
# several checks below sign more than one request for the same key in a tight loop — landing two
# calls in the same wall-clock second would produce an identical CANONICAL_V1 signature, which the
# anti-replay guard then (correctly) rejects as a genuine replay. Floored at real time rather than
# ticking backward from it, so a long-running suite never drifts outside the signature's
# max-age window no matter how many signed calls precede it.
# Sets $NEXT_SIGN_TS rather than echoing a return value on purpose: a `$(next_sign_ts)` call
# substitution runs in a subshell, so an assignment to `_SIGN_LAST_TS` inside it is invisible to
# the caller once the subshell exits — the monotonic guarantee below would silently do nothing.
_SIGN_LAST_TS=0
next_sign_ts() {
    local now; now=$(date +%s)
    if [ "$now" -le "$_SIGN_LAST_TS" ]; then
        now=$((_SIGN_LAST_TS + 1))
    fi
    _SIGN_LAST_TS=$now
    NEXT_SIGN_TS=$now
}

# Registers a key holding `can_manage_keys` so `api_call` signs its requests automatically. Usage:
# register_manager_key API_KEY SIGNING_SECRET
register_manager_key() {
    local api_key="$1" secret="$2"
    [ -n "$api_key" ] && [ -n "$secret" ] && KEY_SIGNING_SECRET["$api_key"]="$secret"
}

# Performs an HTTP request and leaves the outcome in $RESP_STATUS / $RESP_BODY. Every call prints
# a timestamped, colored "[STATUS] METHOD /path" line followed by the jq-formatted response body.
# Usage: api_call METHOD PATH [API_KEY] [JSON_BODY] [X_FORWARDED_FOR] [EXTRA_HEADER]
#
# Auto-signs when $api_key is a registered `can_manage_keys` holder (see `KEY_SIGNING_SECRET`
# above) — the server requires it unconditionally for that scope, so every caller of this function
# gets it for free rather than needing its own signed variant.
api_call() {
    local method="$1" path="$2" api_key="${3:-}" data="${4:-}" xff="${5:-}" extra="${6:-}"
    local args=(-s -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method")
    [ -n "$api_key" ] && args+=(-H "X-API-Key: $api_key")
    local signed_note=""
    local secret="${KEY_SIGNING_SECRET[$api_key]:-}"
    if [ -n "$api_key" ] && [ -n "$secret" ]; then
        next_sign_ts
        local sts="$NEXT_SIGN_TS"
        local sig; sig=$(sign_canonical "$secret" "$method" "$path" "$sts" "$data")
        args+=(-H "X-Timestamp: $sts" -H "X-Signature-256: sha256=$sig")
        signed_note=" ${DIM}(auto-signed)${RESET}"
    fi
    [ -n "$xff" ] && args+=(-H "X-Forwarded-For: $xff")
    [ -n "$extra" ] && args+=(-H "$extra")
    if [ -n "$data" ]; then
        args+=(-H "Content-Type: application/json" -d "$data")
    fi
    RESP_STATUS=$(curl "${args[@]}" "$BASE_URL$path")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    local color; color=$(status_color "$RESP_STATUS")
    printf "%s ${color}[%s]${RESET} %-6s %s%b\n" "$(ts)" "$RESP_STATUS" "$method" "$BASE_URL$path" "$signed_note" >&2
    print_response_body
}

# Usage: check EXPECTED_STATUS "description"
check() {
    local expected="$1" description="$2"
    if [ "$RESP_STATUS" == "$expected" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description (expected $expected, got $RESP_STATUS)" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (expected $expected, got $RESP_STATUS)" >&2
    fi
}

# Usage: check_jq '.some.jq.filter' "expected value" "description"
check_jq() {
    local filter="$1" expected="$2" description="$3"
    local actual
    actual=$(echo "$RESP_BODY" | jq -r "$filter" 2>/dev/null)
    if [ "$actual" == "$expected" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description (got '$actual')" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (expected '$expected', got '$actual')" >&2
    fi
}

# Usage: check_true "jq boolean expression producing true/false" "description"
check_true() {
    local expr="$1" description="$2"
    local actual
    actual=$(echo "$RESP_BODY" | jq -e "$expr" 2>/dev/null)
    if [ "$actual" == "true" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (jq expr '$expr' was not true)" >&2
    fi
}

# Usage: check_stdout_contains "literal substring" "description"
#
# Separate from check_true because the substring is a *literal*, not a jq expression: the hostile
# payloads in §27 contain `$`, backticks, quotes and angle brackets, all of which would be
# reinterpreted if they were spliced into a filter string. `--arg` binds them as data instead.
check_stdout_contains() {
    local needle="$1" description="$2"
    local actual
    actual=$(echo "$RESP_BODY" | jq -e --arg n "$needle" '.stdout | contains($n)' 2>/dev/null)
    if [ "$actual" == "true" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (stdout lacked '$needle')" >&2
    fi
}

# Usage: check_not_contains "literal substring" "description"
#
# The negative counterpart to `check_stdout_contains`, over the *whole* response body rather than
# `.stdout`, and the shape most security assertions actually need: "this response must not carry
# that secret". Adopted from `example/simply_ip_exporter`, which pairs it with `check_contains`.
#
# Matched against the raw body, not through jq, so a value leaking in an unexpected *field* is still
# caught — a jq path assertion only ever looks where you already suspected.
check_not_contains() {
    local needle="$1" description="$2"
    if [ -z "$needle" ]; then
        # An empty needle matches everything and would pass silently forever.
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (empty needle — the assertion is vacuous)" >&2
        return
    fi
    if [[ "$RESP_BODY" == *"$needle"* ]]; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (the body contains it)" >&2
    else
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description" >&2
    fi
}

# Performs a request and additionally captures the response `Content-Type` into $RESP_CTYPE.
#
# Separate from `api_call` rather than folded into it: every other assertion in this suite is about
# the body or the status, and widening the common path to capture headers for all ~900 of them would
# make every request write and read a second temporary file for the benefit of one section.
#
# Usage: envelope_call METHOD PATH [API_KEY] [RAW_BODY]
envelope_call() {
    local method="$1" path="$2" api_key="${3:-}" data="${4:-}"
    local headers="$WORK_DIR/resp_headers"
    local args=(-s -o "$RESP_BODY_FILE" -D "$headers" -w "%{http_code}" -X "$method")
    [ -n "$api_key" ] && args+=(-H "X-API-Key: $api_key")
    [ -n "$data" ] && args+=(-H "Content-Type: application/json" --data-binary "$data")
    RESP_STATUS=$(curl "${args[@]}" "$BASE_URL$path")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    # Lowercased and trimmed: header names are case-insensitive and the value carries a trailing CR.
    RESP_CTYPE=$(grep -i '^content-type:' "$headers" 2>/dev/null | tail -1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//')
    local color; color=$(status_color "$RESP_STATUS")
    printf "%s ${color}[%s]${RESET} %-6s %s ${DIM}(%s)${RESET}\n" \
        "$(ts)" "$RESP_STATUS" "$method" "$BASE_URL$path" "${RESP_CTYPE:-no content-type}" >&2
    print_response_body
}

# Usage: check_envelope EXPECTED_STATUS "description"
#
# The three properties that make a refusal machine-readable, asserted together because they fail
# independently and any two passing would still leave a client unable to act: the status, the
# `Content-Type` a client picks its parser from, and a non-empty `error` string.
check_envelope() {
    local expected="$1" description="$2"
    local problems=""
    [ "$RESP_STATUS" != "$expected" ] && problems="status=$RESP_STATUS (want $expected)"
    case "$RESP_CTYPE" in
        application/json*) ;;
        *) problems="$problems content-type='${RESP_CTYPE:-none}'" ;;
    esac
    local message
    message=$(echo "$RESP_BODY" | jq -r 'if type == "object" and has("error") then .error else empty end' 2>/dev/null)
    [ -z "$message" ] && problems="$problems body-has-no-error-string"

    if [ -z "$problems" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description ($problems)" >&2
    fi
}

# Usage: skip "why this section did not run"
#
# A *counted, reported* skip. Adopted from `example/simply_ip_sync`, and it exists for the same
# reason the two `#[ignore]`d Rust tests do: a section that quietly does nothing reports the same
# green as one that ran, and it does so precisely on the host that lacks the dependency — the host
# where someone would most want to know. `warn` alone scrolls past; this lands in the summary.
skip() {
    SKIP_COUNT=$((SKIP_COUNT + 1))
    echo -e "$(ts)   ${YELLOW}⊘ SKIP${RESET} $*" >&2
}

# Usage: check_local "actual" "expected" "description" — for assertions about local state
# (files on disk, computed values) rather than an HTTP response.
check_local() {
    local actual="$1" expected="$2" description="$3"
    if [ "$actual" == "$expected" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $description (got '$actual')" >&2
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo -e "$(ts)   ${RED}✗ FAIL${RESET} $description (expected '$expected', got '$actual')" >&2
    fi
}

# Writes an executable /bin/sh hook script into $HOOK_DIR and echoes its absolute path.
# Usage: SCRIPT_PATH=$(make_hook_script name.sh 'body')
make_hook_script() {
    local name="$1" body="$2"
    local path="$HOOK_DIR/$name"
    printf '#!/bin/sh\n%s\n' "$body" > "$path"
    chmod 755 "$path"
    echo "$path"
}

# Whether something is already listening on a TCP port, using bash's own /dev/tcp rather than
# ss/lsof/fuser so the check works on any bash without extra tooling. A successful connect means
# the port is taken.
port_in_use() {
    local port="$1"
    # The subshell's exit status is the connect result, and the descriptor it opens dies with it,
    # so nothing leaks into the caller's shell.
    (exec 3<>"/dev/tcp/$BIND_HOST/$port") 2>/dev/null
}

# Resolves $SERVER_PORT: an explicitly requested port is used as-is (and its being busy is a hard
# error — silently moving would defeat the point of pinning it), otherwise the first free port at
# or above 3000 is chosen.
pick_port() {
    if [ -n "$REQUESTED_PORT" ]; then
        if port_in_use "$REQUESTED_PORT"; then
            err "PORT=$REQUESTED_PORT was requested but something is already listening on it."
            exit 1
        fi
        SERVER_PORT="$REQUESTED_PORT"
        log "Using explicitly requested port $SERVER_PORT"
        return
    fi

    local candidate
    for candidate in $(seq 3000 3100); do
        if ! port_in_use "$candidate"; then
            SERVER_PORT="$candidate"
            if [ "$candidate" -ne 3000 ]; then
                log "Port 3000 is busy; using the next free port $SERVER_PORT"
            else
                log "Using default port $SERVER_PORT"
            fi
            return
        fi
    done

    err "No free port found in the range 3000-3100. Set PORT=<port> explicitly."
    exit 1
}

cleanup() {
    # §45 clears this once its instance has exited on its own. A value still here means the section
    # was interrupted, so the instance is stopped rather than left holding a port and a database.
    if [ -n "$SHUTDOWN_SERVER_PID" ] && kill -0 "$SHUTDOWN_SERVER_PID" 2>/dev/null; then
        log "Stopping shutdown-test server (pid $SHUTDOWN_SERVER_PID)..."
        kill "$SHUTDOWN_SERVER_PID" 2>/dev/null || true
        wait "$SHUTDOWN_SERVER_PID" 2>/dev/null || true
    fi
    if [ -n "$STRICT_SERVER_PID" ] && kill -0 "$STRICT_SERVER_PID" 2>/dev/null; then
        log "Stopping strict-proxy server (pid $STRICT_SERVER_PID)..."
        kill "$STRICT_SERVER_PID" 2>/dev/null || true
        wait "$STRICT_SERVER_PID" 2>/dev/null || true
    fi
    if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
        log "Stopping server (pid $SERVER_PID)..."
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

# ── Preflight ────────────────────────────────────────────────────────────────

log_section "Preflight"

for bin in curl jq cargo; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        err "$bin is required but not found on PATH"
        exit 1
    fi
    log "Found $bin: $(command -v "$bin")"
done

if ! command -v cargo-audit >/dev/null 2>&1 && ! cargo audit --version >/dev/null 2>&1; then
    log "cargo-audit not found on PATH; attempting to install via 'cargo install cargo-audit --locked'..."
    if ! cargo install cargo-audit --locked; then
        err "cargo-audit is required for dependency security audits but is missing and could not be installed."
        exit 1
    fi
fi
log "Found cargo-audit: $(command -v cargo-audit 2>/dev/null || echo "cargo audit subcommand")"

pick_port
BASE_URL="http://$BIND_HOST:$SERVER_PORT"
log "Test server base URL: $BASE_URL"

# openssl is a *soft* dependency: only the HMAC body-signing section needs it to compute a
# signature the way a real client would. Its absence degrades that one section to a warning +
# skip rather than failing the suite.
HAVE_OPENSSL=0
if command -v openssl >/dev/null 2>&1; then
    HAVE_OPENSSL=1
    log "Found openssl: $(command -v openssl) (used for HMAC signature verification)"
else
    warn "openssl not found — HMAC signature verification (§12) will be skipped."
fi

mkdir -p "$HOOK_DIR"
# Resolve to the physical path: it is handed to the server as ALLOWED_SCRIPT_ROOTS, and the
# server compares it against canonicalized script paths. On systems where the temp directory is
# itself a symlink (e.g. /tmp -> /private/tmp), the literal and physical forms differ and every
# containment check would fail for the wrong reason.
HOOK_DIR="$(cd "$HOOK_DIR" && pwd -P)"

# ── Dependencies & Security Audit ────────────────────────────────────────────

log_section "Dependencies & Security Audit"

log "Running cargo update in $PROJECT_ROOT ..."
if ! (cd "$PROJECT_ROOT" && cargo update >"$WORK_DIR/cargo_update.log" 2>&1); then
    err "cargo update failed:"
    cat "$WORK_DIR/cargo_update.log" >&2
    exit 1
fi
log "cargo update succeeded."

log "Running cargo audit in $PROJECT_ROOT ..."
(cd "$PROJECT_ROOT" && { [ -f Cargo.lock ] || cargo generate-lockfile --quiet; })
check_uncompiled() {
    local label="$1"; shift
    local out err_file err rc
    err_file="$(mktemp)"
    if out="$(cd "$PROJECT_ROOT" && CARGO_TERM_COLOR=never "$@" 2>"$err_file")"; then
        err="$(cat "$err_file")"
        rm -f -- "$err_file"
        if [[ -n "$out" ]]; then
            err "Forbidden dependency '${label}' detected in dependency tree:"
            printf '%s\n' "$out" >&2
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            err "Unexpected empty output from '$*' (stderr: $err)"
            exit 1
        fi
    else
        rc=$?
        err="$(cat "$err_file")"
        rm -f -- "$err_file"
        if [[ "$rc" -ne 101 || "$err" != *"did not match any packages"* ]]; then
            err "Unexpected '$*' failure (exit $rc): $err"
            exit 1
        fi
    fi
}
check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
check_uncompiled chrono-tz cargo tree --prefix none --format '{p}' --target all -i chrono-tz
check_uncompiled sea-orm-migration cargo tree --prefix none --format '{p}' --target all -i sea-orm-migration
check_uncompiled tokio-cron-scheduler cargo tree --prefix none --format '{p}' --target all -i tokio-cron-scheduler
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
if ! (cd "$PROJECT_ROOT" && cargo audit --deny warnings --ignore RUSTSEC-2026-0543 >"$WORK_DIR/cargo_audit.log" 2>&1); then
    err "cargo audit detected vulnerabilities or failed:"
    cat "$WORK_DIR/cargo_audit.log" >&2
    exit 1
fi
log "cargo audit passed cleanly."

# ── Build & start ────────────────────────────────────────────────────────────

log_section "Build"
log "Running cargo build in $PROJECT_ROOT ..."
if ! (cd "$PROJECT_ROOT" && cargo build --quiet 2>"$WORK_DIR/build.log"); then
    err "Build failed:"
    cat "$WORK_DIR/build.log" >&2
    exit 1
fi
log "Build succeeded."

log_section "Boot"
log "Starting server on $BIND_HOST:$SERVER_PORT against a fresh database at $DB_PATH"
log "Using INITIAL_MASTER_KEY for deterministic bootstrap (no log-scraping needed)"
# ALLOWED_ENV_VARS=PATH pins the passthrough allowlist so §7's isolation assertions are exact:
# anything other than PATH and HOOK_PARAM_* showing up in a child's environment is a real leak.
# ALLOWED_SCRIPT_ROOTS is pinned to the throwaway hook directory, so every hook the suite creates
# exercises the containment check on the happy path, and §21 can prove a path outside it is
# refused without needing a second server instance.
# TRUSTED_PROXIES names the loopback address the suite connects from, which is what puts this
# instance on the "behind a reverse proxy" path so §15 can drive bound_ips with X-Forwarded-For.
# It is deliberately NOT the default: §30 boots a second instance without it to prove that an
# unconfigured daemon ignores forwarding headers entirely.
#
# Both spellings are configured at once — the literal address and the `localhost` *hostname* that
# resolves to it. That is the Docker/Traefik shape (a proxy named rather than addressed, because the
# orchestrator assigns its IP), and it lets §30 prove name resolution works against a real DNS
# lookup rather than a stub.
DATABASE_URL="sqlite://$DB_PATH?mode=rwc" RUST_LOG=info INITIAL_MASTER_KEY="$MASTER_KEY" \
    ALLOWED_ENV_VARS="PATH" LOG_RETENTION_DAYS=30 SIGNATURE_MAX_AGE_SECONDS=300 \
    ALLOWED_SCRIPT_ROOTS="$HOOK_DIR" \
    TRUSTED_PROXIES="$BIND_HOST,localhost" \
    BIND_HOST="$BIND_HOST" PORT="$SERVER_PORT" \
    "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

log "Waiting for the server to become ready (pid $SERVER_PID)..."
READY=0
for _ in $(seq 1 60); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        err "Server process exited during startup. Log:"
        cat "$SERVER_LOG" >&2
        exit 1
    fi
    # Readiness is decided purely by whether the HTTP listener answers on a real API route —
    # never by log content, which may be buffered and lag behind the process actually being ready
    # to serve. `/api/hooks` sits behind auth middleware, so an unauthenticated probe returns 401
    # rather than a connection failure once the server is up.
    STATUS_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/api/hooks" 2>/dev/null)
    case "$STATUS_CODE" in
        200|401|404)
            READY=1
            break
            ;;
    esac
    sleep 0.5
done
if [ "$READY" -ne 1 ]; then
    err "Server did not become ready in time. Log:"
    cat "$SERVER_LOG" >&2
    exit 1
fi
log "Server is up."

# The readiness probe above already proves the server bound the requested host:port (nothing else
# is listening there), and this pins the startup log line that reports it.
check_local "$(grep -c "listening on http://$BIND_HOST:$SERVER_PORT" "$SERVER_LOG")" "1" \
    "the server honored BIND_HOST=$BIND_HOST and PORT=$SERVER_PORT"

# ─────────────────────────────────────────────────────────────
# Monitoring probes
# ─────────────────────────────────────────────────────────────
#
# Checked against the real server rather than only in `tests/health_probes.rs`, because the risk
# these cover only exists here: the probes are mounted on the root router alongside a `ServeDir`
# static fallback, and whether `/health` reaches the handler or a file on disk is a question about a
# real filesystem. They are also the only routes in the service that must answer with no credential,
# so every call below deliberately passes an empty API key.

api_call GET "/health"
check "200" "liveness answers with no credential at all"
check_jq ".status" "ok" "liveness reports ok"
check_jq ".service" "simply_hook_executor" "liveness names the service"
check_true 'length == 2' "the public liveness body discloses exactly two fields"

api_call GET "/healthz"
check "200" "the Kubernetes-idiomatic /healthz spelling is accepted too"

api_call GET "/ready"
check "200" "readiness answers with no credential"
check_jq ".status" "ready" "readiness reports ready"
check_jq ".database" "up" "readiness reports the database as up"

api_call GET "/readyz"
check "200" "the /readyz spelling is accepted too"

# A bogus credential is ignored rather than validated — positive evidence that no auth layer sits in
# front of these routes, which "works without a header" alone would not prove.
api_call GET "/health" "not-a-real-key"
check "200" "a garbage X-API-Key neither helps nor hinders the liveness probe"

# ...while the authenticated tree is untouched by the merge that mounted them.
api_call GET "/api/settings"
check "401" "adding the probes did not open the authenticated tree"

api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "the deterministic INITIAL_MASTER_KEY authenticates"
check_jq ".is_master" "true" "it reports is_master=true"
check_jq ".can_manage_hooks" "true" "the bootstrap master can manage hooks"

# ── 1. Basic authentication ─────────────────────────────────────────────────

log_section "1. Basic Authentication"

api_call GET "/api/auth/me"
check "401" "no X-API-Key header is rejected"

api_call GET "/api/auth/me" "not-a-real-key"
check "401" "an invalid key is rejected"

api_call POST "/api/hooks/anything/execute" "not-a-real-key" '{}'
check "401" "an invalid key cannot reach the execute endpoint"

# ── 2. Hook lifecycle ───────────────────────────────────────────────────────

log_section "2. Hook Lifecycle (Create / Read / Update / Delete)"

ECHO_SCRIPT=$(make_hook_script "echo_hook.sh" 'echo "hello ${HOOK_PARAM_TARGET}"
echo "diagnostics" >&2')

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"echo_hook\",\"description\":\"Greets a target\",\"script_path\":\"$ECHO_SCRIPT\",\"default_timeout_seconds\":10,\"parameters\":[{\"param_key\":\"target\",\"is_required\":true}]}"
check "200" "create a hook with an inline parameter contract"
ECHO_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".can_execute" "true" "the creating key is auto-granted execute rights"
check_jq ".can_manage" "true" "the creating key is auto-granted manage rights"
check_jq ".parameters | length" "1" "the inline parameter was declared"
log "echo_hook id: $ECHO_HOOK_ID"

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"echo_hook\",\"script_path\":\"$ECHO_SCRIPT\"}"
check "409" "a duplicate hook name is a conflict, not a 500"

api_call GET "/api/hooks/$ECHO_HOOK_ID" "$MASTER_KEY"
check "200" "fetch the hook by UUID"

api_call GET "/api/hooks/echo_hook" "$MASTER_KEY"
check "200" "fetch the same hook by name"
check_jq ".id" "$ECHO_HOOK_ID" "UUID and name address the same hook"

api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$MASTER_KEY" '{"default_timeout_seconds":20}'
check "200" "update the hook timeout"
check_jq ".default_timeout_seconds" "20" "the new timeout is persisted"

api_call POST "/api/hooks" "$MASTER_KEY" '{"name":"relative","script_path":"not/absolute.sh"}'
check "400" "a relative script_path is rejected"

api_call POST "/api/hooks" "$MASTER_KEY" '{"name":"traversal","script_path":"/usr/../etc/shadow"}'
check "400" "a traversing script_path is rejected"

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"bad_timeout\",\"script_path\":\"$ECHO_SCRIPT\",\"default_timeout_seconds\":0}"
check "400" "a non-positive timeout is rejected"

# ── 3. Hook parameter contract ──────────────────────────────────────────────

log_section "3. Hook Parameter Contract"

api_call POST "/api/hooks/$ECHO_HOOK_ID/parameters" "$MASTER_KEY" '{"param_key":"greeting","default_value":"hi","is_required":true,"description":"Greeting word"}'
check "200" "declare a second parameter with a default value"
GREETING_PARAM_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$ECHO_HOOK_ID/parameters" "$MASTER_KEY" '{"param_key":"greeting"}'
check "409" "re-declaring the same parameter key is a conflict"

api_call POST "/api/hooks/$ECHO_HOOK_ID/parameters" "$MASTER_KEY" '{"param_key":"9 invalid"}'
check "400" "an unusable param_key is rejected"

api_call GET "/api/hooks/$ECHO_HOOK_ID/parameters" "$MASTER_KEY"
check "200" "list the parameter contract"
check_jq "length" "2" "both parameters are declared"

api_call PUT "/api/hooks/$ECHO_HOOK_ID/parameters/$GREETING_PARAM_ID" "$MASTER_KEY" '{"default_value":"hello"}'
check "200" "update a parameter default"
check_jq ".default_value" "hello" "the new default is persisted"

api_call DELETE "/api/hooks/$ECHO_HOOK_ID/parameters/$GREETING_PARAM_ID" "$MASTER_KEY"
check "204" "remove the parameter"

# ── 4. Execution & output capture ───────────────────────────────────────────

log_section "4. Execution, Output Capture & Exit Codes"

api_call POST "/api/hooks/$ECHO_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"target":"world"}}'
check "200" "execute the hook"
check_jq ".status" "SUCCESS" "a zero exit is recorded as SUCCESS"
check_jq ".exit_code" "0" "the exit code is captured"
check_jq ".stdout | rtrimstr(\"\n\")" "hello world" "stdout is captured with the parameter interpolated"
check_jq ".stderr | rtrimstr(\"\n\")" "diagnostics" "stderr is captured separately"
check_jq ".parameters.target" "world" "the resolved parameters are recorded"
FIRST_EXEC_ID=$(echo "$RESP_BODY" | jq -r '.id')

FAIL_SCRIPT=$(make_hook_script "fail_hook.sh" 'echo "went wrong" >&2
exit 42')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"fail_hook\",\"script_path\":\"$FAIL_SCRIPT\"}"
check "200" "create a deliberately failing hook"
FAIL_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$FAIL_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "a failing script still completes the request"
check_jq ".status" "FAILED" "a non-zero exit is recorded as FAILED"
check_jq ".exit_code" "42" "the non-zero exit code is preserved"
check_jq ".stderr | rtrimstr(\"\n\")" "went wrong" "the failure message is captured"

MISSING_SCRIPT="$HOOK_DIR/definitely_absent.sh"
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"ghost_hook\",\"script_path\":\"$MISSING_SCRIPT\"}"
check "200" "a hook may be declared before its script is deployed"
GHOST_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$GHOST_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "400" "executing a hook whose script is missing is rejected up front"

# ── 5. Parameter resolution & validation ────────────────────────────────────

log_section "5. Parameter Resolution & Validation"

PARAM_SCRIPT=$(make_hook_script "param_hook.sh" 'echo "argv:$1|$2"
echo "env:${HOOK_PARAM_ALPHA}|${HOOK_PARAM_BETA}"')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"param_hook\",\"script_path\":\"$PARAM_SCRIPT\",\"parameters\":[{\"param_key\":\"alpha\",\"is_required\":true},{\"param_key\":\"beta\",\"default_value\":\"from-default\",\"is_required\":true}]}"
check "200" "create a hook with a required and a defaulted parameter"
PARAM_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{}}'
check "400" "omitting a required parameter with no default is rejected"
check_true '.error | contains("alpha")' "the error names the missing parameter"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":"supplied","surprise":"nope"}}'
check "400" "an undeclared parameter is rejected rather than silently ignored"
check_true '.error | contains("surprise")' "the error names the unknown parameter"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":"supplied"}}'
check "200" "the declared default fills in for the omitted parameter"
check_true '.stdout | contains("argv:supplied|from-default")' "parameters are passed as positional CLI arguments in declaration order"
check_true '.stdout | contains("env:supplied|from-default")' "parameters are injected as HOOK_PARAM_<KEY> variables"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"alpha":"flat-payload"}'
check "200" "a flat JSON body (no \"parameters\" wrapper) is accepted"
check_true '.stdout | contains("argv:flat-payload|from-default")' "the flat payload resolved the same way"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":["not","a","scalar"]}}'
check "400" "a non-scalar array parameter value is rejected"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":{"nested":"object"}}}'
check "400" "a nested-object parameter value is rejected"

# JSON null means "not supplied" rather than "empty string", so the declared default applies.
api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":"given","beta":null}}'
check "200" "a null parameter falls back to its declared default"
check_jq ".parameters.beta" "from-default" "null did not override the default"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":null}}'
check "400" "null on a required parameter with no default is still missing"

# An explicit empty string is distinguishable from null and does override the default.
api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":"given","beta":""}}'
check "200" "an explicit empty string is accepted"
check_jq ".parameters.beta" "" "the empty string overrode the default"

api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"alpha":7,"beta":true}}'
check "200" "numeric and boolean scalars are accepted"
check_true '.stdout | contains("argv:7|true")' "scalars are stringified for argv"

# Positional order must be declaration order, and must not drift between identical calls.
api_call POST "/api/hooks/$PARAM_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"alpha":"one"}}'
check "200" "dry-run the parameter hook"
ORDER_FIRST=$(echo "$RESP_BODY" | jq -r '.command.args | join(",")')
api_call POST "/api/hooks/$PARAM_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"alpha":"one"}}'
check "200" "dry-run it again"
ORDER_SECOND=$(echo "$RESP_BODY" | jq -r '.command.args | join(",")')
check_local "$ORDER_FIRST" "one,from-default" "argument order follows declaration order"
check_local "$ORDER_SECOND" "$ORDER_FIRST" "argument order is stable across identical calls"

# A parameter declared later appends rather than reshuffling existing positions.
api_call POST "/api/hooks/$PARAM_HOOK_ID/parameters" "$MASTER_KEY" '{"param_key":"gamma","default_value":"appended","is_required":true}'
check "200" "declare a third parameter after the fact"
api_call POST "/api/hooks/$PARAM_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"alpha":"one"}}'
check "200" "dry-run after the new declaration"
check_jq ".command.args | join(\",\")" "one,from-default,appended" "the new parameter appended at the end"

# ── 6. Shell injection safety ───────────────────────────────────────────────

log_section "6. Shell Injection Safety"

CANARY_FILE="$WORK_DIR/injection_canary"
INJECT_SCRIPT=$(make_hook_script "inject_hook.sh" 'echo "got:[$1]"')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"inject_hook\",\"script_path\":\"$INJECT_SCRIPT\",\"parameters\":[{\"param_key\":\"payload\",\"is_required\":true}]}"
check "200" "create a hook that echoes its first positional argument"
INJECT_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# If any layer passed this through a shell, the `touch` would run and create the canary file.
INJECTION_PAYLOAD="; touch $CANARY_FILE; echo pwned"
api_call POST "/api/hooks/$INJECT_HOOK_ID/execute" "$MASTER_KEY" \
    "$(jq -nc --arg p "$INJECTION_PAYLOAD" '{parameters:{payload:$p}}')"
check "200" "a shell-metacharacter payload executes as inert data"
check_jq ".stdout | rtrimstr(\"\n\")" "got:[$INJECTION_PAYLOAD]" "the payload reached the script verbatim as one argument"
if [ -e "$CANARY_FILE" ]; then
    check_local "canary created" "canary absent" "no shell interpretation occurred"
else
    check_local "canary absent" "canary absent" "no shell interpretation occurred"
fi

# ── 7. Environment isolation ────────────────────────────────────────────────

log_section "7. Environment Isolation (env_clear + allowlist passthrough)"

ENV_SCRIPT=$(make_hook_script "env_hook.sh" 'env | sort')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"env_hook\",\"script_path\":\"$ENV_SCRIPT\",\"parameters\":[{\"param_key\":\"secret_value\",\"is_required\":true}]}"
check "200" "create an environment-dumping hook"
ENV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$ENV_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"secret_value":"injected"}}'
check "200" "execute the environment-dumping hook"
check_true '.stdout | contains("PATH=")' "the allowlisted PATH variable is inherited"
check_true '.stdout | contains("HOOK_PARAM_SECRET_VALUE=injected")' "the parameter is injected uppercased and prefixed"
# The server process inherits this script's own environment, which includes DATABASE_URL and
# INITIAL_MASTER_KEY — neither is on the allowlist, so neither may reach a hook.
check_true '.stdout | contains("DATABASE_URL") | not' "the daemon's DATABASE_URL does not leak into hooks"
check_true '.stdout | contains("INITIAL_MASTER_KEY") | not' "the bootstrap secret does not leak into hooks"

# ── 8. Dry run (/test) ──────────────────────────────────────────────────────

log_section "8. Dry-Run Preview"

DRYRUN_CANARY="$WORK_DIR/dryrun_canary"
DRY_SCRIPT=$(make_hook_script "dry_hook.sh" "touch $DRYRUN_CANARY")
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"dry_hook\",\"script_path\":\"$DRY_SCRIPT\",\"default_timeout_seconds\":17,\"parameters\":[{\"param_key\":\"alpha\",\"is_required\":true},{\"param_key\":\"beta\",\"default_value\":\"fallback\",\"is_required\":true}]}"
check "200" "create a hook with an observable side effect"
DRY_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$DRY_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"alpha":"supplied"}}'
check "200" "dry-run the hook"
check_jq ".would_execute" "true" "the preview reports the hook is runnable"
check_jq ".timeout_seconds" "17" "the preview reports the effective timeout"
check_jq ".command.program" "$DRY_SCRIPT" "the preview names the exact program"
check_jq ".command.args | join(\",\")" "supplied,fallback" "the preview lists the exact argument vector"
check_jq ".command.env.HOOK_PARAM_ALPHA" "supplied" "the preview shows the injected environment"
check_jq ".resolved_parameters.beta" "fallback" "the preview shows merged defaults"
if [ -e "$DRYRUN_CANARY" ]; then
    check_local "side effect ran" "no side effect" "a dry run does not spawn the script"
else
    check_local "no side effect" "no side effect" "a dry run does not spawn the script"
fi

api_call POST "/api/hooks/$DRY_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{}}'
check "200" "a dry run with missing parameters still returns a preview"
check_jq ".would_execute" "false" "the preview reports the hook would be blocked"
check_jq ".missing_required | join(\",\")" "alpha" "the preview lists the missing required parameters"

# ── 9. RBAC matrix ──────────────────────────────────────────────────────────

log_section "9. RBAC Matrix (execute-only / manage-only / no-access)"

# Creates a key and leaves its plaintext/id in $CREATED_KEY / $CREATED_ID. Deliberately does NOT
# run in a subshell — those globals need to propagate back to the calling scope.
create_scoped_key() {
    local name="$1" extra="${2:-}"
    api_call POST "/api/keys" "$MASTER_KEY" "{\"name\":\"$name\",\"bound_ips\":\"0.0.0.0/0\"$extra}"
    check "200" "create scoped key '$name'"
    CREATED_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
    CREATED_ID=$(echo "$RESP_BODY" | jq -r '.id')
    CREATED_KEY_ID=$(echo "$RESP_BODY" | jq -r '.key_id')
    CREATED_SIGNING_SECRET=$(echo "$RESP_BODY" | jq -r '.signing_secret')
    # `CreateApiKeyResponse` does not echo back `can_manage_keys` — the request payload is the only
    # place this key's scope is stated, so that is what registration keys off.
    case "$extra" in
        *'"can_manage_keys":true'*) register_manager_key "$CREATED_KEY" "$CREATED_SIGNING_SECRET" ;;
    esac
}

# Creates a key *as* an arbitrary actor rather than as master, so `parent_key_id` records the real
# parent. `RBAC_MODEL.md` §4 scopes visibility by subtree: two keys both created by master are
# siblings and invisible to each other, so an actor that must administer a target has to have
# created it — which is what a real deployment does anyway.
create_key_as() {
    local actor="$1" name="$2" extra="${3:-}"
    api_call POST "/api/keys" "$actor" "{\"name\":\"$name\",\"bound_ips\":\"0.0.0.0/0\"$extra}"
    check "200" "create key '$name' as its parent"
    CREATED_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
    CREATED_ID=$(echo "$RESP_BODY" | jq -r '.id')
    CREATED_SIGNING_SECRET=$(echo "$RESP_BODY" | jq -r '.signing_secret')
    case "$extra" in
        *'"can_manage_keys":true'*) register_manager_key "$CREATED_KEY" "$CREATED_SIGNING_SECRET" ;;
    esac
}

create_scoped_key "Execute-Only Key"
EXEC_KEY="$CREATED_KEY"; EXEC_ID="$CREATED_ID"
EXEC_KEY_ID="$CREATED_KEY_ID"; EXEC_SIGNING_SECRET="$CREATED_SIGNING_SECRET"
# A Parent, not a Daughter. R2 makes managing a hook a conjunction of `can_manage_keys` and a
# `can_manage` row, so a "manage-only" key in the pre-R2 sense — the row alone — can no longer edit
# anything. §1's Tiers matrix is explicit that a Daughter never manages resources. The Daughter-side
# refusals are asserted in §40 below.
create_scoped_key "Manage-Only Key" ',"can_manage_keys":true'
MANAGE_KEY="$CREATED_KEY"; MANAGE_ID="$CREATED_ID"
create_scoped_key "No-Access Key"
NOACCESS_KEY="$CREATED_KEY"; NOACCESS_ID="$CREATED_ID"
create_scoped_key "Hook Creator Key" ',"can_manage_hooks":true'
CREATOR_KEY="$CREATED_KEY"; CREATOR_ID="$CREATED_ID"

api_call POST "/api/keys/$EXEC_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$ECHO_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
check "200" "grant execute-only rights on echo_hook (by hook_id)"

api_call POST "/api/keys/$MANAGE_ID/permissions" "$MASTER_KEY" '{"hook_name":"echo_hook","can_execute":false,"can_manage":true}'
check "200" "grant manage-only rights on echo_hook (by hook_name)"

api_call POST "/api/hooks/$ECHO_HOOK_ID/execute" "$EXEC_KEY" '{"parameters":{"target":"scoped"}}'
check "200" "the execute-only key can run the hook"

api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$EXEC_KEY" '{"name":"hijacked"}'
check "403" "the execute-only key cannot modify the hook"

api_call DELETE "/api/hooks/$ECHO_HOOK_ID" "$EXEC_KEY"
check "403" "the execute-only key cannot delete the hook"

api_call POST "/api/hooks/$ECHO_HOOK_ID/execute" "$MANAGE_KEY" '{"parameters":{"target":"nope"}}'
check "403" "the manage-only key cannot run the hook"

api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$MANAGE_KEY" '{"description":"managed"}'
check "200" "the manage-only key can modify the hook"

api_call POST "/api/hooks/$ECHO_HOOK_ID/execute" "$NOACCESS_KEY" '{"parameters":{"target":"nope"}}'
# §4 oracle discipline: no row at all means the hook is invisible, so the answer is the one a
# hook id that was never issued gives. §38 proves the two are byte-identical.
check "404" "the no-access key cannot run the hook"

api_call GET "/api/hooks/$ECHO_HOOK_ID" "$NOACCESS_KEY"
check "404" "the no-access key cannot even read the hook definition"

api_call GET "/api/hooks" "$NOACCESS_KEY"
check "200" "listing hooks is allowed for any authenticated key"
check_jq "length" "0" "...but returns nothing without a mapping"

api_call POST "/api/hooks" "$NOACCESS_KEY" "{\"name\":\"unauthorized\",\"script_path\":\"$ECHO_SCRIPT\"}"
check "403" "a key without can_manage_hooks cannot create hooks"

api_call GET "/api/keys" "$NOACCESS_KEY"
check "403" "a key without can_manage_keys cannot list keys"

api_call GET "/api/audit-logs" "$NOACCESS_KEY"
check "403" "audit logs are master-only"

api_call GET "/api/settings" "$NOACCESS_KEY"
check "403" "system settings are master-only"

# ── 10. Auto-provisioning on creation ───────────────────────────────────────

log_section "10. Creator Auto-Provisioning"

CREATOR_SCRIPT=$(make_hook_script "creator_hook.sh" 'echo created-by-scoped-key')
api_call POST "/api/hooks" "$CREATOR_KEY" "{\"name\":\"creator_hook\",\"script_path\":\"$CREATOR_SCRIPT\"}"
check "200" "a can_manage_hooks key creates its own hook"
CREATOR_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/auth/me" "$CREATOR_KEY"
check "200" "read the creator key's own scope"
check_true '[.hook_permissions[] | select(.hook_name == "creator_hook")] | length == 1' \
    "the creator was auto-granted a permission mapping on the new hook"
check_true '[.hook_permissions[] | select(.hook_name == "creator_hook") | .can_execute and .can_manage] | all' \
    "the auto-granted mapping carries both execute and manage"

api_call POST "/api/hooks/$CREATOR_HOOK_ID/execute" "$CREATOR_KEY" '{}'
check "200" "the creator can immediately execute what it created"

api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$CREATOR_KEY" '{"description":"not mine"}'
check "404" "can_manage_hooks does not grant control over someone else's hook"

api_call DELETE "/api/keys/$CREATOR_ID/permissions/creator_hook" "$MASTER_KEY"
check "204" "revoke the creator's mapping by hook name"

api_call POST "/api/hooks/$CREATOR_HOOK_ID/execute" "$CREATOR_KEY" '{}'
check "404" "the revoked key can no longer execute"

# ── 11. Concurrency throttling ──────────────────────────────────────────────

log_section "11. Per-Key Concurrency Throttling (429)"

BUSY_MARKER="$WORK_DIR/busy_started"
BUSY_SCRIPT=$(make_hook_script "busy_hook.sh" 'touch "$HOOK_PARAM_MARKER"
sleep 3')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"busy_hook\",\"script_path\":\"$BUSY_SCRIPT\",\"default_timeout_seconds\":30,\"parameters\":[{\"param_key\":\"marker\",\"default_value\":\"$BUSY_MARKER\",\"is_required\":true}]}"
check "200" "create a long-running hook"
BUSY_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

create_scoped_key "Throttled Key" ',"max_concurrent_jobs":1'
THROTTLED_KEY="$CREATED_KEY"; THROTTLED_ID="$CREATED_ID"
api_call POST "/api/keys/$THROTTLED_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$BUSY_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
check "200" "grant the throttled key execute rights"

log "Starting a background execution to occupy the key's single slot..."
curl -s -o "$WORK_DIR/busy_resp" -w "%{http_code}" -X POST \
    -H "X-API-Key: $THROTTLED_KEY" -H "Content-Type: application/json" -d '{}' \
    "$BASE_URL/api/hooks/$BUSY_HOOK_ID/execute" > "$WORK_DIR/busy_status" &
BUSY_REQ_PID=$!

# Wait until the script has demonstrably started, so the second request is guaranteed to contend
# for the single permit rather than racing the first request's own setup.
BUSY_STARTED=0
for _ in $(seq 1 100); do
    if [ -e "$BUSY_MARKER" ]; then
        BUSY_STARTED=1
        break
    fi
    sleep 0.05
done
check_local "$BUSY_STARTED" "1" "the first execution actually started"

api_call POST "/api/hooks/$BUSY_HOOK_ID/execute" "$THROTTLED_KEY" '{}'
check "429" "a second concurrent job exceeds max_concurrent_jobs=1"

api_call POST "/api/hooks/$BUSY_HOOK_ID/execute" "$MASTER_KEY" '{}' "" ""
check "200" "a different key's budget is unaffected by the throttled key"

wait "$BUSY_REQ_PID" 2>/dev/null || true
check_local "$(cat "$WORK_DIR/busy_status" 2>/dev/null)" "200" "the first (long-running) execution completed successfully"

api_call POST "/api/hooks/$BUSY_HOOK_ID/execute" "$THROTTLED_KEY" '{}'
check "200" "the slot is released once the process exits"

# ── 12. HMAC signature verification ─────────────────────────────────────────

log_section "12. HMAC-SHA256 Body Signing"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    # `sign_canonical` is defined near `api_call`, far above, since auto-signing needs it from the
    # very first request this suite makes.

    # Issues a fully-signed request. Usage: signed_call METHOD PATH BODY [AUTH_HEADER...] via globals
    #   $SIGN_SECRET  — signing secret
    #   $SIGN_AUTH    — the identifying header, always "X-API-Key: <key>"
    #   $SIGN_TS      — optional timestamp override (defaults to now)
    signed_call() {
        local method="$1" path="$2" body="${3:-}"
        local ts="${SIGN_TS:-$(date +%s)}"
        local sig; sig=$(sign_canonical "$SIGN_SECRET" "$method" "$path" "$ts" "$body")
        local args=(-s -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method"
                    -H "$SIGN_AUTH" -H "X-Timestamp: $ts" -H "X-Signature-256: sha256=$sig")
        [ -n "$body" ] && args+=(-H "Content-Type: application/json" -d "$body")
        RESP_STATUS=$(curl "${args[@]}" "$BASE_URL$path")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        local color; color=$(status_color "$RESP_STATUS")
        printf "%s ${color}[%s]${RESET} %-6s %s ${DIM}(signed, ts=%s)${RESET}\n" \
            "$(ts)" "$RESP_STATUS" "$method" "$BASE_URL$path" "$ts" >&2
        print_response_body
    }

    # The master signing pair, taken from the bootstrap banner.
    #
    # This used to mint a second master key through the API purely for convenience. `RBAC_MODEL.md`
    # §5 forbids that — exactly one master exists, and the API cannot create another — so the
    # banner is now the only source, which is also the path a real operator takes on first boot.
    # No pipes: `grep -o | head -1` would SIGPIPE the upstream `grep` under `pipefail` and report a
    # successful scrape as a failed command.
    SIGNING_MASTER_KEY="$MASTER_KEY"
    BANNER_SECRET_LINES=$(grep -oE '(Signing secret :|Secret:  ) [0-9a-f]+' "$SERVER_LOG" || true)
    MASTER_SIGNING_SECRET=${BANNER_SECRET_LINES%%$'\n'*}
    MASTER_SIGNING_SECRET=${MASTER_SIGNING_SECRET##* }
    check_local "${#MASTER_SIGNING_SECRET}" "64" \
        "the bootstrap banner published the master signing secret"

    SIGN_SECRET="$EXEC_SIGNING_SECRET"
    SIGN_AUTH="X-API-Key: $EXEC_KEY"
    SIGN_TS=""

    SIGNED_BODY='{"parameters":{"target":"signed"}}'
    EXEC_PATH="/api/hooks/$ECHO_HOOK_ID/execute"

    signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "200" "a correctly signed request is accepted alongside a bearer key"
    check_jq ".status" "SUCCESS" "the signed request executed"

    # --- Negative cases, one broken component at a time ---
    NOW=$(date +%s)
    GOOD_SIG=$(sign_canonical "$EXEC_SIGNING_SECRET" "POST" "$EXEC_PATH" "$NOW" "$SIGNED_BODY")

    # Tampered body, valid signature and timestamp.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOW" -H "X-Signature-256: sha256=$GOOD_SIG" \
        -d '{"parameters":{"target":"tampered"}}' "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a signature over an altered body is rejected"

    # Signature computed for a different method.
    WRONG_METHOD_SIG=$(sign_canonical "$EXEC_SIGNING_SECRET" "DELETE" "$EXEC_PATH" "$NOW" "$SIGNED_BODY")
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOW" -H "X-Signature-256: sha256=$WRONG_METHOD_SIG" \
        -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a signature computed for a different HTTP method is rejected"

    # Signature computed for a different path.
    WRONG_PATH_SIG=$(sign_canonical "$EXEC_SIGNING_SECRET" "POST" "/api/hooks/other/execute" "$NOW" "$SIGNED_BODY")
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOW" -H "X-Signature-256: sha256=$WRONG_PATH_SIG" \
        -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a signature computed for a different path is rejected"

    # Wrong secret, and the classic mistake of signing with the bearer key.
    SIGN_SECRET="definitely-not-the-secret"; signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "401" "a signature made with the wrong secret is rejected"
    SIGN_SECRET="$EXEC_KEY"; signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "401" "a signature keyed on the API key rather than the signing secret is rejected"
    SIGN_SECRET="$EXEC_SIGNING_SECRET"

    # Malformed signature headers.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOW" -H "X-Signature-256: sha256=00ff" \
        -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a bogus signature digest is rejected"

    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOW" -H "X-Signature-256: notprefixed" \
        -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a signature header without the sha256= prefix is rejected"

    # --- Anti-replay window ---
    # Offsets stay well clear of the ±300s boundary: $NOW is sampled once but several signed
    # requests (each executing a script) run in between, so a ±299 offset would drift across the
    # boundary and fail intermittently. Exact boundary behaviour is unit-tested instead.
    SIGN_TS=$((NOW - 240)); signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "200" "a timestamp inside the window is accepted"
    SIGN_TS=$((NOW + 240)); signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "200" "modest forward clock skew is tolerated"
    SIGN_TS=$((NOW - 360)); signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "401" "an expired timestamp is rejected (replay window)"
    # The message is not asserted: invocation routes collapse every authentication failure into
    # one fixed body (Task 2's anti-enumeration uniformity).
    SIGN_TS=$((NOW - 86400)); signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "401" "a day-old capture is rejected"
    SIGN_TS=$((NOW + 3600)); signed_call POST "$EXEC_PATH" "$SIGNED_BODY"
    check "401" "a far-future timestamp is rejected"
    SIGN_TS=""

    # A signature with no timestamp at all cannot be replay-checked.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
        -H "X-Signature-256: sha256=$GOOD_SIG" -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a signed request with no X-Timestamp is rejected"
    # The message is not asserted here either, for the same reason.

    # Malformed timestamps are rejected rather than coerced to 'now'.
    for BAD_TS in "not-a-number" "1700000000.5" ""; do
        RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
            -H "X-API-Key: $EXEC_KEY" -H "Content-Type: application/json" \
            -H "X-Timestamp: $BAD_TS" -H "X-Signature-256: sha256=$GOOD_SIG" \
            -d "$SIGNED_BODY" "$BASE_URL$EXEC_PATH")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        check "401" "a malformed X-Timestamp ('$BAD_TS') is rejected"
    done

    # --- Signing across every HTTP method, as the SPA does ---
    SIGN_AUTH="X-API-Key: $SIGNING_MASTER_KEY"; SIGN_SECRET="$MASTER_SIGNING_SECRET"
    signed_call GET "/api/hooks" ""
    check "200" "a signed GET is accepted"
    signed_call GET "/api/executions?limit=5" ""
    check "200" "a signed GET with a query string is accepted"
    signed_call PUT "/api/hooks/$ECHO_HOOK_ID" '{"description":"signed put"}'
    check "200" "a signed PUT is accepted"
    signed_call PATCH "/api/hooks/$ECHO_HOOK_ID" '{"description":"signed patch"}'
    check "200" "a signed PATCH is accepted"

    # The query string is signed material: re-pointing it invalidates the signature.
    QS_TS=$(date +%s)
    QS_SIG=$(sign_canonical "$MASTER_SIGNING_SECRET" "GET" "/api/executions?limit=5" "$QS_TS" "")
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
        -H "X-API-Key: $SIGNING_MASTER_KEY" -H "X-Timestamp: $QS_TS" -H "X-Signature-256: sha256=$QS_SIG" \
        "$BASE_URL/api/executions?limit=1000")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "altering the query string invalidates the signature"

    SIGN_AUTH="X-API-Key: $EXEC_KEY"; SIGN_SECRET="$EXEC_SIGNING_SECRET"

    # --- Key ID + signature, with no bearer credential at all (the webhook-sender pattern) ---
    curl_signed() {
        local path="$1" api_key="$2" secret="$3" body="$4"
        local ts; ts=$(date +%s)
        local sig; sig=$(sign_canonical "$secret" "POST" "$path" "$ts" "$body")
        RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
            -H "X-API-Key: $api_key" -H "Content-Type: application/json" \
            -H "X-Timestamp: $ts" -H "X-Signature-256: sha256=$sig" -d "$body" "$BASE_URL$path")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        local color; color=$(status_color "$RESP_STATUS")
        printf "%s ${color}[%s]${RESET} %-6s %s\n" "$(ts)" "$RESP_STATUS" "POST" "$BASE_URL$path" >&2
        print_response_body
    }

    curl_signed "/webhook/echo_hook" "$EXEC_KEY" "$EXEC_SIGNING_SECRET" '{"target":"via-signature"}'
    check "200" "a signed webhook request authenticates via X-API-Key"
    check_jq ".stdout | rtrimstr(\"\n\")" "hello via-signature" "the signed webhook executed"

    curl_signed "/webhook/echo_hook" "$EXEC_KEY" "definitely-not-the-secret" '{"target":"forged"}'
    check "401" "a signature made with the wrong secret is rejected"

    # The public key_id is not a credential: it must not resolve a key record.
    curl_signed "/webhook/echo_hook" "$EXEC_KEY_ID" "$EXEC_SIGNING_SECRET" '{"target":"x"}'
    check "401" "the public key_id cannot be used as a bearer key"

    # The retired X-Key-Id header must resolve nothing at all.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-Key-Id: $EXEC_KEY_ID" -H "Content-Type: application/json" \
        -d '{"target":"legacy"}' "$BASE_URL/webhook/echo_hook")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "the retired X-Key-Id header does not authenticate"
    # The message is not asserted: /webhook/{id} is an invocation route, and every authentication
    # failure there collapses into one fixed body.

    # Rotation issues a new pair and invalidates the old secret immediately. All three credentials
    # are captured here, before any later call overwrites $RESP_BODY.
    api_call POST "/api/keys/$EXEC_ID/rotate" "$MASTER_KEY"
    check "200" "rotate the execute-only key"
    check_true '.key_id | startswith("shk_")' "rotation returns a new key id"
    check_true '.signing_secret | length == 64' "rotation returns a new 32-byte signing secret"
    ROTATED_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
    ROTATED_KEY_ID=$(echo "$RESP_BODY" | jq -r '.key_id')
    ROTATED_SECRET=$(echo "$RESP_BODY" | jq -r '.signing_secret')

    curl_signed "/webhook/echo_hook" "$EXEC_KEY" "$EXEC_SIGNING_SECRET" '{"target":"stale"}'
    check "401" "the pre-rotation key and secret no longer authenticate"

    curl_signed "/webhook/echo_hook" "$ROTATED_KEY" "$ROTATED_SECRET" '{"target":"rotated"}'
    check "200" "the rotated credentials authenticate"

    # Later sections keep using this key, so adopt the rotated credentials wholesale.
    EXEC_KEY="$ROTATED_KEY"
    EXEC_KEY_ID="$ROTATED_KEY_ID"
    EXEC_SIGNING_SECRET="$ROTATED_SECRET"
else
    skip "§12 HMAC signature verification: openssl is not available to compute a signature."
fi

# ── 13. Webhook alias ───────────────────────────────────────────────────────

log_section "13. Webhook Alias (/webhook/{name})"

api_call POST "/webhook/echo_hook" "$EXEC_KEY" '{"target":"via-webhook"}'
check "200" "the webhook alias executes a hook by name with a flat payload"
check_jq ".stdout | rtrimstr(\"\n\")" "hello via-webhook" "the flat payload was resolved into parameters"

api_call POST "/webhook/echo_hook" "$NOACCESS_KEY" '{"target":"x"}'
check "404" "the webhook alias enforces the same RBAC as /api"

api_call POST "/webhook/echo_hook"
check "401" "the webhook alias enforces authentication"

api_call POST "/webhook/does_not_exist" "$MASTER_KEY" '{}'
check "404" "an unknown hook name is a 404"

# ── 14. Execution timeout & process-group kill ──────────────────────────────

log_section "14. Execution Timeout (SIGKILL of the whole process group)"

ORPHAN_MARKER="$WORK_DIR/orphan_survived"
# Backgrounds a grandchild that would create a marker file, then blocks. Killing only the direct
# child would leave that grandchild alive to create the marker two seconds later.
SLOW_SCRIPT=$(make_hook_script "slow_hook.sh" "(sleep 2; touch $ORPHAN_MARKER) &
sleep 30")
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"slow_hook\",\"script_path\":\"$SLOW_SCRIPT\",\"default_timeout_seconds\":1}"
check "200" "create a hook with a 1-second timeout"
SLOW_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$SLOW_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "the request returns once the timeout fires"
check_jq ".status" "TIMEOUT" "the execution is recorded as TIMEOUT"
check_jq ".exit_code" "137" "the SIGKILL is reported as 128+9"

log "Waiting to confirm the backgrounded grandchild was killed too..."
sleep 3
if [ -e "$ORPHAN_MARKER" ]; then
    check_local "orphan survived" "orphan killed" "the whole process group was killed, not just the direct child"
else
    check_local "orphan killed" "orphan killed" "the whole process group was killed, not just the direct child"
fi

# ── 15. Bound IP / CIDR restrictions ────────────────────────────────────────

log_section "15. Bound IP / CIDR Restrictions"

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"CIDR Locked Key","bound_ips":"10.10.10.0/24"}'
check "200" "create a key bound to 10.10.10.0/24"
CIDR_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call GET "/api/auth/me" "$CIDR_KEY"
check "403" "a request from outside the bound range is rejected"

api_call GET "/api/auth/me" "$CIDR_KEY" "" "10.10.10.5"
check "200" "a forwarded address inside the bound range is accepted"

api_call GET "/api/auth/me" "$CIDR_KEY" "" "10.10.11.5"
check "403" "a forwarded address just outside the bound range is rejected"

api_call GET "/api/auth/me" "$CIDR_KEY" "" "10.10.10.5, 203.0.113.9"
check "403" "only the rightmost forwarded hop counts"

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Bad CIDR","bound_ips":"not-a-cidr"}'
check "400" "an invalid CIDR is rejected at creation"

# ── 16. Key lifecycle ───────────────────────────────────────────────────────

log_section "16. Key Lifecycle (Update / Rotate / Delete)"

create_scoped_key "Lifecycle Key"
LIFECYCLE_KEY="$CREATED_KEY"; LIFECYCLE_ID="$CREATED_ID"

api_call PUT "/api/keys/$LIFECYCLE_ID" "$MASTER_KEY" '{"name":"Lifecycle Key Renamed","max_concurrent_jobs":7}'
check "200" "update the key's name and concurrency budget"
check_jq ".max_concurrent_jobs" "7" "the new budget is persisted"

api_call GET "/api/auth/me" "$LIFECYCLE_KEY"
check "200" "the key still authenticates after the update"
check_jq ".max_concurrent_jobs" "7" "the updated budget is visible to the key itself"

api_call POST "/api/keys/$LIFECYCLE_ID/rotate" "$MASTER_KEY"
check "200" "rotate the key's secret"
ROTATED_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call GET "/api/auth/me" "$LIFECYCLE_KEY"
check "401" "the old secret stops working immediately"

api_call GET "/api/auth/me" "$ROTATED_KEY"
check "200" "the new secret works"

api_call DELETE "/api/keys/$LIFECYCLE_ID" "$MASTER_KEY"
check "204" "delete the key"

api_call GET "/api/auth/me" "$ROTATED_KEY"
check "401" "the deleted key no longer authenticates"

# ── 17. Execution history ───────────────────────────────────────────────────

log_section "17. Execution History (Filtering, Detail, Deletion, Purge)"

api_call GET "/api/executions?limit=100" "$MASTER_KEY"
check "200" "master lists the full execution history"
check_true "length > 5" "several executions have accumulated"

api_call GET "/api/executions?status=FAILED&limit=50" "$MASTER_KEY"
check "200" "filter history by status"
check_true 'all(.[]; .status == "FAILED")' "every returned row matches the status filter"

api_call GET "/api/executions?status=TIMEOUT&limit=50" "$MASTER_KEY"
check "200" "filter history for timeouts"
check_true 'length >= 1' "the timed-out execution is recorded"

api_call GET "/api/executions?hook=param_hook&limit=50" "$MASTER_KEY"
check "200" "filter history by hook name"
check_true 'all(.[]; .hook_name == "param_hook")' "every returned row belongs to that hook"

api_call GET "/api/executions?status=NOT_A_STATUS" "$MASTER_KEY"
check "400" "an invalid status filter is rejected"

api_call GET "/api/executions/$FIRST_EXEC_ID" "$MASTER_KEY"
check "200" "fetch a single execution with its captured output"
check_jq ".stdout | rtrimstr(\"\n\")" "hello world" "the detail view carries the full stdout"

api_call GET "/api/executions?limit=50" "$EXEC_KEY"
check "200" "a scoped key lists its own hooks' history"
check_true 'all(.[]; .hook_name == "echo_hook")' "history is scoped to hooks the key can see"

api_call DELETE "/api/executions/$FIRST_EXEC_ID" "$EXEC_KEY"
check "403" "deleting history requires manage rights, not merely execute"

api_call DELETE "/api/executions/$FIRST_EXEC_ID" "$MASTER_KEY"
check "204" "master deletes a single execution record"

api_call GET "/api/executions/$FIRST_EXEC_ID" "$MASTER_KEY"
check "404" "the deleted execution is gone"

api_call DELETE "/api/executions?older_than_days=30" "$NOACCESS_KEY"
check "403" "purging history is master-only"

api_call DELETE "/api/executions?older_than_days=30" "$MASTER_KEY"
check "200" "master runs the retention sweep on demand"
check_jq ".purged" "0" "nothing in a fresh database is older than 30 days"

# ── 18. Audit logs ──────────────────────────────────────────────────────────

log_section "18. Audit Log Generation, Enrichment & Pagination"

api_call GET "/api/audit-logs?action=HOOK_CREATE&limit=1" "$MASTER_KEY"
check "200" "fetch the most recent HOOK_CREATE entry"
check_jq ".[0].api_key_name" "System Master" "the acting key's name is denormalized into the entry"
check_jq ".[0].client_ip" "127.0.0.1" "the resolved client IP is recorded"

# Hook execution is deliberately excluded from audit_logs — it lives only in `executions` — so a
# HOOK_EXECUTE filter must come back empty even though many hooks have already run by this point in
# the script.
api_call GET "/api/audit-logs?action=HOOK_EXECUTE&limit=50" "$MASTER_KEY"
check "200" "querying audit logs by the (nonexistent) HOOK_EXECUTE action still succeeds"
check_true 'length == 0' "hook execution never writes an audit_logs entry, keyed or keyless"

api_call GET "/api/audit-logs?action=KEY_ROTATE&limit=1" "$MASTER_KEY"
check "200" "fetch the most recent KEY_ROTATE entry"
check_true '(.[0].details | contains("Lifecycle Key Renamed")) and (.[0].details | contains("Rotated secret for key"))' \
    "the details string names the key by name, not just its raw UUID"

api_call GET "/api/audit-logs?action=KEY_PERM_UPDATE&limit=1" "$MASTER_KEY"
check "200" "fetch the most recent KEY_PERM_UPDATE entry"
check_true '.[0].details | contains("Updated permissions for key")' "permission changes are audited"

api_call GET "/api/audit-logs?limit=3&offset=0" "$MASTER_KEY"
check "200" "first page of audit logs"
AUDIT_PAGE1=$(echo "$RESP_BODY" | jq -r '.[0].id')
api_call GET "/api/audit-logs?limit=3&offset=3" "$MASTER_KEY"
check "200" "second page of audit logs"
AUDIT_PAGE2=$(echo "$RESP_BODY" | jq -r '.[0].id')
if [ "$AUDIT_PAGE1" != "$AUDIT_PAGE2" ]; then
    check_local "distinct" "distinct" "pagination returns different entries per page"
else
    check_local "identical" "distinct" "pagination returns different entries per page"
fi

# client_ip: every prior entry in this run was recorded from a bare X-Forwarded-For-less call, so
# the resolved client_ip is the TCP peer (127.0.0.1). A request carrying a distinctive forwarded
# address, from a key TRUSTED_PROXIES actually recognises this daemon as sitting behind, produces a
# distinguishably different recorded value to filter on.
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"audit_ip_probe_hook",script_path:$p}')" "203.0.113.44"
check "200" "create a throwaway hook from a distinctive forwarded IP"
AUDIT_IP_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/audit-logs?client_ip=203.0.113.44&limit=5" "$MASTER_KEY"
check "200" "filter audit logs by client_ip"
check_true '[.[] | select(.client_ip == "203.0.113.44")] | length >= 1' \
    "the distinctively-forwarded entry is found by its client_ip"
check_true '[.[] | select(.client_ip != "203.0.113.44")] | length == 0' \
    "client_ip is a real filter, not decoration — no other address slips through"

api_call GET "/api/audit-logs?client_ip=203.0.113.99&limit=5" "$MASTER_KEY"
check "200" "filter by an address nothing was ever recorded under"
check_true 'length == 0' "an unmatched client_ip returns no rows, not everything"

# since / until: an RFC 3339 boundary captured *before* creating one more distinctive entry must
# include that entry under `since` and exclude it under `until` — proving both ends of the range are
# genuinely applied, not merely accepted and ignored.
# `date` truncates to whole seconds but `audit_logs.timestamp` is microsecond-precision, so the
# boundary needs a full second of clearance on *both* sides — otherwise the IP probe hook just
# created above and this boundary can land in the same truncated second, and whichever sub-second
# fraction the probe happened to land on decides the comparison rather than "before" meaning
# anything.
sleep 1
AUDIT_BOUNDARY=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 1
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"audit_time_probe_hook",script_path:$p}')"
check "200" "create one more throwaway hook to anchor the time boundary"
AUDIT_TIME_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/audit-logs?action=HOOK_CREATE&since=$AUDIT_BOUNDARY&limit=50" "$MASTER_KEY"
check "200" "filter by since"
check_true '[.[] | select(.target_resource == "audit_time_probe_hook")] | length == 1' \
    "the entry created after the boundary is included under since"

api_call GET "/api/audit-logs?action=HOOK_CREATE&until=$AUDIT_BOUNDARY&limit=50" "$MASTER_KEY"
check "200" "filter by until"
check_true '[.[] | select(.target_resource == "audit_time_probe_hook")] | length == 0' \
    "the same entry is excluded under until — it is a strict boundary, not inclusive on both ends"
check_true '[.[] | select(.target_resource == "audit_ip_probe_hook")] | length == 1' \
    "an entry genuinely older than the boundary still comes back under until"

api_call GET "/api/audit-logs?since=not-a-timestamp" "$MASTER_KEY"
check "400" "a malformed since is refused rather than silently ignored"
api_call GET "/api/audit-logs?until=2026-13-99" "$MASTER_KEY"
check "400" "an out-of-range until is refused the same way"

for AUDIT_PROBE_ID in "$AUDIT_IP_HOOK_ID" "$AUDIT_TIME_HOOK_ID"; do
    api_call DELETE "/api/hooks/$AUDIT_PROBE_ID?hard=true" "$MASTER_KEY"
    check "204" "clean up an audit-filter probe hook"
done

# ── 19. System settings ─────────────────────────────────────────────────────

log_section "19. System Settings"

api_call GET "/api/settings" "$MASTER_KEY"
check "200" "master reads the runtime configuration"
check_jq ".allowed_env_vars | join(\",\")" "PATH" "the configured passthrough allowlist is reported"
check_jq ".log_retention_days" "30" "the configured retention window is reported"
check_true '.deleted_hook_retention_days >= 0' "the deleted-hook retention window is reported"

# This endpoint reports the *effective configuration*, which is exactly the kind of surface that
# grows a credential by accident: a future field echoing SIGNING_SECRET_KEY, or a bound key, would
# be a one-line change that looks like an improvement. Asserted over the raw body rather than
# through jq paths, because a jq assertion only ever looks where someone already suspected — the
# leak worth catching is the one in a field nobody thought to check.
check_not_contains "$MASTER_KEY" "the settings body never echoes the caller's own API key"
# The signing secret is scraped from the bootstrap banner inside the openssl-gated §12, so it may
# genuinely not exist on a host without openssl. Reported as a skip rather than assumed empty — an
# empty needle would make `check_not_contains` vacuous, which is why that helper refuses one.
if [ -n "${MASTER_SIGNING_SECRET:-}" ]; then
    check_not_contains "$MASTER_SIGNING_SECRET" "nor any signing secret"
else
    skip "§19 signing-secret leak check: the master signing secret was never scraped (openssl absent)."
fi
# Which peers may speak for a client decides what every bound_ips check compares against, so an
# operator must be able to read it back rather than infer it from the daemon's environment.
check_jq ".trusted_proxies | join(\",\")" "$BIND_HOST/32,localhost" \
    "both proxy spellings are reported as configured, the hostname unresolved"
check_true '.hook_count >= 8' "the hook counter reflects everything created above"
check_true '.execution_count >= 1' "the execution counter is populated"
check_jq ".keyless_hooks_allowed" "true" "this instance boots with REQUIRE_SIGNED_REQUESTS unset, so keyless hooks are globally allowed"

api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "auth/me still works"
check_jq ".keyless_hooks_allowed" "true" "the same fact is mirrored onto /api/auth/me for non-master, non-settings callers"

# ── 20. Hook deletion cascade ───────────────────────────────────────────────

log_section "20. Hook Soft Delete, Trash & Hard-Delete Cascade"

api_call GET "/api/executions?hook=param_hook&limit=50" "$MASTER_KEY"
check "200" "param_hook has execution history before deletion"
check_true 'length >= 1' "at least one execution exists for it"

# --- Soft delete: hidden, but nothing is destroyed ---
api_call DELETE "/api/hooks/$PARAM_HOOK_ID" "$MASTER_KEY"
check "204" "delete param_hook (soft by default)"

api_call GET "/api/hooks/param_hook" "$MASTER_KEY"
check "404" "the hook reads as gone to every ordinary route"
api_call POST "/api/hooks/$PARAM_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "404" "a trashed hook cannot be executed"
api_call GET "/api/hooks" "$MASTER_KEY"
check_true 'all(.[]; .name != "param_hook")' "it is absent from the default listing"

# The whole point: the history and the permission grants survive.
api_call GET "/api/executions?limit=100" "$MASTER_KEY"
check "200" "history is still readable after a soft delete"
check_true '[.[] | select(.hook_name == "param_hook")] | length >= 1' \
    "the trashed hook's execution history is preserved, not cascaded away"

# --- Master trash view & restore ---
api_call GET "/api/hooks?include_deleted=true" "$MASTER_KEY"
check "200" "master can list the trash"
check_true '[.[] | select(.name == "param_hook" and .is_deleted == true)] | length == 1' \
    "the trashed hook appears in the trash view, flagged"
check_true '[.[] | select(.name == "param_hook") | .deleted_at] | all(. != null)' \
    "the deletion is timestamped"
check_true '[.[] | select(.name == "param_hook") | .deleted_by] | all(. != null)' \
    "the acting key is recorded"

api_call GET "/api/hooks?include_deleted=true" "$EXEC_KEY"
check "403" "a non-master cannot view the trash"
api_call POST "/api/hooks/$PARAM_HOOK_ID/restore" "$EXEC_KEY"
check "403" "a non-master cannot restore"
api_call DELETE "/api/hooks/$PARAM_HOOK_ID?hard=true" "$EXEC_KEY"
check "404" "a non-master cannot hard-delete"

api_call POST "/api/hooks/$PARAM_HOOK_ID/restore" "$MASTER_KEY"
check "200" "master restores the hook"
check_jq ".is_deleted" "false" "it is live again"
check_jq ".deleted_at" "null" "the deletion timestamp is cleared"
api_call GET "/api/hooks/param_hook" "$MASTER_KEY"
check "200" "the restored hook is reachable again"

api_call POST "/api/hooks/$PARAM_HOOK_ID/restore" "$MASTER_KEY"
check "400" "restoring a live hook is a validation error, not a silent no-op"

# --- A trashed hook still holds its unique name ---
api_call DELETE "/api/hooks/$PARAM_HOOK_ID" "$MASTER_KEY"
check "204" "trash it again"
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PARAM_SCRIPT" '{name:"param_hook",script_path:$p}')"
check "409" "a trashed hook still holds its unique name"
check_true '.error | contains("hard=true")' "the conflict explains how to free the name"

# --- Hard delete: now everything cascades ---
api_call DELETE "/api/hooks/$PARAM_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "master hard-deletes the trashed hook"

api_call GET "/api/hooks?include_deleted=true" "$MASTER_KEY"
check_true 'all(.[]; .name != "param_hook")' "it is gone from the trash too"

api_call GET "/api/executions?limit=100" "$MASTER_KEY"
check "200" "history is readable after the hard delete"
check_true 'all(.[]; .hook_name != "param_hook")' "the hard delete cascaded its executions away"

api_call GET "/api/keys" "$MASTER_KEY"
check "200" "list keys after the cascade"
check_true 'all(.[]; [.hook_permissions[] | select(.hook_name == "param_hook")] | length == 0)' \
    "permission mappings for the hard-deleted hook cascaded away too"

# --- The 92-day purge endpoint ---
api_call POST "/api/system/purge-hooks" "$EXEC_KEY"
check "403" "the purge endpoint is master-only"
api_call POST "/api/system/purge-hooks?older_than_days=-1" "$MASTER_KEY"
check "400" "a negative window is rejected"
api_call POST "/api/system/purge-hooks" "$MASTER_KEY"
check "200" "master runs the purge sweep"
check_jq ".older_than_days" "92" "it defaults to the 92-day retention window"
check_jq ".purged" "0" "nothing in this run's trash is old enough to purge"

# A freshly-trashed hook is untouched by the default window but caught by a zero-day one... except
# `0` is deliberately a no-op ("keep forever"), matching LOG_RETENTION_DAYS=0.
PURGE_SCRIPT=$(make_hook_script "purge_me.sh" 'echo purge')
api_call POST "/api/hooks" "$MASTER_KEY" "$(jq -nc --arg p "$PURGE_SCRIPT" '{name:"purge_me",script_path:$p}')"
check "200" "create a hook destined for the trash"
PURGE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call DELETE "/api/hooks/$PURGE_HOOK_ID" "$MASTER_KEY"
check "204" "trash it"
api_call POST "/api/system/purge-hooks?older_than_days=0" "$MASTER_KEY"
check "200" "a zero window runs"
check_jq ".purged" "0" "zero means 'keep forever', not 'delete everything'"
api_call GET "/api/hooks?include_deleted=true" "$MASTER_KEY"
check_true '[.[] | select(.name == "purge_me")] | length == 1' "the freshly-trashed hook survives"

# ── 21. Linux permission & path containment diagnostics ─────────────────────

log_section "21. Linux Permission Diagnostics & Path Containment"

# --- Non-executable script (chmod 0600): must fail with an actionable EACCES-class message ---
NOEXEC_SCRIPT="$HOOK_DIR/no_exec_bit.sh"
printf '#!/bin/sh\necho should never run\n' > "$NOEXEC_SCRIPT"
chmod 0600 "$NOEXEC_SCRIPT"

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"no_exec_bit\",\"script_path\":\"$NOEXEC_SCRIPT\"}"
check "200" "declare a hook pointing at a non-executable file"
NOEXEC_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$NOEXEC_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "400" "executing a non-executable script is refused"
check_true '.error | startswith("[ERROR] Cannot execute ")' "the error uses the standard diagnostic prefix"
check_true '.error | contains("no execute bit set")' "the diagnostic names the actual cause"
check_true '.error | contains("0600")' "the diagnostic reports the file's real mode"
check_true '.error | contains("chmod +x")' "the diagnostic states the remedy"
check_true '.error | contains("uid=")' "the diagnostic identifies the user the daemon runs as"

# The same diagnostic must reach the system log, not just the HTTP caller.
check_local "$(grep -c 'rejection=PermissionDenied\|rejection=NotExecutable' "$SERVER_LOG")" "1" \
    "the refusal is logged once via tracing with its classification"

# The dry run reports it as data instead of failing.
api_call POST "/api/hooks/$NOEXEC_HOOK_ID/test" "$MASTER_KEY" '{}'
check "200" "dry-running a non-executable hook still returns a preview"
check_jq ".would_execute" "false" "the preview reports it would be blocked"
check_true '.blocking_reason | contains("no execute bit set")' "the preview carries the same diagnostic"

# Granting the bit makes it run — proving the refusal was purely about permissions.
chmod +x "$NOEXEC_SCRIPT"
api_call POST "/api/hooks/$NOEXEC_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "the same hook runs once the execute bit is granted"
check_jq ".status" "SUCCESS" "it succeeds after chmod +x"

# --- Missing script: ENOENT, clearly distinguished from a permission problem ---
api_call POST "/api/hooks/$GHOST_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "400" "executing a hook whose script does not exist is refused"
check_true '.error | contains("No such file or directory (ENOENT)")' "the diagnostic reports ENOENT"
check_true '.error | contains("Deploy the script")' "the diagnostic states the remedy"
check_true '(.error | contains("EACCES")) | not' "ENOENT is not mislabelled as a permission error"

# --- A directory is not a script ---
mkdir -p "$HOOK_DIR/i_am_a_directory"
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"dir_hook\",\"script_path\":\"$HOOK_DIR/i_am_a_directory\"}"
check "200" "declare a hook pointing at a directory"
DIR_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call POST "/api/hooks/$DIR_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "400" "executing a directory is refused"
check_true '.error | contains("not a regular file")' "the diagnostic explains why"

# --- Unsearchable parent directory: EACCES naming the blocking directory ---
# Root bypasses directory search bits entirely, so this scenario cannot be built as root.
if [ "$(id -u)" -eq 0 ]; then
    warn "Skipping the unsearchable-directory check: running as root bypasses search bits."
else
    LOCKED_DIR="$HOOK_DIR/locked"
    mkdir -p "$LOCKED_DIR"
    printf '#!/bin/sh\necho hidden\n' > "$LOCKED_DIR/hidden.sh"
    chmod 0755 "$LOCKED_DIR/hidden.sh"
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"locked_dir\",\"script_path\":\"$LOCKED_DIR/hidden.sh\"}"
    check "200" "declare a hook inside a directory that is about to be locked"
    LOCKED_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

    chmod 0000 "$LOCKED_DIR"
    api_call POST "/api/hooks/$LOCKED_HOOK_ID/execute" "$MASTER_KEY" '{}'
    check "400" "executing a script behind an unsearchable directory is refused"
    check_true '.error | contains("Permission denied (EACCES)")' "the diagnostic reports EACCES"
    check_true ".error | contains(\"$LOCKED_DIR\")" "the diagnostic pinpoints the blocking directory"
    chmod 0755 "$LOCKED_DIR"
fi

# --- Path traversal payloads are blocked at definition time ---
TRAVERSAL_BLOCKED=0
TRAVERSAL_TOTAL=0
for payload in \
    "/scripts/../../etc/shadow" \
    "/opt/hooks/../../../etc/passwd" \
    "../../../bin/sh" \
    "../relative_escape.sh" \
    "relative.sh" \
    "./also_relative.sh" \
    "$HOOK_DIR/../../etc/shadow"
do
    TRAVERSAL_TOTAL=$((TRAVERSAL_TOTAL + 1))
    api_call POST "/api/hooks" "$MASTER_KEY" "$(jq -nc --arg p "$payload" '{name:"traversal_probe",script_path:$p}')"
    if [ "$RESP_STATUS" == "400" ]; then
        TRAVERSAL_BLOCKED=$((TRAVERSAL_BLOCKED + 1))
    else
        err "Traversal payload '$payload' was NOT rejected (status $RESP_STATUS)"
    fi
done
check_local "$TRAVERSAL_BLOCKED" "$TRAVERSAL_TOTAL" "every path traversal payload is blocked at hook creation"

api_call GET "/api/hooks/traversal_probe" "$MASTER_KEY"
check "404" "no hook was created by any traversal payload"

# --- Confinement to ALLOWED_SCRIPT_ROOTS ---
api_call GET "/api/settings" "$MASTER_KEY"
check "200" "settings report the configured script roots"
check_jq ".allowed_script_roots | join(\",\")" "$HOOK_DIR" "the confinement roots are visible to master keys"

api_call POST "/api/hooks" "$MASTER_KEY" '{"name":"outside_root","script_path":"/bin/true"}'
check "400" "an absolute path outside ALLOWED_SCRIPT_ROOTS is refused"
check_true '.error | contains("outside the allowed script roots")' "the diagnostic explains the confinement"

api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$MASTER_KEY" '{"script_path":"/bin/true"}'
check "400" "an existing hook cannot be re-pointed outside the allowed roots"

# --- A symlink whose literal path is contained but whose target escapes ---
ln -sf /bin/true "$HOOK_DIR/looks_contained.sh"
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"symlink_escape\",\"script_path\":\"$HOOK_DIR/looks_contained.sh\"}"
check "200" "a symlink inside the root passes the lexical check at definition time"
SYMLINK_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$SYMLINK_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "400" "...but resolving it at execution time catches the escape"
check_true '.error | contains("outside the allowed script roots")' "the symlink escape is reported as a containment failure"
check_true '.error | contains("it resolves to")' "the diagnostic reveals the real target"

# Nothing above should have produced an execution record.
api_call GET "/api/executions?hook=symlink_escape&limit=10" "$MASTER_KEY"
check "200" "query the escaped hook's history"
check_jq "length" "0" "a refused script never creates an execution record"

# ── 22. Privileged execution (run_as_user / sudo) ───────────────────────────

log_section "22. Privileged Execution (run_as_user via sudo)"

PRIV_SCRIPT=$(make_hook_script "privileged_hook.sh" 'echo "elevated:${HOOK_PARAM_TARGET}"')

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"privileged_hook\",\"script_path\":\"$PRIV_SCRIPT\",\"run_as_user\":\"root\",\"parameters\":[{\"param_key\":\"target\",\"is_required\":true},{\"param_key\":\"reason\",\"default_value\":\"routine\",\"is_required\":true}]}"
check "200" "create a hook that elevates to root"
PRIV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".run_as_user" "root" "the elevation is stored and returned"

api_call POST "/api/hooks/$PRIV_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target":"203.0.113.7"}}'
check "200" "dry-run the privileged hook"
check_jq ".command.program" "/usr/bin/sudo" "the program is sudo, not the script"
check_jq ".command.run_as_user" "root" "the preview names the target account"
check_jq ".command.args | join(\" \")" "-n -u root -- $PRIV_SCRIPT 203.0.113.7 routine" \
    "the preview shows the exact sudo argument vector"
# The -- separator must sit immediately before the script path.
check_true '(.command.args | index("--")) as $i | .command.args[$i + 1] == "'"$PRIV_SCRIPT"'"' \
    "the -- separator immediately precedes the script path"
check_true '(.command.args | index("--")) < (.command.args | index("203.0.113.7"))' \
    "parameters are placed after the separator, where sudo cannot parse them as options"
check_jq ".command.env.HOOK_PARAM_TARGET" "203.0.113.7" "HOOK_PARAM_* injection is unchanged under sudo"
check_jq ".command.env.HOOK_PARAM_REASON" "routine" "defaulted parameters are injected too"

# An unprivileged hook must show no sudo wrapper at all. Created here rather than reusing an
# earlier section's hook, so this comparison never depends on what §20's cascade deleted.
PLAIN_SCRIPT=$(make_hook_script "plain_compare.sh" 'echo "plain:$1"')
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"plain_compare\",\"script_path\":\"$PLAIN_SCRIPT\",\"parameters\":[{\"param_key\":\"target\",\"is_required\":true}]}"
check "200" "create an unprivileged hook for comparison"
PLAIN_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".run_as_user" "null" "it reports no elevation"

api_call POST "/api/hooks/$PLAIN_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target":"one"}}'
check "200" "dry-run the unprivileged hook"
check_jq ".command.program" "$PLAIN_SCRIPT" "the program is the script itself"
check_jq ".command.run_as_user" "null" "no elevation is reported"
check_jq ".command.args | join(\" \")" "one" "only the hook's own parameters are passed"
check_true '(.command.args | index("--")) == null' "no sudo separator appears"

# --- run_as_user validation: option injection into sudo ---
PRIV_BLOCKED=0
PRIV_TOTAL=0
for candidate in "-i" "--login" "-u" "-s" "root user" "root;id" "root|id" "1root" "root/../etc"; do
    PRIV_TOTAL=$((PRIV_TOTAL + 1))
    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$PRIV_SCRIPT" --arg u "$candidate" '{name:"hostile_user",script_path:$p,run_as_user:$u}')"
    if [ "$RESP_STATUS" == "400" ]; then
        PRIV_BLOCKED=$((PRIV_BLOCKED + 1))
    else
        err "run_as_user '$candidate' was NOT rejected (status $RESP_STATUS)"
    fi
done
check_local "$PRIV_BLOCKED" "$PRIV_TOTAL" "every malformed/option-shaped run_as_user is rejected"

api_call GET "/api/hooks/hostile_user" "$MASTER_KEY"
check "404" "no hook was created by any hostile run_as_user"

# --- Elevation can be changed and dropped ---
api_call PUT "/api/hooks/$PRIV_HOOK_ID" "$MASTER_KEY" '{"run_as_user":"postgres"}'
check "200" "change the target account"
check_jq ".run_as_user" "postgres" "the new account is persisted"

api_call PUT "/api/hooks/$PRIV_HOOK_ID" "$MASTER_KEY" '{"run_as_user":"-i"}'
check "400" "an existing hook cannot be re-pointed at an option-shaped account"

api_call PUT "/api/hooks/$PRIV_HOOK_ID" "$MASTER_KEY" '{"description":"unrelated change"}'
check "200" "omitting run_as_user leaves the elevation untouched"
check_jq ".run_as_user" "postgres" "the elevation survived an unrelated update"

api_call PUT "/api/hooks/$PRIV_HOOK_ID" "$MASTER_KEY" '{"run_as_user":""}'
check "200" "an explicit empty string drops elevation"
check_jq ".run_as_user" "null" "the hook runs as the daemon user again"

api_call POST "/api/hooks/$PRIV_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target":"203.0.113.7"}}'
check "200" "dry-run after dropping elevation"
check_jq ".command.program" "$PRIV_SCRIPT" "the sudo wrapper is gone"

# --- Master-only guard: a non-master may create hooks but never elevate them ---
# Both rights: `can_manage_hooks` to create the hook, `can_manage_keys` for the global half of R2 on
# every later edit. Neither implies the other (§1), and this section asserts what a *fully* entitled
# non-master still may not do, so it must clear every gate except the one under test.
create_scoped_key "Hook Creator No Elevation" ',"can_manage_hooks":true,"can_manage_keys":true'
NOELEV_KEY="$CREATED_KEY"; NOELEV_ID="$CREATED_ID"

NOELEV_SCRIPT=$(make_hook_script "noelev_hook.sh" 'echo ok')
api_call POST "/api/hooks" "$NOELEV_KEY" "{\"name\":\"noelev_ordinary\",\"script_path\":\"$NOELEV_SCRIPT\"}"
check "200" "a can_manage_hooks key can create a standard hook"
check_jq ".run_as_user" "null" "the hook is unelevated"
NOELEV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks" "$NOELEV_KEY" "{\"name\":\"noelev_root\",\"script_path\":\"$NOELEV_SCRIPT\",\"run_as_user\":\"root\"}"
check "403" "the same key is refused when it supplies run_as_user=root"
check_jq ".error" "Only master API keys can assign run_as_user privileges" "the refusal message is exact"

api_call GET "/api/hooks/noelev_root" "$MASTER_KEY"
check "404" "no hook was created by the refused request"

# Authorization, not validation: a malformed account from a non-master is still a 403, so the
# field cannot be probed to learn what would be accepted.
api_call POST "/api/hooks" "$NOELEV_KEY" "{\"name\":\"noelev_probe\",\"script_path\":\"$NOELEV_SCRIPT\",\"run_as_user\":\"-i\"}"
check "403" "a malformed run_as_user from a non-master is refused as forbidden, not invalid"

# Explicit non-elevation is fine.
api_call POST "/api/hooks" "$NOELEV_KEY" "{\"name\":\"noelev_explicit_null\",\"script_path\":\"$NOELEV_SCRIPT\",\"run_as_user\":null}"
check "200" "an explicit null run_as_user is allowed for a non-master"

# The guard covers updates, including on a hook the key owns outright, and via PATCH.
api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$NOELEV_KEY" '{"run_as_user":"root"}'
check "403" "a non-master cannot elevate its own hook via PUT"
api_call PATCH "/api/hooks/$NOELEV_HOOK_ID" "$NOELEV_KEY" '{"run_as_user":"root"}'
check "403" "...nor via PATCH"

api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$MASTER_KEY" '{"run_as_user":"root"}'
check "200" "a master can elevate the same hook"
check_jq ".run_as_user" "root" "the elevation took effect"

# Once elevated, the hook is master-only to touch at all — even for the non-master that created it
# and holds full auto-provisioned rights on it. These three checks are the inverse of what they
# asserted before finding #4: the old expectation was that an edit omitting `run_as_user` stayed
# permissible, which is exactly what let a can_manage holder repoint a root hook's script_path.
api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$NOELEV_KEY" '{"description":"unrelated"}'
check "403" "a non-master cannot edit any field of a now-elevated hook"

api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$NOELEV_KEY" '{"run_as_user":""}'
check "403" "nor drop the elevation, which would only add a step to the same attack"

api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$MASTER_KEY" '{"run_as_user":""}'
check "200" "a master can drop the elevation"
check_jq ".run_as_user" "null" "the hook is unelevated again"

api_call PUT "/api/hooks/$NOELEV_HOOK_ID" "$NOELEV_KEY" '{"description":"unrelated"}'
check "200" "and the now-ordinary hook is editable by its non-master owner again"

# --- The elevation is auditable ---
api_call GET "/api/audit-logs?action=HOOK_CREATE&limit=50" "$MASTER_KEY"
check "200" "fetch hook creation audit entries"
# `test()` with `.` wildcards instead of literal apostrophes: the surrounding jq filter is single
# quoted for bash, so an embedded ' would terminate it.
check_true '[.[] | select(.target_resource == "privileged_hook") | .details | test("runs as .root. via sudo")] | length == 1' \
    "the audit trail records which account a hook was created to run as"
check_true '[.[] | select(.target_resource == "plain_compare") | .details | test("runs as the daemon user")] | length == 1' \
    "an unprivileged hook is audited as running unelevated"

# ── 23. Test (dry-run) vs Launch (execute) endpoints ────────────────────────

log_section "23. Test vs Launch Execution Endpoints"

TL_SIDE_EFFECT="$WORK_DIR/launch_side_effect"
TL_SCRIPT=$(make_hook_script "test_vs_launch.sh" "touch \"$TL_SIDE_EFFECT\"
echo \"launched:\${HOOK_PARAM_MODE}\"
echo \"diagnostics\" >&2
exit 0")
api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"test_vs_launch\",\"script_path\":\"$TL_SCRIPT\",\"parameters\":[{\"param_key\":\"mode\",\"default_value\":\"default-mode\",\"is_required\":true}]}"
check "200" "create a hook with an observable side effect"
TL_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# Test = dry run: resolves and previews, spawns nothing.
api_call POST "/api/hooks/$TL_HOOK_ID/test" "$MASTER_KEY" '{}'
check "200" "Test (dry run) returns a preview"
check_jq ".would_execute" "true" "the preview reports the hook is runnable"
check_jq ".command.program" "$TL_SCRIPT" "the preview names the program"
check_jq ".resolved_parameters.mode" "default-mode" "the preview resolves defaults"
check_true '.stdout == null' "a dry run reports no stdout, because nothing ran"
if [ -e "$TL_SIDE_EFFECT" ]; then
    check_local "side effect ran" "no side effect" "Test must not execute the script"
else
    check_local "no side effect" "no side effect" "Test must not execute the script"
fi

api_call GET "/api/executions?hook=test_vs_launch&limit=10" "$MASTER_KEY"
check "200" "query the hook's history after the dry run"
check_jq "length" "0" "a dry run records no execution"

# Launch = the real thing, with captured output and a history row.
api_call POST "/api/hooks/$TL_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"mode":"production"}}'
check "200" "Launch executes the hook"
check_jq ".status" "SUCCESS" "the execution succeeded"
check_jq ".exit_code" "0" "the exit code is captured"
check_jq ".stdout | rtrimstr(\"\n\")" "launched:production" "stdout is captured"
check_jq ".stderr | rtrimstr(\"\n\")" "diagnostics" "stderr is captured separately"
check_true '.duration_ms >= 0' "a duration is recorded"
if [ -e "$TL_SIDE_EFFECT" ]; then
    check_local "side effect ran" "side effect ran" "Launch really executed the script"
else
    check_local "no side effect" "side effect ran" "Launch really executed the script"
fi

api_call GET "/api/executions?hook=test_vs_launch&limit=10" "$MASTER_KEY"
check "200" "query the hook's history after the launch"
check_jq "length" "1" "exactly one execution was recorded"
check_jq ".[0].status" "SUCCESS" "the recorded status matches"

# Both endpoints require can_execute; can_manage alone is not enough for either.
api_call POST "/api/keys/$MANAGE_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$TL_HOOK_ID\",\"can_execute\":false,\"can_manage\":true}"
check "200" "grant a manage-only mapping on the hook"
api_call POST "/api/hooks/$TL_HOOK_ID/test" "$MANAGE_KEY" '{}'
check "403" "manage-only cannot dry-run (the preview reveals the resolved command line)"
api_call POST "/api/hooks/$TL_HOOK_ID/execute" "$MANAGE_KEY" '{}'
check "403" "manage-only cannot launch"

api_call POST "/api/keys/$NOACCESS_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$TL_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
check "200" "grant an execute-only mapping on the hook"
api_call POST "/api/hooks/$TL_HOOK_ID/test" "$NOACCESS_KEY" '{}'
check "200" "execute-only can dry-run"
api_call POST "/api/hooks/$TL_HOOK_ID/execute" "$NOACCESS_KEY" '{}'
check "200" "execute-only can launch"
api_call PUT "/api/hooks/$TL_HOOK_ID" "$NOACCESS_KEY" '{"description":"nope"}'
check "403" "...but still cannot modify the hook"
api_call DELETE "/api/hooks/$TL_HOOK_ID" "$NOACCESS_KEY"
check "403" "...nor delete it"

# ── 24. Key hmac_mode/canonical_template, and hook-level HMAC_ONLY ──────────
#
# `api_keys.hmac_mode` no longer has a BODY_ONLY value — it was retired once `hooks.auth_mode =
# HMAC_ONLY` began serving the exact third-party-webhook use case at the hook level, keyless, which
# is the shape that kind of sender actually has. This section covers both halves: the key-level
# `canonical_template` override that replaced it as the customization surface, and the hook-level
# `HMAC_ONLY` mode that replaced it as the third-party-sender mechanism.

log_section "24. Key hmac_mode / canonical_template, and Hook-Level HMAC_ONLY"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    GH_SCRIPT=$(make_hook_script "gh_push.sh" 'echo "pushed:${HOOK_PARAM_REF}"')
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"on_push\",\"script_path\":\"$GH_SCRIPT\",\"parameters\":[{\"param_key\":\"ref\",\"default_value\":\"refs/heads/main\",\"is_required\":true}],\"auth_mode\":\"HMAC_ONLY\",\"hmac_secret\":\"forgejo-secret\"}"
    check "200" "create a keyless HMAC_ONLY hook for third-party push webhooks"
    GH_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
    check_jq ".auth_mode" "HMAC_ONLY" "the hook reports its auth_mode"
    check_true '.hmac_secret_configured' "the hook reports a secret is configured, never the secret itself"

    # A key created without hmac_mode must default to the strict scheme.
    create_scoped_key "Default Mode Key"
    check_jq ".key_id | startswith(\"shk_\")" "true" "the new key has a key id"
    DEFAULT_MODE_ID="$CREATED_ID"
    api_call GET "/api/keys" "$MASTER_KEY"
    check "200" "list keys to inspect modes"
    check_true "[.[] | select(.id == \"$DEFAULT_MODE_ID\") | .hmac_mode == \"CANONICAL_V1\"] | all" \
        "an omitted hmac_mode defaults to CANONICAL_V1"

    # Body-only-style signature, exactly as GitHub/Forgejo compute it: HMAC over the raw body,
    # nothing else, no bearer key at all — the hook's own secret, not any key's.
    GH_BODY='{"ref":"refs/heads/release"}'
    GH_SIG=$(printf '%s' "$GH_BODY" | openssl dgst -sha256 -hmac "forgejo-secret" -r | cut -d' ' -f1)

    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Signature-256: sha256=$GH_SIG" -d "$GH_BODY" "$BASE_URL/webhook/on_push")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "a keyless HMAC_ONLY signature is accepted on the default header"
    check_jq ".stdout | rtrimstr(\"\n\")" "pushed:refs/heads/release" "the third-party webhook executed"

    # No X-Timestamp is required in this mode — that is the whole point of it.
    check_true '.status == "SUCCESS"' "the HMAC_ONLY request needed no timestamp"

    # Tampering with the body still fails.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Signature-256: sha256=$GH_SIG" -d '{"ref":"refs/heads/evil"}' "$BASE_URL/webhook/on_push")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an HMAC_ONLY signature over an altered body is rejected"

    # ...as does the wrong secret.
    BAD_SIG=$(printf '%s' "$GH_BODY" | openssl dgst -sha256 -hmac "not-the-secret" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Signature-256: sha256=$BAD_SIG" -d "$GH_BODY" "$BASE_URL/webhook/on_push")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an HMAC_ONLY signature made with the wrong secret is rejected"

    # No signature at all: refused identically to a missing key everywhere else (Task 2/oracle
    # discipline) — never silently accepted just because no material was presented.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" -d "$GH_BODY" "$BASE_URL/webhook/on_push")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an unsigned keyless request against an HMAC_ONLY hook is refused"

    # A *keyed* caller with a real, permitted key bypasses the hook's own auth_mode entirely —
    # holding a valid key is always sufficient, regardless of what the hook additionally accepts.
    api_call POST "/api/keys/$EXEC_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$GH_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
    check "200" "grant the canonical-mode key rights on the HMAC_ONLY hook"
    # $EXEC_KEY was rotated in §12; SIGN_AUTH/SIGN_SECRET were interpolated before that and never
    # refreshed, so they must be re-set explicitly here rather than assumed current.
    SIGN_AUTH="X-API-Key: $EXEC_KEY"; SIGN_SECRET="$EXEC_SIGNING_SECRET"
    signed_call POST "/webhook/on_push" "$GH_BODY"
    check "200" "a keyed CANONICAL_V1 caller succeeds on an HMAC_ONLY hook too"

    # `hmac_mode` is immutable after creation (Task 1): `UpdateApiKeyPayload` no longer carries the
    # field at all, so naming it in a PUT is an unknown field under `deny_unknown_fields` and never
    # reaches a handler — Axum's own 422, not our JSON error envelope. The mode must survive
    # unchanged.
    api_call PUT "/api/keys/$DEFAULT_MODE_ID" "$MASTER_KEY" '{"hmac_mode":"CANONICAL_V1"}'
    check "422" "hmac_mode cannot be changed by update, even by master, even to its own value"
    api_call GET "/api/keys" "$MASTER_KEY"
    check_true "[.[] | select(.id == \"$DEFAULT_MODE_ID\") | .hmac_mode == \"CANONICAL_V1\"] | all" \
        "the mode is unchanged after the refused update"

    # An unknown variant (including the retired BODY_ONLY) is refused by deserialization before the
    # handler runs, so this is Axum's own 422 with a plain-text body — not the JSON `{"error": ...}`
    # shape our handlers emit.
    for BOGUS_MODE in "BODY_ONLY" "NO_SUCH_MODE"; do
        api_call POST "/api/keys" "$MASTER_KEY" "{\"name\":\"bogus_mode_$BOGUS_MODE\",\"bound_ips\":\"0.0.0.0/0\",\"hmac_mode\":\"$BOGUS_MODE\"}"
        check "422" "hmac_mode '$BOGUS_MODE' is rejected rather than silently defaulted"
    done

    api_call GET "/api/keys" "$MASTER_KEY"
    check "200" "list keys after the rejected creations"
    check_true '[.[] | select(.name | startswith("bogus_mode"))] | length == 0' \
        "no key was created with an invalid mode"

    # ── canonical_template: a non-admin key may customize it; an admin key may not ──────────────
    create_scoped_key "Templated Sender" ',"canonical_template":"{method}|{path}|{timestamp}|{body}"'
    TPL_KEY="$CREATED_KEY"; TPL_SECRET="$CREATED_SIGNING_SECRET"; TPL_ID="$CREATED_ID"
    # `CreateApiKeyResponse` (this call's response) does not echo scope/mode fields back — asserted
    # from the listing instead, matching the pattern used for hmac_mode above.
    api_call GET "/api/keys" "$MASTER_KEY"
    check_true "[.[] | select(.id == \"$TPL_ID\") | .canonical_template == \"{method}|{path}|{timestamp}|{body}\"] | all" \
        "the custom template is stored and reported"

    api_call POST "/api/keys/$TPL_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$ECHO_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
    check "200" "grant the templated key rights on echo_hook"

    TPL_TS=$(date +%s)
    TPL_PATH="/api/hooks/$ECHO_HOOK_ID/execute"
    TPL_BODY='{"target":"templated"}'
    TPL_BASE="POST|$TPL_PATH|$TPL_TS|$TPL_BODY"
    TPL_SIG=$(printf '%s' "$TPL_BASE" | openssl dgst -sha256 -hmac "$TPL_SECRET" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $TPL_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $TPL_TS" -H "X-Signature-256: sha256=$TPL_SIG" \
        -d "$TPL_BODY" "$BASE_URL$TPL_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "a signature over the key's own custom template verifies"

    # The service-wide default template, over the identical request: wrong material now that this
    # key has overridden it.
    TPL_DEFAULT_SIG=$(printf 'POST\n%s\n%s\n%s' "$TPL_PATH" "$TPL_TS" "$TPL_BODY" | openssl dgst -sha256 -hmac "$TPL_SECRET" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $TPL_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $TPL_TS" -H "X-Signature-256: sha256=$TPL_DEFAULT_SIG" \
        -d "$TPL_BODY" "$BASE_URL$TPL_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "the service-wide default template is wrong material once the key overrides it"

    # An altered template string is, unsurprisingly, also wrong material — the signature was never
    # computed against it.
    TPL_ALTERED_SIG=$(printf 'POST:%s:%s:%s' "$TPL_PATH" "$TPL_TS" "$TPL_BODY" | openssl dgst -sha256 -hmac "$TPL_SECRET" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $TPL_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $TPL_TS" -H "X-Signature-256: sha256=$TPL_ALTERED_SIG" \
        -d "$TPL_BODY" "$BASE_URL$TPL_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an altered template string produces the wrong signature too"

    # Task 3: can_manage_keys cannot be paired with a custom canonical_template.
    api_call POST "/api/keys" "$MASTER_KEY" '{"name":"admin_with_template","can_manage_keys":true,"canonical_template":"{method}|{path}|{timestamp}|{body}"}'
    check "400" "can_manage_keys + a custom canonical_template is refused at creation"

    api_call POST "/api/keys" "$MASTER_KEY" '{"name":"admin_no_template","can_manage_keys":true}'
    check "200" "can_manage_keys with the standard default template is still permitted"
    ADMIN_NO_TPL_ID=$(echo "$RESP_BODY" | jq -r '.id')

    api_call PUT "/api/keys/$CREATED_ID" "$MASTER_KEY" '{"can_manage_keys":true}'
    check "400" "promoting a templated key to can_manage_keys is refused"

    api_call PUT "/api/keys/$ADMIN_NO_TPL_ID" "$MASTER_KEY" '{"canonical_template":"{method}|{path}|{timestamp}|{body}"}'
    check "400" "setting a custom template on an existing can_manage_keys holder is refused"

    # ── hooks.canonical_template, and its precedence over a key's own override ─────────────────
    # A distinct customization surface from api_keys.canonical_template above — see AGENT.MD's
    # 3-tier precedence note (hook template beats key template beats the service-wide default).
    # Reuses $TPL_KEY/$TPL_SECRET, which already carries its own override
    # (`{method}|{path}|{timestamp}|{body}`), to prove the hook's own template wins when both are
    # set, not merely that a hook template works in isolation.
    HOOK_TPL_SCRIPT=$(make_hook_script "hook_tpl.sh" 'echo hook-tpl-ok')
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"hook_templated\",\"script_path\":\"$HOOK_TPL_SCRIPT\",\"canonical_template\":\"{method}#{path}#{timestamp}#{body}\"}"
    check "200" "create a hook with its own canonical_template"
    HOOK_TPL_ID=$(echo "$RESP_BODY" | jq -r '.id')
    check_jq ".canonical_template" "{method}#{path}#{timestamp}#{body}" "the hook reports its own template"

    api_call POST "/api/keys/$TPL_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$HOOK_TPL_ID\",\"can_execute\":true,\"can_manage\":false}"
    check "200" "grant the templated key rights on the templated hook"

    HTPL_PATH="/api/hooks/$HOOK_TPL_ID/execute"
    HTPL_TS=$(date +%s)
    HTPL_BODY='{}'

    # Signed against the hook's own template: verifies — it takes precedence over the key's own
    # override, a different separator entirely (# vs |).
    HTPL_SIG=$(printf 'POST#%s#%s#%s' "$HTPL_PATH" "$HTPL_TS" "$HTPL_BODY" | openssl dgst -sha256 -hmac "$TPL_SECRET" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $TPL_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $HTPL_TS" -H "X-Signature-256: sha256=$HTPL_SIG" \
        -d "$HTPL_BODY" "$BASE_URL$HTPL_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "the hook's own template governs, taking precedence over the key's own override"

    # Signed against the key's own template instead: refused — proving precedence is real, not that
    # either template is accepted.
    HTPL_KEY_SIG=$(printf 'POST|%s|%s|%s' "$HTPL_PATH" "$HTPL_TS" "$HTPL_BODY" | openssl dgst -sha256 -hmac "$TPL_SECRET" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $TPL_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $HTPL_TS" -H "X-Signature-256: sha256=$HTPL_KEY_SIG" \
        -d "$HTPL_BODY" "$BASE_URL$HTPL_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "the key's own template is not consulted once the hook overrides it"

    # ── HMAC_ONLY: custom signature_header and signature_prefix ────────────────────────────────
    # §24 above only ever exercises the built-in defaults (X-Signature-256, sha256=); this is the
    # customization surface those defaults exist to let an operator override, per-hook.
    CUSTOM_HDR_SCRIPT=$(make_hook_script "custom_hdr.sh" 'echo custom-ok')
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"custom_header_hook\",\"script_path\":\"$CUSTOM_HDR_SCRIPT\",\"auth_mode\":\"HMAC_ONLY\",\"hmac_secret\":\"custom-secret\",\"signature_header\":\"X-Custom-Sig\",\"signature_prefix\":\"hmac=\"}"
    check "200" "create an HMAC_ONLY hook with a custom header and prefix"
    check_jq ".signature_header" "X-Custom-Sig" "the hook reports its custom header"
    check_jq ".signature_prefix" "hmac=" "the hook reports its custom prefix"

    # An empty object: custom_header_hook declares no parameters, and any unrecognized key in the
    # body is rejected by parameter resolution — a distinct, later failure from signature
    # verification that would otherwise mask what this block is actually testing.
    CH_BODY='{}'
    CH_SIG=$(printf '%s' "$CH_BODY" | openssl dgst -sha256 -hmac "custom-secret" -r | cut -d' ' -f1)

    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Custom-Sig: hmac=$CH_SIG" -d "$CH_BODY" "$BASE_URL/webhook/custom_header_hook")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "a signature on the custom header with the custom prefix is accepted"

    # Correct signature, but on the default header instead of the configured one: refused — the
    # custom header is actually what is consulted, not tried as one of several candidates.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Signature-256: hmac=$CH_SIG" -d "$CH_BODY" "$BASE_URL/webhook/custom_header_hook")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "the default header is not consulted once the hook has its own"

    # Correct header and secret, but the built-in default prefix instead of the configured one:
    # refused.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Custom-Sig: sha256=$CH_SIG" -d "$CH_BODY" "$BASE_URL/webhook/custom_header_hook")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "the wrong prefix on the right header is refused"
else
    skip "§24 key hmac_mode/canonical_template and hook-level HMAC_ONLY: openssl is not available to compute signatures."
fi

# ── 25. Large signed payloads & buffer limits ───────────────────────────────

log_section "25. Large Signed Payloads"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    BIG_SCRIPT=$(make_hook_script "big_payload.sh" 'echo "marker=${HOOK_PARAM_MARKER} blob_len=${#HOOK_PARAM_BLOB}"')
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"big_payload\",\"script_path\":\"$BIG_SCRIPT\",\"parameters\":[{\"param_key\":\"marker\",\"default_value\":\"none\",\"is_required\":true},{\"param_key\":\"blob\",\"default_value\":\"\",\"is_required\":true}]}"
    check "200" "create a hook for large-payload testing"
    BIG_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

    # Signs a file's exact bytes over the canonical string, avoiding any shell-argument size limit
    # by streaming the body from disk for both the HMAC and the request itself.
    signed_file_call() {
        local method="$1" path="$2" file="$3" secret="$4" auth="$5"
        local ts; ts=$(date +%s)
        local canon="$WORK_DIR/canon.bin"
        { printf '%s\n%s\n%s\n' "$method" "$path" "$ts"; cat "$file"; } > "$canon"
        local sig; sig=$(openssl dgst -sha256 -hmac "$secret" -r "$canon" | cut -d' ' -f1)
        RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method" \
            -H "$auth" -H "Content-Type: application/json" \
            -H "X-Timestamp: $ts" -H "X-Signature-256: sha256=$sig" \
            --data-binary "@$file" "$BASE_URL$path")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        local color; color=$(status_color "$RESP_STATUS")
        printf "%s ${color}[%s]${RESET} %-6s %s ${DIM}(signed, %s bytes)${RESET}\n" \
            "$(ts)" "$RESP_STATUS" "$method" "$BASE_URL$path" "$(wc -c < "$file")" >&2
        print_response_body
    }

    BIG_PATH="/api/hooks/$BIG_HOOK_ID/execute"
    # These must be a matching pair: $SIGNING_MASTER_KEY is the key whose creation returned
    # $MASTER_SIGNING_SECRET. Pairing it with the bootstrap $MASTER_KEY would sign with the wrong
    # secret and every request would 401.
    BIG_AUTH="X-API-Key: $SIGNING_MASTER_KEY"
    BIG_SECRET="$MASTER_SIGNING_SECRET"

    # ~512 KB body whose parameters stay small: the padding is a sibling of `parameters`, so it is
    # ignored for resolution but fully covered by the signature.
    # Padding is streamed through a file and read with --rawfile: passing half a megabyte as a
    # shell argument exceeds ARG_MAX and jq dies with "Argument list too long", silently leaving an
    # empty body behind.
    head -c 524288 /dev/zero | tr '\0' 'x' > "$WORK_DIR/pad_512k.txt"
    jq -nc --rawfile p "$WORK_DIR/pad_512k.txt" '{parameters:{marker:"big"},padding:$p}' > "$WORK_DIR/big_body.json"
    check_local "$([ "$(wc -c < "$WORK_DIR/big_body.json")" -gt 524288 ] && echo large || echo empty)" "large" \
        "the ~512 KB test body was generated (not truncated by ARG_MAX)"
    signed_file_call POST "$BIG_PATH" "$WORK_DIR/big_body.json" "$BIG_SECRET" "$BIG_AUTH"
    check "200" "a ~512 KB signed payload verifies and executes"
    check_jq ".status" "SUCCESS" "the large-payload execution succeeded"
    check_true '.stdout | contains("marker=big")' "parameters resolved correctly from a large body"

    # One byte flipped deep inside the padding must invalidate the signature: the whole body is
    # covered, not a prefix of it.
    TS_BIG=$(date +%s)
    { printf '%s\n%s\n%s\n' "POST" "$BIG_PATH" "$TS_BIG"; cat "$WORK_DIR/big_body.json"; } > "$WORK_DIR/canon_big.bin"
    SIG_BIG=$(openssl dgst -sha256 -hmac "$BIG_SECRET" -r "$WORK_DIR/canon_big.bin" | cut -d' ' -f1)
    # Rewrite one padding character in the middle of the file.
    python3 - "$WORK_DIR/big_body.json" "$WORK_DIR/big_body_tampered.json" <<'PYEOF' 2>/dev/null || cp "$WORK_DIR/big_body.json" "$WORK_DIR/big_body_tampered.json"
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
mid = len(data) // 2
data[mid] = ord('y') if data[mid] != ord('y') else ord('z')
open(sys.argv[2], 'wb').write(data)
PYEOF
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "$BIG_AUTH" -H "Content-Type: application/json" \
        -H "X-Timestamp: $TS_BIG" -H "X-Signature-256: sha256=$SIG_BIG" \
        --data-binary "@$WORK_DIR/big_body_tampered.json" "$BASE_URL$BIG_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "one altered byte in the middle of a large body invalidates the signature"

    # Just under the 3 MiB verification buffer: still accepted. 3 MiB is the converged limit
    # shared with simply_ip_vault, and it governs both the router's DefaultBodyLimit and the
    # middleware's signature buffer from a single constant.
    head -c 3100000 /dev/zero | tr '\0' 'z' > "$WORK_DIR/pad_near.txt"
    jq -nc --rawfile p "$WORK_DIR/pad_near.txt" '{parameters:{marker:"near"},padding:$p}' > "$WORK_DIR/near_body.json"
    signed_file_call POST "$BIG_PATH" "$WORK_DIR/near_body.json" "$BIG_SECRET" "$BIG_AUTH"
    check "200" "a payload just under the 3 MiB buffer limit is accepted"

    # Over the bound: refused with an explanatory error rather than a hang or an OOM.
    head -c 6291456 /dev/zero | tr '\0' 'w' > "$WORK_DIR/pad_over.txt"
    jq -nc --rawfile p "$WORK_DIR/pad_over.txt" '{parameters:{marker:"over"},padding:$p}' > "$WORK_DIR/over_body.json"
    signed_file_call POST "$BIG_PATH" "$WORK_DIR/over_body.json" "$BIG_SECRET" "$BIG_AUTH"
    check "413" "a payload over the buffer limit is refused"
    check_true '.error | contains("too large")' "the refusal explains why"

    # A large parameter value survives the trip into the child's environment. Held to 64 KiB:
    # argv and environment share ARG_MAX, and each parameter is passed both ways.
    head -c 65536 /dev/zero | tr '\0' 'b' > "$WORK_DIR/blob.txt"
    jq -nc --rawfile b "$WORK_DIR/blob.txt" '{parameters:{marker:"blob",blob:($b | rtrimstr("\n"))}}' > "$WORK_DIR/blob_body.json"
    signed_file_call POST "$BIG_PATH" "$WORK_DIR/blob_body.json" "$BIG_SECRET" "$BIG_AUTH"
    check "200" "a 64 KiB parameter value is accepted"
    check_true '.stdout | contains("blob_len=65536")' "the full parameter reached the process environment intact"

    api_call GET "/api/executions?hook=big_payload&limit=20" "$MASTER_KEY"
    check "200" "query the large-payload hook's history"
    check_jq "length" "3" "only the accepted payloads produced execution records"
else
    warn "Skipping §25: openssl is not available to sign large payloads."
fi

# ── 26. Stored XSS payloads ─────────────────────────────────────────────────

log_section "26. Stored XSS Payloads (hook output & metadata)"

# The canonical probe: valid HTML, no quoting tricks, fires with no user interaction.
XSS_PAYLOAD='<img src=x onerror=alert(1)>'
# Breaks out of an attribute and a tag first, catching a renderer that interpolates into an
# attribute rather than into element content.
XSS_BREAKOUT='"><script>alert(document.domain)</script>'

XSS_SCRIPT=$(make_hook_script "xss_hook.sh" 'printf "%s" "$1"
printf "%s" "$2" >&2')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$XSS_SCRIPT" '{name:"xss_hook",script_path:$p,parameters:[{param_key:"p1_out",is_required:true},{param_key:"p2_err",is_required:true}]}')"
check "200" "create a hook that echoes attacker-chosen bytes to both streams"
XSS_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$XSS_HOOK_ID/execute" "$MASTER_KEY" \
    "$(jq -nc --arg o "$XSS_PAYLOAD" --arg e "$XSS_BREAKOUT" '{parameters:{p1_out:$o,p2_err:$e}}')"
check "200" "execute the hook with a live-markup payload"
# Verbatim storage is the point: if the server stripped tags, the UI's escaping would be untested
# in production and the first payload that evaded the stripper would land in an unprotected sink.
check_jq ".stdout" "$XSS_PAYLOAD" "the stdout payload is stored and returned byte-for-byte"
check_jq ".stderr" "$XSS_BREAKOUT" "the stderr payload is stored and returned byte-for-byte"
XSS_EXEC_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/executions/$XSS_EXEC_ID" "$MASTER_KEY"
check "200" "re-read the stored execution"
check_jq ".stdout" "$XSS_PAYLOAD" "the payload survives persistence unchanged"

# A JSON document containing <script> is inert only while the browser is told it is JSON. If any
# of these ever answered text/html, opening the API URL directly would render the payload.
XSS_CT=$(curl -s -o /dev/null -w '%{content_type}' -H "X-API-Key: $MASTER_KEY" \
    "$BASE_URL/api/executions/$XSS_EXEC_ID")
check_local "$XSS_CT" "application/json" "the execution endpoint is served as application/json"

# Hook metadata is rendered into the hooks table and the audit log, so it is a sink too — except
# `name`, which this daemon also routes on (`/webhook/{name}`) and which `validate_hook_name` now
# refuses outright for exactly this kind of content, a stronger mitigation than "store it safely"
# for the one field that doubles as a URL path segment.
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$XSS_SCRIPT" --arg n "hook$XSS_PAYLOAD" '{name:$n,script_path:$p}')"
check "400" "a hook name containing live markup is refused, not merely escaped later"

# script_path carries no such charset restriction — it names a file on disk, not a URL path segment
# — so it (like description) is still expected to round-trip verbatim, unescaped, wherever it's
# rendered, including in the audit trail's details string.
XSS_SCRIPT2=$(make_hook_script "${XSS_PAYLOAD}.sh" 'echo ok')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$XSS_SCRIPT2" --arg d "$XSS_BREAKOUT" '{name:"xss_meta_hook",script_path:$p,description:$d}')"
check "200" "create a hook whose script_path and description contain live markup"
check_jq ".script_path" "$XSS_SCRIPT2" "the hook script_path round-trips verbatim"
check_jq ".description" "$XSS_BREAKOUT" "the hook description round-trips verbatim"

api_call GET "/api/audit-logs?action=HOOK_CREATE" "$MASTER_KEY"
check "200" "read the audit trail"
check_true '[.[] | select(.details | contains("onerror=alert(1)"))] | length > 0' \
    "the markup reaches the audit details verbatim rather than being interpreted"

# The renderer is the layer that must neutralize all of the above. There is no JS runtime or
# headless browser here (AGENT.MD forbids frontend dependencies), so the assertion is on the
# source invariant: captured output must never reach an innerHTML sink.
SPA_JS="$PROJECT_ROOT/static/app.js"
if grep -qF 'pre.textContent = content;' "$SPA_JS"; then
    check_local "textContent" "textContent" "the SPA writes captured stream content with textContent"
else
    check_local "missing" "textContent" "the SPA writes captured stream content with textContent"
fi
if grep -qF 'message.textContent = errorText;' "$SPA_JS"; then
    check_local "textContent" "textContent" "the SPA writes server error text with textContent"
else
    check_local "missing" "textContent" "the SPA writes server error text with textContent"
fi
# No innerHTML assignment may mention a field carrying attacker-controlled content.
TAINTED_HITS=$(grep -n 'innerHTML' "$SPA_JS" | grep -E 'stdout|stderr|blocking_reason|argList|envRows' || true)
if [ -z "$TAINTED_HITS" ]; then
    check_local "none" "none" "no captured-output field reaches innerHTML"
else
    err "innerHTML sinks receiving tainted data:"; echo "$TAINTED_HITS" >&2
    check_local "found" "none" "no captured-output field reaches innerHTML"
fi

# ── 27. Argument injection / hostile CLI flags ──────────────────────────────

log_section "27. Argument Injection (CLI-flag-shaped payloads)"

ARGV_CANARY="$WORK_DIR/argv_canary"
# Echoes each positional argument inside delimiters, then the matching environment injection.
# "$@" preserves argument boundaries, so a value containing spaces or newlines stays one entry.
ARGV_SCRIPT=$(make_hook_script "argv_hook.sh" 'i=0
for a in "$@"; do i=$((i+1)); printf "argv[%s]=<%s>\n" "$i" "$a"; done
printf "env_flag=<%s>\n" "$HOOK_PARAM_P1_FLAG"
printf "env_target=<%s>\n" "$HOOK_PARAM_P2_TARGET"')
# Parameter keys are numbered because positional order is `created_at` with `param_key` as the
# tie-break: naming them so that alphabetical order already matches declaration order makes the
# argv positions deterministic even if two rows land in the same timestamp tick.
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ARGV_SCRIPT" '{name:"argv_hook",script_path:$p,parameters:[{param_key:"p1_flag",is_required:true},{param_key:"p2_target",is_required:true}]}')"
check "200" "create a hook that reports its argument vector"
ARGV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# Each pair is dangerous to a different consumer: getopt, rm, sudo, a shell.
run_argv_case() {
    local flag="$1" target="$2"
    api_call POST "/api/hooks/$ARGV_HOOK_ID/execute" "$MASTER_KEY" \
        "$(jq -nc --arg f "$flag" --arg t "$target" '{parameters:{p1_flag:$f,p2_target:$t}}')"
    check "200" "hostile payload [$flag] executes inertly"
    check_jq ".status" "SUCCESS" "the process ran and exited cleanly for [$flag]"
    check_stdout_contains "argv[1]=<$flag>" "[$flag] reached argv[1] verbatim"
    check_stdout_contains "argv[2]=<$target>" "[$target] reached argv[2] verbatim"
    check_stdout_contains "env_flag=<$flag>" "[$flag] reached HOOK_PARAM_P1_FLAG verbatim"
    check_stdout_contains "env_target=<$target>" "[$target] reached HOOK_PARAM_P2_TARGET verbatim"
    check_true '.stdout | contains("argv[3]=") | not' "no third argument was synthesized for [$flag]"
}

run_argv_case '--help' '--version'
run_argv_case '-rf' '/'
run_argv_case '--' '--login'
run_argv_case '; rm -rf /' "; touch $ARGV_CANARY"
run_argv_case '$(id)' '`id`'
run_argv_case '-u root' '--user=root'

if [ -e "$ARGV_CANARY" ]; then
    check_local "canary created" "canary absent" "no payload was interpreted as a command"
else
    check_local "canary absent" "canary absent" "no payload was interpreted as a command"
fi

# The sudo boundary: hostile values must land after `--`, where sudo can only treat them as
# arguments to the script. Checked via the dry run, so no sudoers entry is needed.
SUDO_ARGV_SCRIPT=$(make_hook_script "sudo_argv.sh" 'echo ok')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$SUDO_ARGV_SCRIPT" '{name:"sudo_argv_hook",script_path:$p,run_as_user:"root",parameters:[{param_key:"first",is_required:true}]}')"
check "200" "create a privileged hook taking one parameter"
SUDO_ARGV_ID=$(echo "$RESP_BODY" | jq -r '.id')

for ESCAPE in '-u' '-u root' '--user=root' '-i' '--login' '--preserve-env' '--'; do
    api_call POST "/api/hooks/$SUDO_ARGV_ID/test" "$MASTER_KEY" \
        "$(jq -nc --arg e "$ESCAPE" '{parameters:{first:$e}}')"
    check "200" "dry-run the privileged hook with [$ESCAPE]"
    check_jq ".command.program" "/usr/bin/sudo" "the program is the hard-coded sudo path for [$ESCAPE]"
    check_true '.command.args[0:4] == ["-n","-u","root","--"]' "the sudo prefix is intact for [$ESCAPE]"
    check_true '(.command.args | index("--")) < ((.command.args | length) - 1)' \
        "[$ESCAPE] sits after the -- separator"
    check_jq ".command.args[5]" "$ESCAPE" "[$ESCAPE] is passed through verbatim as script data"
    check_true '.command.args | length == 6' "no extra arguments were synthesized for [$ESCAPE]"
done

# An option-shaped run_as_user is unrepresentable, so the -u slot can never hold one.
for BAD_USER in '-i' '--login' '-u' 'root -i' 'root;id'; do
    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$SUDO_ARGV_SCRIPT" --arg u "$BAD_USER" '{name:"bad_user_hook",script_path:$p,run_as_user:$u}')"
    check "400" "run_as_user [$BAD_USER] is refused at definition time"
done

# ── 28. Process escape (killpg boundary) ────────────────────────────────────

log_section "28. Process Escape Boundary (killpg vs setsid)"

GROUP_MARKER="$WORK_DIR/group_child_survived"
ESCAPED_MARKER="$WORK_DIR/setsid_child_survived"

if command -v setsid >/dev/null 2>&1; then
    # Two grandchildren, identical but for the process group they land in. Running both under one
    # execution makes the comparison airtight: same kill, same timing, same machine. Output is
    # redirected so neither holds the captured pipe open past the kill.
    #
    # Each grandchild sleeps 3s against the hook's 1s timeout. The margin is load-bearing: with a
    # 1s sleep the in-group child races the kill and can land its `touch` first, which reads as a
    # containment failure when it is really a test-timing artifact.
    ESCAPE_SCRIPT=$(make_hook_script "escape_hook.sh" "( sleep 3; touch $GROUP_MARKER ) >/dev/null 2>&1 &
setsid sh -c 'sleep 3; touch $ESCAPED_MARKER' >/dev/null 2>&1 &
sleep 30")
    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$ESCAPE_SCRIPT" '{name:"escape_hook",script_path:$p,default_timeout_seconds:1}')"
    check "200" "create a hook that spawns one in-group and one setsid grandchild"
    ESCAPE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

    api_call POST "/api/hooks/$ESCAPE_HOOK_ID/execute" "$MASTER_KEY" '{}'
    check "200" "the request returns once the timeout fires"
    check_jq ".status" "TIMEOUT" "the execution is recorded as TIMEOUT"
    check_jq ".exit_code" "137" "the SIGKILL is reported as 128+9"

    log "Waiting past both grandchildren's sleep to see which survived..."
    sleep 5

    if [ -e "$GROUP_MARKER" ]; then
        check_local "survived" "killed" "the same-process-group grandchild is killed by killpg"
    else
        check_local "killed" "killed" "the same-process-group grandchild is killed by killpg"
    fi

    # Asserted as an escape on purpose. killpg signals exactly one process group; a process that
    # called setsid has left it and is, by POSIX definition, no longer a member. Containing it
    # would need a cgroup or PID namespace the daemon does not create. See AGENT_NOTES.MD §28.
    if [ -e "$ESCAPED_MARKER" ]; then
        check_local "escaped" "escaped" "a setsid child escapes killpg (documented OS-level limit)"
    else
        check_local "contained" "escaped" "a setsid child escapes killpg (documented OS-level limit)"
        warn "setsid no longer escapes the kill group — containment improved; update AGENT_NOTES.MD §28."
    fi
else
    warn "Skipping §28 setsid checks: setsid(1) is not available."
fi

# ── 29. Request body size limit ─────────────────────────────────────────────

log_section "29. Request Body Size Limit (413)"

# 10 MiB, an order of magnitude past the 1 MiB ceiling. Written to a file and streamed so this
# script never puts it on a command line (ARG_MAX), which is the bug §25 already learned the hard way.
head -c 10485760 /dev/zero | tr '\0' 'a' > "$WORK_DIR/oversized.bin"
OVERSIZED_LEN=$(wc -c < "$WORK_DIR/oversized.bin" | tr -d ' ')
check_local "$OVERSIZED_LEN" "10485760" "the oversized fixture really is 10 MiB"

oversized_call() {
    local method="$1" path="$2" key="${3:-}"
    local args=(-s -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method" -H "Content-Type: application/json")
    [ -n "$key" ] && args+=(-H "X-API-Key: $key")
    args+=(--data-binary "@$WORK_DIR/oversized.bin")
    RESP_STATUS=$(curl "${args[@]}" "$BASE_URL$path")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    local color; color=$(status_color "$RESP_STATUS")
    printf "%s ${color}[%s]${RESET} %-6s %s (10 MiB body)\n" "$(ts)" "$RESP_STATUS" "$method" "$BASE_URL$path" >&2
}

# Bytes-extractor routes. The status is the assertion here; §47 additionally pins the *shape* of
# these refusals, which used to be bare text/plain on exactly this path.
oversized_call POST "/api/hooks/$ARGV_HOOK_ID/execute" "$MASTER_KEY"
check "413" "a 10 MiB body is refused on the execute route"
check_true 'has("error")' "and the refusal is the standard envelope, not bare text"
oversized_call POST "/webhook/argv_hook" "$MASTER_KEY"
check "413" "a 10 MiB body is refused on the webhook route"
# Json<T>-extractor routes reject through a different code path, so both shapes are covered.
oversized_call POST "/api/hooks" "$MASTER_KEY"
check "413" "a 10 MiB body is refused on the hook creation route"
oversized_call POST "/api/keys" "$MASTER_KEY"
check "413" "a 10 MiB body is refused on the key creation route"

# Unauthenticated: the key check runs first, so the body is never buffered at all.
oversized_call POST "/api/hooks" ""
check "401" "an unauthenticated 10 MiB body is refused before it is read"
oversized_call POST "/api/hooks" "not-a-real-key"
check "401" "an unknown-key 10 MiB body is refused before it is read"

# The limit is a ceiling, not a blanket refusal: normal traffic still works afterwards.
api_call POST "/api/hooks/$ARGV_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"p1_flag":"ok","p2_target":"fine"}}'
check "200" "an ordinary request still succeeds after the oversized ones"

# ── 30. Security regressions: the five privilege-escalation findings ────────

log_section "30. Security Regressions (PrivEsc findings #1-#5)"

# A non-master key holding only can_manage_keys — the credential findings #1-#3 started from.
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Key Manager","can_manage_keys":true}'
check "200" "create a non-master key holding can_manage_keys"
KEYMGR_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
KEYMGR_ID=$(echo "$RESP_BODY" | jq -r '.id')
register_manager_key "$KEYMGR_KEY" "$(echo "$RESP_BODY" | jq -r '.signing_secret')"

# ── Finding #1: minting a master key ───────────────────────────────────────
# `is_master` is no longer a field on the payload at all (`RBAC_MODEL.md` §5), so the refusal now
# comes from strict deserialization rather than from an authorization guard — 422 rather than 403,
# and it applies to every caller including the master. §36 proves the master half.
api_call POST "/api/keys" "$KEYMGR_KEY" '{"name":"escalated","is_master":true}'
check "422" "#1 a non-master cannot mint a master key"
check_true '.error | contains("is_master")' "the refusal names the offending scope"
check_true '.plaintext_key == null' "no credential is minted by the refused request"

api_call POST "/api/keys" "$KEYMGR_KEY" '{"name":"escalated","can_manage_keys":true}'
check "403" "#1 a non-master cannot grant can_manage_keys"
api_call POST "/api/keys" "$KEYMGR_KEY" '{"name":"escalated","can_manage_hooks":true}'
check "403" "#1 a non-master cannot grant can_manage_hooks"

# The scope it does hold still works for ordinary keys.
api_call POST "/api/keys" "$KEYMGR_KEY" '{"name":"Ordinary Sub-Key"}'
check "200" "#1 a scope-free key is still creatable by a key manager"
ORDINARY_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call PUT "/api/keys/$ORDINARY_ID" "$KEYMGR_KEY" '{"can_manage_hooks":true}'
check "403" "#1 a non-master cannot grant a global scope by update either"
api_call PUT "/api/keys/$ORDINARY_ID" "$KEYMGR_KEY" '{"can_manage_hooks":false}'
check "200" "#1 revoking a scope is not an escalation and stays allowed"

# ── Finding #2: taking over an existing master key ─────────────────────────
api_call GET "/api/keys" "$MASTER_KEY"
check "200" "list keys to locate the bootstrap master"
BOOTSTRAP_ID=$(echo "$RESP_BODY" | jq -r '.[] | select(.is_master == true) | .id' | head -1)

api_call POST "/api/keys/$BOOTSTRAP_ID/rotate" "$KEYMGR_KEY"
# §4: the master is in no other key's subtree and shares no hook, so it is outside every
# visibility scope — refused as nonexistent rather than as forbidden. §36 proves §5's own guards
# still stand for a caller the master *is* visible to.
check "404" "#2 a non-master cannot rotate a master key"
check_true '.plaintext_key == null' "no secret leaks in the refusal body"
api_call PUT "/api/keys/$BOOTSTRAP_ID" "$KEYMGR_KEY" '{"bound_ips":"0.0.0.0/0"}'
check "404" "#2 a non-master cannot edit a master key"
api_call DELETE "/api/keys/$BOOTSTRAP_ID" "$KEYMGR_KEY"
check "404" "#2 a non-master cannot delete a master key"

# The master credential is untouched by any of the refused calls.
api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "#2 the master key still authenticates"
check_jq ".is_master" "true" "#2 the master key is still master"

# ── Finding #3: self-granting hook permissions ─────────────────────────────
PRIV_SCRIPT=$(make_hook_script "privesc_hook.sh" 'echo running')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PRIV_SCRIPT" '{name:"privesc_root_hook",script_path:$p,run_as_user:"root"}')"
check "200" "create a root-running hook as master"
PRIVESC_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PRIV_SCRIPT" '{name:"privesc_plain_hook",script_path:$p}')"
check "200" "create an ordinary hook as master"
PLAIN_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/keys/$KEYMGR_ID/permissions" "$KEYMGR_KEY" \
    "$(jq -nc --arg h "$PRIVESC_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "403" "#3 a non-master cannot self-grant rights on a root hook"

api_call POST "/api/keys/$KEYMGR_ID/permissions" "$KEYMGR_KEY" \
    "$(jq -nc --arg h "$PLAIN_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "403" "#3 self-granting is refused for an ordinary hook too"

# R2: `can_manage_keys` is necessary but never sufficient. `2d62d1b` let it act as a global
# override on the reasoning that a deployment-wide credential administrator is not scoped to a hook;
# the consequence, unpriced at the time, is that such a holder could mint a key, grant it any verb
# on any hook, and authenticate as it. Granting to another key on a hook it holds no manage row for
# is now refused, and so is the same request aimed at the root-running hook.
api_call POST "/api/keys/$ORDINARY_ID/permissions" "$KEYMGR_KEY" \
    "$(jq -nc --arg h "$PLAIN_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "403" "#3 R2: can_manage_keys alone cannot administer a hook it holds no row for"
# This key manages no hook at all, so it is refused at the coarse standing pre-check — before the
# target key is fetched, which is what stops the endpoint being a key-UUID oracle. The refusal is
# deliberately uninformative here. The *per-hook* half of R2, which names the missing manage access,
# is exercised in §32 by a parent that manages some other hook.
check_true '.error == "Permission denied"' "refused before the target key is looked up"

api_call POST "/api/keys/$ORDINARY_ID/permissions" "$KEYMGR_KEY" \
    "$(jq -nc --arg h "$PRIVESC_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "403" "#3 and equally on a hook that runs as another user"

# Supplying the missing half makes it work, which is what proves the refusal above was R2 and not
# something incidental. Granted by master, since the key manager cannot bootstrap its own row.
api_call POST "/api/keys/$KEYMGR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PLAIN_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "#3 master gives the key manager a manage row on the ordinary hook"
api_call POST "/api/keys/$ORDINARY_ID/permissions" "$KEYMGR_KEY" \
    "$(jq -nc --arg h "$PLAIN_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "#3 with both halves of R2 present, the same grant succeeds"

# The grant never landed, so the root hook is still out of reach.
api_call POST "/api/hooks/$PRIVESC_HOOK_ID/test" "$KEYMGR_KEY" '{}'
check "404" "#3 the root hook remains unreachable to the key manager"

# ── Finding #4: repointing an elevated hook ────────────────────────────────
# A Parent: this section is about the *privileged-hook* guard, so the editor must clear R2 first or
# the refusals below would prove the conjunction works rather than the elevation guard.
create_scoped_key "Hook Editor" ',"can_manage_keys":true'
EDITOR_KEY="$CREATED_KEY"; EDITOR_ID="$CREATED_ID"
api_call POST "/api/keys/$EDITOR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PRIVESC_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "grant the editor full rights on the root hook (as master)"

ATTACKER_SCRIPT=$(make_hook_script "attacker_hook.sh" 'echo pwned')
api_call PUT "/api/hooks/$PRIVESC_HOOK_ID" "$EDITOR_KEY" \
    "$(jq -nc --arg p "$ATTACKER_SCRIPT" '{script_path:$p}')"
check "403" "#4 a non-master cannot repoint a root hook's script_path"
check_true '.error | contains("root")' "the refusal names the account the hook runs as"

api_call PUT "/api/hooks/$PRIVESC_HOOK_ID" "$EDITOR_KEY" '{"description":"harmless"}'
check "403" "#4 every field of a privileged hook is gated, not just script_path"
api_call PUT "/api/hooks/$PRIVESC_HOOK_ID" "$EDITOR_KEY" '{"default_timeout_seconds":600}'
check "403" "#4 the timeout is gated too"
api_call PUT "/api/hooks/$PRIVESC_HOOK_ID" "$EDITOR_KEY" '{"run_as_user":""}'
check "403" "#4 clearing the elevation is master-only as well"

# Parameters are argv for the elevated command, so those routes are gated too.
api_call POST "/api/hooks/$PRIVESC_HOOK_ID/parameters" "$EDITOR_KEY" '{"param_key":"injected","default_value":"-c"}'
check "403" "#4 declaring a parameter on a root hook is refused"

# The hook is unchanged.
api_call GET "/api/hooks/$PRIVESC_HOOK_ID" "$MASTER_KEY"
check "200" "#4 re-read the root hook"
check_jq ".script_path" "$PRIV_SCRIPT" "#4 the script path was not repointed"
check_jq ".run_as_user" "root" "#4 the elevation is intact"

# An unprivileged hook is still freely manageable: the guard is scoped to elevation.
api_call POST "/api/keys/$EDITOR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PLAIN_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "grant the editor rights on the ordinary hook"
api_call PUT "/api/hooks/$PLAIN_HOOK_ID" "$EDITOR_KEY" \
    "$(jq -nc --arg p "$ATTACKER_SCRIPT" '{script_path:$p}')"
check "200" "#4 an ordinary hook is still editable by a can_manage holder"

# ── Finding #5: X-Forwarded-For spoofing, on a daemon with no trusted proxies ──
STRICT_PORT=$((SERVER_PORT + 1))
while port_in_use "$STRICT_PORT"; do STRICT_PORT=$((STRICT_PORT + 1)); done
STRICT_DB="$WORK_DIR/strict.db"
STRICT_LOG="$WORK_DIR/strict_server.log"
STRICT_BASE_URL="http://$BIND_HOST:$STRICT_PORT"
# 64 hex characters — the daemon now refuses anything else (config::validate_initial_master_key).
STRICT_MASTER="5721000000000000000000000000000000000000000000000000000000005721"

log "Booting a second instance on port $STRICT_PORT with TRUSTED_PROXIES unset..."
DATABASE_URL="sqlite://$STRICT_DB?mode=rwc" RUST_LOG=info INITIAL_MASTER_KEY="$STRICT_MASTER" \
    ALLOWED_ENV_VARS="PATH" ALLOWED_SCRIPT_ROOTS="$HOOK_DIR" \
    BIND_HOST="$BIND_HOST" PORT="$STRICT_PORT" \
    "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$STRICT_LOG" 2>&1 &
STRICT_SERVER_PID=$!

STRICT_READY=0
for _ in $(seq 1 60); do
    if ! kill -0 "$STRICT_SERVER_PID" 2>/dev/null; then
        err "Strict-proxy server exited during startup. Log:"; cat "$STRICT_LOG" >&2; break
    fi
    SC=$(curl -s -o /dev/null -w "%{http_code}" "$STRICT_BASE_URL/api/hooks" 2>/dev/null)
    case "$SC" in 200|401|404) STRICT_READY=1; break ;; esac
    sleep 0.5
done

if [ "$STRICT_READY" != "1" ]; then
    err "Strict-proxy server never became ready; skipping §30 finding #5 checks."
    FAIL_COUNT=$((FAIL_COUNT + 1))
else
    check_local "ready" "ready" "#5 the no-trusted-proxy instance is up"

    # Requests to this instance go to a different base URL, so they bypass api_call's $BASE_URL.
    strict_call() {
        local method="$1" path="$2" key="$3" xff="${4:-}" hdr="${5:-}"
        local args=(-s -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method" -H "X-API-Key: $key")
        [ -n "$xff" ] && args+=(-H "${hdr:-X-Forwarded-For}: $xff")
        RESP_STATUS=$(curl "${args[@]}" "$STRICT_BASE_URL$path")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        local color; color=$(status_color "$RESP_STATUS")
        printf "%s ${color}[%s]${RESET} %-6s %s%s\n" "$(ts)" "$RESP_STATUS" "$method" \
            "$STRICT_BASE_URL$path" "${xff:+ (${hdr:-X-Forwarded-For}: $xff)}" >&2
        print_response_body
    }

    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $STRICT_MASTER" -H "Content-Type: application/json" \
        -d '{"name":"LAN Only","bound_ips":"10.0.0.0/8"}' "$STRICT_BASE_URL/api/keys")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "#5 create a key bound to 10.0.0.0/8 on the strict instance"
    LAN_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

    # The real peer is 127.0.0.1, outside 10.0.0.0/8.
    strict_call GET "/api/auth/me" "$LAN_KEY"
    check "403" "#5 an honest request from outside the bound range is rejected"

    # Every spoofing shape is inert: the header is never consulted from an untrusted peer.
    strict_call GET "/api/auth/me" "$LAN_KEY" "10.1.2.3"
    check "403" "#5 a forged X-Forwarded-For cannot satisfy the CIDR allowlist"
    strict_call GET "/api/auth/me" "$LAN_KEY" "203.0.113.9, 10.1.2.3"
    check "403" "#5 a forged multi-hop X-Forwarded-For is refused"
    strict_call GET "/api/auth/me" "$LAN_KEY" "::ffff:10.1.2.3"
    check "403" "#5 an IPv4-mapped forged hop is refused"
    strict_call GET "/api/auth/me" "$LAN_KEY" "10.1.2.3" "X-Real-IP"
    check "403" "#5 a forged X-Real-IP is refused"

    # The audit trail records the real peer, never the claim.
    strict_call GET "/api/audit-logs" "$STRICT_MASTER" "203.0.113.77"
    check "200" "#5 read the strict instance's audit trail"
    check_true '[.[] | select(.client_ip == "203.0.113.77")] | length == 0' \
        "#5 a forged address is never recorded as client_ip"
    check_true '[.[] | select(.client_ip == "127.0.0.1")] | length > 0' \
        "#5 the real TCP peer is what gets recorded"

    # A key bound to the real peer works, proving the check is evaluated rather than always denying.
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $STRICT_MASTER" -H "Content-Type: application/json" \
        -d "{\"name\":\"Loopback Only\",\"bound_ips\":\"$BIND_HOST/32\"}" "$STRICT_BASE_URL/api/keys")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "#5 create a key bound to the real peer address"
    LOOPBACK_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
    strict_call GET "/api/auth/me" "$LOOPBACK_KEY"
    check "200" "#5 a key bound to the true peer is accepted"

    log "Stopping the strict-proxy instance..."
    kill "$STRICT_SERVER_PID" 2>/dev/null || true
    wait "$STRICT_SERVER_PID" 2>/dev/null || true
    STRICT_SERVER_PID=""
fi

# The main instance is booted with TRUSTED_PROXIES set to a *hostname* alias of the bind address
# (see Boot), which is the Docker/Traefik shape: the proxy is named, not addressed, because the
# orchestrator assigns its IP. Everything §15 asserted about CIDR entries must hold identically when
# the entry had to be resolved first.
api_call GET "/api/settings" "$MASTER_KEY"
check "200" "read the resolved proxy configuration"
check_true '.trusted_proxies | length == 2' "both the literal and the hostname entry are reported"
check_true '.trusted_proxies | any(. == "localhost")' "the hostname is kept as written, not flattened to an IP"

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Hostname Proxy Key","bound_ips":"198.51.100.0/24"}'
check "200" "create a key bound to a range the loopback peer is outside of"
HOSTPROXY_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call GET "/api/auth/me" "$HOSTPROXY_KEY"
check "403" "without a forwarding header the real peer is used, and it is out of range"
api_call GET "/api/auth/me" "$HOSTPROXY_KEY" "" "198.51.100.7"
check "200" "a header from the name-resolved proxy is believed"

# Chain peeling: with client → P1 → us, the rightmost entry is P1, a trusted proxy. Reporting it as
# the client would break bound_ips for every caller behind a second hop.
api_call GET "/api/auth/me" "$HOSTPROXY_KEY" "" "198.51.100.7, 127.0.0.1"
check "200" "a trusted hop is peeled to reach the real client behind it"
api_call GET "/api/auth/me" "$HOSTPROXY_KEY" "" "198.51.100.7, 203.0.113.9"
check "403" "the rightmost non-proxy hop wins, so an untrusted last hop is the client"

# bound_ips now applies to master keys too — previously is_master skipped the check entirely.
#
# This used to mint a throwaway second master bound to an excluding range. `RBAC_MODEL.md` §5 makes
# that impossible, so the check drives the *real* master through the one field §5 leaves editable:
# it narrows its own binding to a range the test client is not in, proves it is locked out on the
# direct path, proves the trusted proxy's header brings it back, and restores the range through
# that same header — the only address it answers on while narrowed.
api_call PUT "/api/keys/$BOOTSTRAP_ID" "$MASTER_KEY" '{"bound_ips":"10.10.10.0/24"}'
check "200" "the master narrows its own bound_ips, the one field §5 leaves editable"
api_call GET "/api/auth/me" "$MASTER_KEY"
check "403" "a master key is held to its own bound_ips rather than bypassing them"
# ...and honouring the trusted proxy's header brings it back inside the range.
api_call GET "/api/auth/me" "$MASTER_KEY" "" "10.10.10.5"
check "200" "the same master key is accepted from inside its bound range"
# Restore, from inside the range, before anything else in the suite needs the master.
api_call PUT "/api/keys/$BOOTSTRAP_ID" "$MASTER_KEY" '{"bound_ips":"0.0.0.0/0,::/0"}' "10.10.10.5"
check "200" "the master widens its binding again from inside it"
api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "the master is reachable on the direct path once more"

# ── 31. Convergence: anti-replay, full-URI signing, auth-before-authz ───────

log_section "31. Convergence (anti-replay, full-URI coverage, pipeline ordering)"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    CONV_SCRIPT=$(make_hook_script "convergence.sh" 'echo "ran=${HOOK_PARAM_TARGET}"')
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"convergence_hook\",\"script_path\":\"$CONV_SCRIPT\",\"parameters\":[{\"param_key\":\"target\",\"default_value\":\"none\",\"is_required\":true}]}"
    check "200" "create a hook for the convergence checks"
    CONV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
    CONV_PATH="/api/hooks/$CONV_HOOK_ID/execute"
    CONV_BODY='{"parameters":{"target":"conv"}}'

    # --- Anti-replay: a captured signature is single-use ---
    # The timestamp is pinned so both requests are byte-identical. Re-reading the clock would
    # produce a different signature, which is a different request rather than a replay.
    CONV_TS=$(date +%s)
    CONV_SIG=$(sign_canonical "$MASTER_SIGNING_SECRET" "POST" "$CONV_PATH" "$CONV_TS" "$CONV_BODY")
    replay_call() {
        RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
            -H "X-API-Key: $SIGNING_MASTER_KEY" -H "Content-Type: application/json" \
            -H "X-Timestamp: $CONV_TS" -H "X-Signature-256: sha256=$CONV_SIG" \
            -d "$CONV_BODY" "$BASE_URL$CONV_PATH")
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
        local color; color=$(status_color "$RESP_STATUS")
        printf "%s ${color}[%s]${RESET} %-6s %s ${DIM}(replay probe)${RESET}\n" \
            "$(ts)" "$RESP_STATUS" "POST" "$BASE_URL$CONV_PATH" >&2
        print_response_body
    }

    replay_call
    check "200" "the original signed request is accepted"
    check_jq ".status" "SUCCESS" "the original request executed"

    replay_call
    check "401" "an intercepted signature replayed inside the window is rejected"
    # The message is not asserted: this is a hook-invocation route, and every authentication
    # failure there collapses into one fixed body (Task 2's anti-enumeration uniformity).

    replay_call
    check "401" "the replay stays rejected on later attempts rather than sliding through"

    # A freshly signed request from the same key still works: reuse is refused, not the key.
    SIGN_SECRET="$MASTER_SIGNING_SECRET"
    SIGN_AUTH="X-API-Key: $SIGNING_MASTER_KEY"
    SIGN_TS=$((CONV_TS - 30))
    signed_call POST "$CONV_PATH" "$CONV_BODY"
    check "200" "a distinct signature from the same key is not a replay"
    SIGN_TS=""

    # --- Full-URI coverage: the query string is inside the signed material ---
    # A signature over the bare path must not authorize the same path with ?hard=true appended,
    # which is what stops a captured soft delete from becoming permanent destruction.
    api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"query_target_hook\",\"script_path\":\"$CONV_SCRIPT\"}"
    check "200" "create a hook to aim the query-tampering probe at"
    QT_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
    QT_PATH="/api/hooks/$QT_HOOK_ID"

    QT_TS=$(date +%s)
    QT_SIG=$(sign_canonical "$MASTER_SIGNING_SECRET" "DELETE" "$QT_PATH" "$QT_TS" "")
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X DELETE \
        -H "X-API-Key: $SIGNING_MASTER_KEY" \
        -H "X-Timestamp: $QT_TS" -H "X-Signature-256: sha256=$QT_SIG" \
        "$BASE_URL$QT_PATH?hard=true")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "appending ?hard=true to a signed path invalidates the signature"

    api_call GET "$QT_PATH" "$MASTER_KEY"
    check "200" "the hook survived: the escalated request was never authorized"

    # Stripping a signed query parameter is equally a rewrite.
    QT_TS=$(date +%s)
    QT_SIG=$(sign_canonical "$MASTER_SIGNING_SECRET" "GET" "/api/hooks?include_deleted=true" "$QT_TS" "")
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
        -H "X-API-Key: $SIGNING_MASTER_KEY" \
        -H "X-Timestamp: $QT_TS" -H "X-Signature-256: sha256=$QT_SIG" \
        "$BASE_URL/api/hooks")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "dropping a signed query parameter also invalidates the signature"

    # --- Auth before authz: no 401-vs-403 oracle for an unauthenticated caller ---
    # A key bound to a network this client is not in. With a *bad* signature the response must be
    # 401 — identical to an in-range key with a bad signature — so nothing about the key's network
    # binding leaks to a caller that cannot authenticate.
    api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Oracle Probe","bound_ips":"10.99.0.0/16"}'
    check "200" "create a key bound to a network excluding the caller"
    ORACLE_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

    ORACLE_TS=$(date +%s)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
        -H "X-API-Key: $ORACLE_KEY" \
        -H "X-Timestamp: $ORACLE_TS" \
        -H "X-Signature-256: sha256=$(printf '11%.0s' $(seq 1 32))" \
        "$BASE_URL/api/auth/me")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an out-of-network key with a bad signature answers 401, not 403"

    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
        -H "X-API-Key: $SIGNING_MASTER_KEY" \
        -H "X-Timestamp: $ORACLE_TS" \
        -H "X-Signature-256: sha256=$(printf '11%.0s' $(seq 1 32))" \
        "$BASE_URL/api/auth/me")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "an in-network key with a bad signature answers 401 too — the codes match"

    # Authorization still applies once authentication succeeds.
    api_call GET "/api/auth/me" "$ORACLE_KEY"
    check "403" "once authenticated, the CIDR restriction is enforced and reported honestly"
else
    warn "Skipping §31: openssl is not available to sign requests."
fi

# ── 32. Per-verb grant proportionality & pre-lookup timestamp validation ────

log_section "32. Grant proportionality and freshness-before-lookup"

# --- Per-verb proportionality on M:N hook permissions ---
# `can_manage` is authority to administer a hook's grants; it is not authority to invent a verb the
# caller was deliberately not given. Before this, a manage-only holder could route `can_execute` to
# itself through a second key it controls: mint, grant, authenticate as the new key, run.
PROP_SCRIPT=$(make_hook_script "proportional.sh" 'echo "prop ran"')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PROP_SCRIPT" '{name:"proportional_hook",script_path:$p}')"
check "200" "create a hook for the proportionality checks"
PROP_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# A **parent manager**: `can_manage_keys` plus the per-hook `can_manage` row granted below — both
# halves of R2, and therefore the only non-master shape that reaches the R1 per-verb rule at all.
# Before R2 was enforced this key was created *without* the flag, since holding it took a
# global-administrator early return that skipped proportionality entirely. Now the flag is necessary
# but not sufficient, and a key lacking it fails at R2 instead — which would pass every assertion
# below for the wrong reason. Both mistakes are covered explicitly further down.
create_scoped_key "Proportionality Delegator" ',"can_manage_keys":true'
DELEGATOR_KEY="$CREATED_KEY"; DELEGATOR_ID="$CREATED_ID"
# Created *by* the delegator, not by master. Under §4 two keys both created by master are siblings
# and invisible to each other, so a master-created accomplice would be refused as nonexistent and
# every R1 assertion below would be testing visibility instead of proportionality.
create_key_as "$DELEGATOR_KEY" "Proportionality Accomplice"
ACCOMPLICE_KEY="$CREATED_KEY"; ACCOMPLICE_ID="$CREATED_ID"

# Manage without execute — the combination `SCHEMA.MD` models as two columns so it is expressible.
api_call POST "/api/keys/$DELEGATOR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:true}')"
check "200" "grant the delegator manage-without-execute (as master)"

api_call POST "/api/hooks/$PROP_HOOK_ID/execute" "$DELEGATOR_KEY" '{"parameters":{}}'
check "403" "the delegator genuinely cannot execute the hook itself"

api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$DELEGATOR_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "403" "granting can_execute without holding it is refused"
check_true '.error | contains("can_execute")' "the refusal names the over-granted verb"

# The refusal was real, not cosmetic: no row landed, so the accomplice still cannot run it.
api_call POST "/api/hooks/$PROP_HOOK_ID/execute" "$ACCOMPLICE_KEY" '{"parameters":{}}'
check "404" "the blocked grant never reached the database"

# Handing out a verb the caller does hold still works — this is proportionality, not a ban.
api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$DELEGATOR_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:true}')"
check "200" "delegating a verb the caller holds is still allowed"

# Revoking is never an escalation: `false` cannot exceed anything, even for the missing verb.
api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$DELEGATOR_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "200" "revocation does not require holding the verb being cleared"

# Once the caller holds both verbs, the identical request it was refused now succeeds.
api_call POST "/api/keys/$DELEGATOR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "master widens the delegator to both verbs"
api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$DELEGATOR_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "the same grant is legitimate once the caller holds the verb"
api_call POST "/api/hooks/$PROP_HOOK_ID/execute" "$ACCOMPLICE_KEY" '{"parameters":{}}'
check "200" "the delegated execute right actually works"

# R2's other half, from the other side: a key holding a `can_manage` row but **no**
# `can_manage_keys` may not administer grants at all. Under the Tiers matrix a Daughter key never
# manages resources, so its row is operational authority over the hook, not the right to decide who
# else holds it. This is the population that had a route of its own before R2 was enforced.
create_scoped_key "Daughter With Manage Row"
DAUGHTER_KEY="$CREATED_KEY"; DAUGHTER_ID="$CREATED_ID"
api_call POST "/api/keys/$DAUGHTER_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "the daughter holds both verbs on the hook, including can_manage"
# The accomplice already holds a row on this same hook, so §4's shared-resource scope makes it
# visible to the daughter in minimal form. The refusals below are therefore R2's, not §4's.
api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$DAUGHTER_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "403" "R2: a manage row without can_manage_keys cannot administer grants"
# Refused at the coarse standing pre-check — before the hook is resolved, so the message is
# deliberately uninformative. That ordering is what stops the endpoint being a key-UUID oracle.
check_true '.error == "Permission denied"' "refused before the hook is even resolved"
api_call DELETE "/api/keys/$ACCOMPLICE_ID/permissions/$PROP_HOOK_ID" "$DAUGHTER_KEY"
check "403" "R2: and the revoke route enforces the same conjunction"
# Its *operational* rights are untouched — R2 governs who administers grants, not who may use it.
api_call POST "/api/hooks/$PROP_HOOK_ID/execute" "$DAUGHTER_KEY" '{"parameters":{}}'
check "200" "the daughter may still run the hook it holds can_execute on"

# The entry gate, for a parent that manages *some other* hook: it has the standing to call the
# endpoint, but is still refused on a hook it holds no row for — and in the same words as before.
create_scoped_key "Proportionality Outsider" ',"can_manage_keys":true'
OUTSIDER_KEY="$CREATED_KEY"; OUTSIDER_ID="$CREATED_ID"
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PROP_SCRIPT" '{name:"outsiders_own_hook",script_path:$p}')"
check "200" "create a hook the outsider genuinely manages"
OUTSIDER_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call POST "/api/keys/$OUTSIDER_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$OUTSIDER_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "the outsider manages a hook of its own, giving it standing"

api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$OUTSIDER_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "404" "a caller with no grant on the hook cannot administer its permissions"
check_true '.error | contains("manage access") | not' \
    "§4: the refusal must not confirm the hook exists"

# A caller with no administrative standing anywhere is refused earlier, and for a different reason:
# before the target key is fetched, so it cannot tell a real key UUID from an invented one.
create_scoped_key "No Standing At All"
NOSTANDING_KEY="$CREATED_KEY"
api_call POST "/api/keys/$ACCOMPLICE_ID/permissions" "$NOSTANDING_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "403" "a caller managing nothing is refused outright"
api_call POST "/api/keys/00000000-0000-0000-0000-000000000000/permissions" "$NOSTANDING_KEY" \
    "$(jq -nc --arg h "$PROP_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "403" "and indistinguishably for a key UUID that does not exist"

# --- Freshness is checked before the API key is looked up ---
# Both orderings answer 401, so the status proves nothing on its own. The *message* does: paired
# with an unknown key, only the freshness-first ordering can name the window — the other has
# already failed the key lookup and answers "Invalid API Key".
STALE_TS=$(( $(date +%s) - 3600 ))
RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
    -H "X-API-Key: a-key-that-was-never-issued" \
    -H "X-Timestamp: $STALE_TS" -H "X-Signature-256: sha256=00" \
    "$BASE_URL/api/hooks")
RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
check "401" "a stale timestamp on an unknown key is rejected"
check_true '.error | contains("window")' "the window rejected it, not the key lookup"
check_true '.error | contains("Invalid API Key") | not' "the key lookup was never reached"

for BAD_TS in "not-a-number" "1700000000.5"; do
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X GET \
        -H "X-API-Key: a-key-that-was-never-issued" \
        -H "X-Timestamp: $BAD_TS" -H "X-Signature-256: sha256=00" \
        "$BASE_URL/api/hooks")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "401" "a malformed X-Timestamp ('$BAD_TS') is rejected before the lookup"
    check_true '.error | contains("Invalid API Key") | not' \
        "('$BAD_TS') never reached the key lookup"
done

# The hoist is scoped to the shape that owns a window — `X-Timestamp` *and* `X-Signature-256`.
# An unsigned bearer request carries a stray timestamp through untouched, exactly as before.
api_call GET "/api/auth/me" "$MASTER_KEY" "" "" "X-Timestamp: 1"
check "200" "an unsigned request's stray timestamp is still ignored"

# ── 33. WebUI mandates full-HMAC (CANONICAL_V1) signing ─────────────────────

log_section "33. Revoke authority: can_manage is the whole requirement"

# The revoke rules had no HTTP-level coverage at all — they were asserted only in the integration
# suite, against the router in-process. These drive the real daemon over the wire, because "who may
# revoke" is a property of the deployed service, and the two revocation routes (`DELETE`, and `POST`
# with a reduced set) have to agree when a real client picks either one.
#
# The actor throughout is a **parent manager**: `can_manage_keys` *and* a `can_manage` row on the
# hook — both halves of R2, which is the only non-master shape entitled to administer its grants.
# What R6 removes on top of that bar is everything above it: no per-verb proportionality, and
# self-revocation permitted.
REV_SCRIPT=$(make_hook_script "revoke_rules.sh" 'echo "revoke ran"')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$REV_SCRIPT" '{name:"revoke_rules_hook",script_path:$p}')"
check "200" "create a hook for the revoke-authority checks"
REV_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

create_scoped_key "Revoke Parent Manager" ',"can_manage_keys":true'
REVMGR_KEY="$CREATED_KEY"; REVMGR_ID="$CREATED_ID"
# Created by the parent manager, so §4 makes it visible to the actor administering it.
create_key_as "$REVMGR_KEY" "Revoke Target"
REVTGT_KEY="$CREATED_KEY"; REVTGT_ID="$CREATED_ID"
# Also a parent — it must clear the standing gate so its refusal comes from the *per-hook* half of
# R2 and names the missing access, rather than from the coarse pre-check.
create_scoped_key "Revoke Bystander" ',"can_manage_keys":true'
REVBYS_KEY="$CREATED_KEY"; REVBYS_ID="$CREATED_ID"

# Manage WITHOUT execute: the caller can administer the hook's grants but cannot run it. This is the
# combination the old, stricter rule refused to let revoke `can_execute`.
api_call POST "/api/keys/$REVMGR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:true}')"
check "200" "the parent manager holds manage-without-execute"
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVMGR_KEY" '{"parameters":{}}'
check "403" "the parent manager genuinely cannot execute the hook itself"

# The target holds the verb the caller lacks.
api_call POST "/api/keys/$REVTGT_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "the target holds can_execute"
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVTGT_KEY" '{"parameters":{}}'
check "200" "the target can run the hook before anything is revoked"

# ── Route A: DELETE ──
api_call DELETE "/api/keys/$REVTGT_ID/permissions/$REV_HOOK_ID" "$REVMGR_KEY"
check "204" "R6: a manager may DELETE a grant conferring a verb it does not hold"

# The revocation is real over the wire, not merely accepted: the target loses the capability.
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVTGT_KEY" '{"parameters":{}}'
check "404" "the revoked key is refused execution afterwards"

# ...and the revoker gained nothing by it. De-escalating someone else never escalates you.
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVMGR_KEY" '{"parameters":{}}'
check "403" "revoking another key's execute grant does not confer it on the revoker"

# ── Route B: POST with a reduced permission set ──
api_call POST "/api/keys/$REVTGT_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "master restores the target's execute grant"
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVTGT_KEY" '{"parameters":{}}'
check "200" "the restored grant works again"

api_call POST "/api/keys/$REVTGT_ID/permissions" "$REVMGR_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "200" "the same holder may zero the grant through POST"
api_call POST "/api/hooks/$REV_HOOK_ID/execute" "$REVTGT_KEY" '{"parameters":{}}'
check "403" "the POST route removes the capability just as DELETE does"

# Both routes were permitted for the identical actor/target/hook: no asymmetry, which is the whole
# point — a rule enforced on only one of two spellings is routed around rather than obeyed.

# ── Callers without can_manage are refused ──
# The bystander manages a hook of its own, so it has standing to call the endpoint; what it lacks is
# a row on *this* hook.
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$REV_SCRIPT" '{name:"bystanders_hook",script_path:$p}')"
check "200" "create a hook the bystander manages"
REVBYS_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call POST "/api/keys/$REVBYS_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REVBYS_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "the bystander manages its own hook"

api_call POST "/api/keys/$REVMGR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:true}')"
check "200" "re-assert the parent manager's grant for the refusal checks"

api_call DELETE "/api/keys/$REVMGR_ID/permissions/$REV_HOOK_ID" "$REVBYS_KEY"
check "404" "a caller without can_manage on the hook cannot revoke via DELETE"
check_true '.error | contains("manage access") | not' \
    "§4: the refusal must not confirm the hook exists"

api_call POST "/api/keys/$REVMGR_ID/permissions" "$REVBYS_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:false}')"
check "404" "and cannot zero it via POST either — both routes refuse alike"

# The refusals were real: the local manager still holds its grant.
api_call GET "/api/auth/me" "$REVMGR_KEY"
check "200" "the parent manager's session still works"
check_true '[.hook_permissions[] | select(.can_manage)] | length >= 1' \
    "the blocked revocations never landed"

# ── Self-revocation (LAST: it drops the actor's own authority) ──
# Ordered at the end of this section deliberately. Everything above depends on the parent manager
# still holding `can_manage`; self-reduction invalidates that, so it runs once nothing follows it.
api_call DELETE "/api/keys/$REVMGR_ID/permissions/$REV_HOOK_ID" "$REVMGR_KEY"
check "204" "a manager may revoke its own grant — de-escalation needs no second party"

# It really gave up the authority: it can no longer administer the hook it just released.
api_call POST "/api/keys/$REVTGT_ID/permissions" "$REVMGR_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "403" "after self-revoking it can no longer administer that hook"

# The hook is now ungoverned — no permission row references it from anyone. A master must still see
# and administer it, or self-revocation would be a way to hide automation from its operator.
api_call GET "/api/hooks/$REV_HOOK_ID" "$MASTER_KEY"
check "200" "an ungoverned hook is still visible to a master"
api_call POST "/api/keys/$REVTGT_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$REV_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "and a master can put it back under governance"

log_section "33b. INITIAL_MASTER_KEY must be 64 hex characters, or the daemon refuses to start"

# The bootstrap override names the single most privileged credential in the system, so a value that
# is not the shape this service issues is a misconfiguration worth refusing rather than accepting.
# `generate_random_key` mints 32 random bytes hex-encoded, so 64 hex characters *is* the native
# shape; anything else is a human-chosen secret wearing the same variable name.
#
# Asserted against the real binary, like §34: "refuses to start" is a property of the process, not of
# a function, and a unit test cannot tell whether `main` actually honours the validator.
#
# Absence is deliberately **not** tested as fatal, because it is not: an unset INITIAL_MASTER_KEY is
# the documented zero-config path and makes the daemon generate a random key. Every other section of
# this suite exercises that path indirectly.
IMK_DB="$WORK_DIR/imk.db"
IMK_LOG="$WORK_DIR/imk_server.log"
IMK_PORT=$((SERVER_PORT + 6))
while port_in_use "$IMK_PORT"; do IMK_PORT=$((IMK_PORT + 1)); done

# Three shapes, three different defects: too short, right width but not hex, and off-by-one width (63 chars).
for bad_key in "deadbeef" "zzzz0000000000000000000000000000000000000000000000000000000000zz" "000000000000000000000000000000000000000000000000000000000000000"; do
    rm -f "$IMK_DB"
    DATABASE_URL="sqlite://$IMK_DB?mode=rwc" RUST_LOG=info \
        BIND_HOST="$BIND_HOST" PORT="$IMK_PORT" INITIAL_MASTER_KEY="$bad_key" \
        timeout 30 "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$IMK_LOG" 2>&1
    IMK_CODE=$?
    check_local "$IMK_CODE" "1" "INITIAL_MASTER_KEY='${bad_key:0:12}' (${#bad_key} chars) aborts startup"

    # It aborts before the database is touched, so a refused boot leaves nothing behind — no
    # migrations, and no master key minted for a daemon that never came up.
    if [ -f "$IMK_DB" ]; then
        check_local "created" "clean" "the refused boot created no database"
    else
        check_local "clean" "clean" "the refused boot created no database"
    fi
done

# The message names the remedy, because the operator cannot see the value in the log.
if grep -qF "openssl rand -hex 32" "$IMK_LOG"; then
    check_local "stated" "stated" "the abort tells the operator how to generate a valid key"
else
    check_local "missing" "stated" "the abort tells the operator how to generate a valid key"
fi

log_section "34. TRUSTED_PROXIES syntax is fatal, unresolvable names are not"

# The two failures look alike in a config file and are not alike at all — *typo versus timing*.
#
# A syntax error can only be fixed by a human editing configuration, and serving through it means
# the operator believes a proxy is trusted while it is not: every request arriving via that proxy is
# then authorized against the proxy's address instead of the client's, so `bound_ips` quietly stops
# meaning what it says. That is a security boundary configured one way and enforced another, and the
# daemon refuses to start.
#
# An unresolvable hostname is the opposite: `traefik` is well-formed, it just names a container that
# has not finished starting. It is already fail-closed, it corrects itself, and aborting would turn
# an ordinary startup race into a crash loop. The daemon serves.
#
# Asserted against the real binary rather than the parser, because "refuses to start" is a property
# of the process, not of a function — a unit test cannot tell whether `main` actually honours it.
ABORT_DB="$WORK_DIR/abort.db"
ABORT_LOG="$WORK_DIR/abort_server.log"
ABORT_PORT=$((SERVER_PORT + 2))
while port_in_use "$ABORT_PORT"; do ABORT_PORT=$((ABORT_PORT + 1)); done

DATABASE_URL="sqlite://$ABORT_DB?mode=rwc" RUST_LOG=info \
    BIND_HOST="$BIND_HOST" PORT="$ABORT_PORT" TRUSTED_PROXIES="10.0.0.0/8x, 127.0.0.1" \
    timeout 30 "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$ABORT_LOG" 2>&1
ABORT_CODE=$?

check_local "$ABORT_CODE" "1" "a malformed TRUSTED_PROXIES entry aborts startup"

# The message is the operator's whole diagnostic, so its wording is pinned — including the offending
# entry, which is what makes a multi-entry list actionable.
if grep -qF "FATAL: TRUSTED_PROXIES entry '10.0.0.0/8x' is not a valid IP address, CIDR range, or hostname" "$ABORT_LOG"; then
    check_local "stated" "stated" "the abort names the offending entry and the expected spellings"
else
    check_local "missing" "stated" "the abort names the offending entry and the expected spellings"
fi
if grep -qF "Refusing to start with an ambiguous trust boundary." "$ABORT_LOG"; then
    check_local "stated" "stated" "the abort says why an ambiguous trust boundary is refused"
else
    check_local "missing" "stated" "the abort says why an ambiguous trust boundary is refused"
fi

# It aborts *before* touching the database, so a refused boot leaves nothing behind — no migrations
# applied, and no bootstrap master key minted and printed for a daemon that never came up.
if [ ! -f "$ABORT_DB" ]; then
    check_local "clean" "clean" "the refused boot created no database"
else
    check_local "dirty" "clean" "the refused boot created no database"
fi

# The valid entry alongside the bad one is not silently kept: one bad entry condemns the list,
# because a partially-applied trust boundary is precisely the ambiguity being refused.
if grep -qF "Forwarding headers are honoured only from" "$ABORT_LOG"; then
    check_local "applied" "refused" "a partial trust boundary is never applied"
else
    check_local "refused" "refused" "a partial trust boundary is never applied"
fi

# The other half of the split: a well-formed name that does not resolve must NOT abort. The main
# instance is already running with TRUSTED_PROXIES="$BIND_HOST,localhost"; this covers the case the
# grace period exists for.
UNRESOLVED_DB="$WORK_DIR/unresolved.db"
UNRESOLVED_LOG="$WORK_DIR/unresolved_server.log"
UNRESOLVED_PORT=$((ABORT_PORT + 1))
while port_in_use "$UNRESOLVED_PORT"; do UNRESOLVED_PORT=$((UNRESOLVED_PORT + 1)); done

DATABASE_URL="sqlite://$UNRESOLVED_DB?mode=rwc" RUST_LOG=info \
    INITIAL_MASTER_KEY="c0ffee0000000000000000000000000000000000000000000000000000c0ffee" \
    BIND_HOST="$BIND_HOST" PORT="$UNRESOLVED_PORT" \
    TRUSTED_PROXIES="no-such-proxy.invalid, 127.0.0.1" \
    "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$UNRESOLVED_LOG" 2>&1 &
UNRESOLVED_PID=$!

UNRESOLVED_READY=0
for _ in $(seq 1 60); do
    if ! kill -0 "$UNRESOLVED_PID" 2>/dev/null; then break; fi
    SC=$(curl -s -o /dev/null -w "%{http_code}" "http://$BIND_HOST:$UNRESOLVED_PORT/api/hooks" 2>/dev/null)
    case "$SC" in 200|401|404) UNRESOLVED_READY=1; break ;; esac
    sleep 0.5
done

check_local "$UNRESOLVED_READY" "1" "an unresolvable but well-formed hostname still serves traffic"

if [ "$UNRESOLVED_READY" = "1" ]; then
    # And it is fail-closed while unresolved: the name contributes nothing, so a forwarding header
    # from an untrusted peer is still ignored. Trust is withheld, not widened, by a DNS failure.
    if grep -qF "could not be resolved at startup" "$UNRESOLVED_LOG"; then
        check_local "reported" "reported" "the unresolved name is reported rather than fatal"
    else
        check_local "silent" "reported" "the unresolved name is reported rather than fatal"
    fi
fi

kill "$UNRESOLVED_PID" 2>/dev/null || true
wait "$UNRESOLVED_PID" 2>/dev/null || true

log_section "35. WebUI full-HMAC enforcement"

# Source invariants again, for the same reason section 26 uses them: there is no JS runtime and no
# headless browser here (`AGENT.MD` forbids frontend dependencies), so the dashboard's signing
# posture cannot be observed by driving it. What can be pinned is that the code has no other path.
SPA_JS="$PROJECT_ROOT/static/app.js"
SPA_HTML="$PROJECT_ROOT/static/index.html"

# One signing implementation, and it is Web Crypto.
if grep -qF 'crypto.subtle.sign(' "$SPA_JS"; then
    check_local "subtle" "subtle" "the SPA signs with crypto.subtle"
else
    check_local "missing" "subtle" "the SPA signs with crypto.subtle"
fi

# Each pattern below marks a *client-side* behaviour that was removed. Deliberately precise rather
# than a bare grep for "BODY_ONLY" or "hmacMode": both strings legitimately survive in the API-keys
# table badge and the key-provisioning dropdowns, which describe the mode of *other* keys — the ones
# an operator issues to webhook senders. What must not come back is this client choosing a signing
# mode for its own traffic, or skipping the signature altogether.
# The patterns are anchored with \b so they cannot collide with the surviving display code:
# `this.hmacModeBadge(...)` renders another key's mode in the API-keys table and must keep working.
#   this.hmacMode\b        — the signer's own mode state, which drove the removed BODY_ONLY branch
#   signatureHeaders       — the "sign if possible, otherwise don't" plumbing in apiFetch
#   X-Hub-Signature-256    — the GitHub-style header a browser must never send
#
# `PureCrypto` is deliberately NOT in this list. It was removed once and restored on purpose: it is
# the pure-JS HMAC used where `crypto.subtle` does not exist, which is every plain-HTTP LAN origin.
# Its presence is asserted positively below. What matters is that it is a *fallback* — the signature
# stays mandatory either way — not that it is absent.
for FORBIDDEN in 'this\.hmacMode\b' 'signatureHeaders' 'X-Hub-Signature-256'; do
    if grep -qE "$FORBIDDEN" "$SPA_JS"; then
        err "static/app.js still references '$FORBIDDEN'"
        check_local "found" "absent" "the SPA has no '$FORBIDDEN' path"
    else
        check_local "absent" "absent" "the SPA has no '$FORBIDDEN' path"
    fi
done

# ── The pure-JS fallback ─────────────────────────────────────────────────────
#
# `crypto.subtle` exists only in a secure context, so a dashboard reached over plain HTTP at a LAN
# address — the normal homelab deployment — cannot use Web Crypto at all. The fallback is what keeps
# the mandatory signature achievable there. These checks pin that it exists, that it is genuinely a
# *fallback* rather than the primary, and that it validates itself before signing anything.
if grep -qF 'const PureCrypto' "$SPA_JS"; then
    check_local "present" "present" "the SPA carries the pure-JS HMAC fallback"
else
    check_local "missing" "present" "the SPA carries the pure-JS HMAC fallback"
fi

# Web Crypto must still win where it exists: it is constant-time, the fallback is not.
if grep -qF 'SigningBackend.usesWebCrypto' "$SPA_JS"; then
    check_local "preferred" "preferred" "Web Crypto is preferred over the fallback"
else
    check_local "unconditional" "preferred" "Web Crypto is preferred over the fallback"
fi

# The fallback gates itself on a published vector before it is trusted with a real credential. This
# is the RFC 4231 case 2 digest; if the implementation is ever broken, the login screen refuses
# rather than the browser emitting signatures the server silently rejects.
if grep -qF '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843' "$SPA_JS"; then
    check_local "vector" "vector" "the fallback self-tests against the RFC 4231 vector"
else
    check_local "missing" "vector" "the fallback self-tests against the RFC 4231 vector"
fi
if grep -qF 'PureCrypto.selfTest()' "$SPA_JS"; then
    check_local "gated" "gated" "the fallback is only used after its self-test passes"
else
    check_local "ungated" "gated" "the fallback is only used after its self-test passes"
fi

# Both signing paths render the digest through one hex encoder, so the branch decides only how the
# MAC is computed and never how it is spelled. Two encoders is how the two paths drift apart — one
# uppercase, one padded differently — while both remain "correct" in isolation.
#
# Matched with the opening paren so the prose reference in the doc comment above the function is not
# counted as a call site.
if [ "$(grep -cF 'PureCrypto.toHex(' "$SPA_JS")" -eq 2 ]; then
    check_local "shared" "shared" "both signing paths call the same hex encoder"
else
    check_local "split" "shared" "both signing paths call the same hex encoder"
fi

# ...and there is only one hex encoder to call: the byte-to-hex idiom appears exactly once, inside
# `PureCrypto.toHex` itself. A second inline copy is how a "small cleanup" reintroduces the split.
if [ "$(grep -cF "toString(16).padStart(2, '0')" "$SPA_JS")" -eq 1 ]; then
    check_local "single" "single" "the SPA defines exactly one hex encoder"
else
    check_local "duplicated" "single" "the SPA defines exactly one hex encoder"
fi

# The fallback must not have reintroduced an unsigned path: signing stays mandatory, and the login
# screen still refuses when *neither* implementation is usable.
if grep -qF 'SigningBackend.available' "$SPA_JS"; then
    check_local "gated" "gated" "login still refuses when no signing backend is usable"
else
    check_local "ungated" "gated" "login still refuses when no signing backend is usable"
fi

# The signer takes a secret and nothing else — a second constructor argument was the mode.
if grep -qE 'new RequestSigner\([^)]*,' "$SPA_JS"; then
    check_local "mode arg" "secret only" "RequestSigner takes only a signing secret"
else
    check_local "secret only" "secret only" "RequestSigner takes only a signing secret"
fi

# The API key header must be unconditional — the old form was `...(this.apiKey ? {...} : {})`.
if grep -qE "\.\.\.\(this\.apiKey \?" "$SPA_JS"; then
    check_local "conditional" "unconditional" "the SPA always sends X-API-Key"
else
    check_local "unconditional" "unconditional" "the SPA always sends X-API-Key"
fi

# All three CANONICAL_V1 headers are produced.
for HEADER in "X-API-Key" "X-Timestamp" "X-Signature-256"; do
    if grep -qF "'$HEADER'" "$SPA_JS"; then
        check_local "present" "present" "the SPA sends $HEADER"
    else
        check_local "missing" "present" "the SPA sends $HEADER"
    fi
done

# The canonical string is METHOD \n PATH_AND_QUERY \n TIMESTAMP \n BODY, matching signature_base().
if grep -qF '${method.toUpperCase()}\n${pathAndQuery}\n${timestamp}\n${body ?? '"''"'}' "$SPA_JS"; then
    check_local "canonical" "canonical" "the SPA builds the CANONICAL_V1 string in field order"
else
    check_local "wrong" "canonical" "the SPA builds the CANONICAL_V1 string in field order"
fi

# The login form demands both halves; an optional secret is what made unsigned sessions possible.
if grep -qE 'id="login-signing-secret"[^>]*required' "$SPA_HTML"; then
    check_local "required" "required" "the login form requires a signing secret"
else
    check_local "optional" "required" "the login form requires a signing secret"
fi
if grep -qiF "Signing Secret (optional)" "$SPA_HTML"; then
    check_local "optional" "mandatory" "the login form no longer advertises an optional secret"
else
    check_local "mandatory" "mandatory" "the login form no longer advertises an optional secret"
fi

# Static assets still serve. The dashboard is the only unauthenticated surface, by design.
RESP_CODE=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" "$BASE_URL/")
check "200" "the dashboard is served"
if grep -qF 'login-signing-secret' "$RESP_BODY_FILE"; then
    check_local "served" "served" "the served HTML carries the mandatory-secret login form"
else
    check_local "stale" "served" "the served HTML carries the mandatory-secret login form"
fi
RESP_CODE=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" "$BASE_URL/app.js")
check "200" "the SPA script is served"
if grep -qF 'crypto.subtle.sign(' "$RESP_BODY_FILE"; then
    check_local "served" "served" "the served script is the signing build"
else
    check_local "stale" "served" "the served script is the signing build"
fi

# End to end: the exact request shape app.js now emits — signed GET on a path the dashboard loads
# first — is accepted by the real server. This is what makes the source invariants above mean
# something rather than merely describing the file to itself.
if [ "$HAVE_OPENSSL" -eq 1 ]; then
    SIGN_AUTH="X-API-Key: $SIGNING_MASTER_KEY"; SIGN_SECRET="$MASTER_SIGNING_SECRET"

    signed_call GET "/api/auth/me" ""
    check "200" "the dashboard's first request authenticates when signed CANONICAL_V1"
    check_true '.hmac_mode != null' "the profile still reports the key's own mode to the UI"

    # ...and the same request unsigned is refused the moment signing is mandatory, which is the
    # posture the WebUI now always presents. (Under the default posture an unsigned bearer request
    # is still accepted — that is the per-key flexibility the backend keeps for webhook senders;
    # what changed is that the browser never takes it.)
    api_call GET "/api/auth/me" "$SIGNING_MASTER_KEY"
    check "200" "the backend still accepts unsigned bearer traffic from non-browser callers"
fi

# ── 36. RBAC_MODEL.md §5: master key guarantees ─────────────────────────────

log_section "36. Master key integrity (RBAC_MODEL.md §5)"

# Everything here runs against the real binary and the real bootstrap master, because §5 is about
# the one credential the integration suite has to fabricate. The unit and integration tests seed a
# master row directly; only this section exercises the master the daemon actually minted.

# ── §5: no second master, from any caller ──────────────────────────────────
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"peer master","is_master":true}'
check "422" "§5 not even the master may mint a second master"
check_true '.error | contains("is_master")' "the refusal names the offending field"
check_true '.plaintext_key == null' "no credential is minted by the refused request"

api_call PUT "/api/keys/$ORDINARY_ID" "$MASTER_KEY" '{"is_master":true}'
check "422" "§5 promotion through the update route is refused too"
check_true '.error | contains("is_master")' "the update refusal names the offending field"

api_call GET "/api/keys" "$MASTER_KEY"
check "200" "list keys to count master rows"
check_local "$(echo "$RESP_BODY" | jq -r '[.[] | select(.is_master == true)] | length')" "1" \
    "§5 exactly one master key exists after every attempt above"

# ── §5: the master is immutable except for its own bound_ips ───────────────
# `bound_ips` itself is exercised in §15, which narrows and restores the real binding. Here the
# point is the complement: every *other* field is refused, one at a time so that a passing check
# cannot be an artifact of some other field in the same body being caught first.
for FIELD_BODY in \
    '{"name":"renamed master"}' \
    '{"max_concurrent_jobs":999}' \
    '{"can_manage_keys":false}' \
    '{"can_manage_hooks":false}'
do
    api_call PUT "/api/keys/$BOOTSTRAP_ID" "$MASTER_KEY" "$FIELD_BODY"
    check "403" "§5 the master rejects $FIELD_BODY"
done
# `hmac_mode` is refused earlier and differently now (Task 4.1): `UpdateApiKeyPayload` no longer
# carries the field, so `deny_unknown_fields` refuses it with Axum's own 422 before the
# master-immutability guard ever runs — for every caller, master included.
api_call PUT "/api/keys/$BOOTSTRAP_ID" "$MASTER_KEY" '{"hmac_mode":"BODY_ONLY"}'
check "422" "§5 hmac_mode is refused by the extractor, not the master guard"

# ── §5: the master cannot be rotated or deleted, by anyone ─────────────────
# §30 already proves a non-master is refused. What is new is that the master itself is refused:
# with exactly one master row, "only a master may administer a master" had collapsed into "the
# master may administer itself", and rotation returns the new plaintext secret in its response.
api_call POST "/api/keys/$BOOTSTRAP_ID/rotate" "$MASTER_KEY"
check "403" "§5 even the master may not rotate itself"
check_true '.plaintext_key == null' "no secret leaks in the rotation refusal"

api_call DELETE "/api/keys/$BOOTSTRAP_ID" "$MASTER_KEY"
check "403" "§5 even the master may not delete itself"

# The credential is untouched by every refusal above — nothing partially applied.
api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "§5 the master credential still authenticates"
check_jq ".is_master" "true" "§5 it is still master"
check_jq ".name" "System Master" "§5 its name was never rewritten"
check_jq ".max_concurrent_jobs" "10" "§5 its concurrency budget was never rewritten"
check_jq ".hmac_mode" "CANONICAL_V1" "§5 it was never downgraded to BODY_ONLY"

# ── 37. RBAC_MODEL.md §3/R3: ownership, lifecycle authority, lineage ────────

log_section "37. Ownership and lifecycle authority (RBAC_MODEL.md §3, R3)"

OWN_SCRIPT=$(make_hook_script "ownership.sh" 'echo "owned"')

# A key that may create hooks, so it *owns* what it creates rather than being handed one. Both are
# Parents: R2 gates lifecycle too ("lifecycle where §3 permits it"), so it sits in front of §3. A
# Daughter here would be refused by R2 before ownership was ever consulted, and every check in this
# section would silently become a restatement of R2 instead of a test of §3.
create_scoped_key "Hook Owner" ',"can_manage_hooks":true,"can_manage_keys":true'
OWNER_KEY="$CREATED_KEY"; OWNER_ID="$CREATED_ID"
create_scoped_key "Hook Operator" ',"can_manage_keys":true'
OPERATOR_KEY="$CREATED_KEY"; OPERATOR_ID="$CREATED_ID"

api_call POST "/api/hooks" "$OWNER_KEY" \
    "$(jq -nc --arg p "$OWN_SCRIPT" '{name:"owned_hook",script_path:$p}')"
check "200" "the owner creates a hook"
OWNED_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".owner_key_id" "$OWNER_ID" "§3 the creator is recorded as the owner"
check_jq ".is_owner" "true" "§3 and sees itself as the owner"

# The operator gets *both* verbs — this is not a case of insufficient operational rights.
api_call POST "/api/keys/$OPERATOR_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$OWNED_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "the operator is granted both verbs on the hook"
api_call GET "/api/hooks/$OWNED_HOOK_ID" "$OPERATOR_KEY"
check "200" "the operator can read the hook"
check_jq ".can_manage" "true" "§3 it genuinely holds can_manage"
check_jq ".is_owner" "false" "§3 and is genuinely not the owner"

# manage still means manage: content edits work.
api_call PUT "/api/hooks/$OWNED_HOOK_ID" "$OPERATOR_KEY" '{"description":"operated"}'
check "200" "§3 a manage holder may still edit the hook's content"

# ...but lifecycle actions are the owner's.
api_call DELETE "/api/hooks/$OWNED_HOOK_ID" "$OPERATOR_KEY"
check "403" "§3 managing a hook does not confer authority to delete it"
check_true '.error | contains("owner")' "the refusal explains why"
api_call PUT "/api/hooks/$OWNED_HOOK_ID" "$OPERATOR_KEY" '{"name":"renamed_by_operator"}'
check "403" "§3 renaming is a lifecycle action, not an edit"

# Ownership is not delegable by its holder — only master reassigns it (§3).
api_call PUT "/api/hooks/$OWNED_HOOK_ID" "$OWNER_KEY" \
    "$(jq -nc --arg o "$OPERATOR_ID" '{owner_key_id:$o}')"
check "403" "§3 an owner cannot hand ownership on"
api_call PUT "/api/hooks/$OWNED_HOOK_ID" "$MASTER_KEY" \
    '{"owner_key_id":"00000000-0000-0000-0000-000000000000"}'
check "400" "§3 reassignment to a key that does not exist is refused"

api_call PUT "/api/hooks/$OWNED_HOOK_ID" "$MASTER_KEY" \
    "$(jq -nc --arg o "$OPERATOR_ID" '{owner_key_id:$o}')"
check "200" "§3 master reassigns ownership"
check_jq ".owner_key_id" "$OPERATOR_ID" "the column moved"

# Authority moved with it, in both directions.
api_call DELETE "/api/hooks/$OWNED_HOOK_ID" "$OWNER_KEY"
check "403" "§3 the former owner lost lifecycle authority"
api_call DELETE "/api/hooks/$OWNED_HOOK_ID" "$OPERATOR_KEY"
check "204" "§3 and the new owner gained it"

# ── R3: lineage confers no authority ───────────────────────────────────────
# Two keys identical in every respect but parentage. Every authority-bearing route must answer the
# same for both, or `parent_key_id` has become a privilege rather than a record.
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Daughter Of Master"}'
check "200" "master creates a daughter"
DAUGHTER_A_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call POST "/api/keys" "$KEYMGR_KEY" '{"name":"Daughter Of Parent"}'
check "200" "an ordinary parent creates a daughter"
DAUGHTER_B_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

for R3_PROBE in "GET:/api/hooks" "GET:/api/audit-logs" "GET:/api/settings" "GET:/api/executions"; do
    R3_METHOD="${R3_PROBE%%:*}"; R3_PATH="${R3_PROBE#*:}"
    api_call "$R3_METHOD" "$R3_PATH" "$DAUGHTER_A_KEY"
    R3_STATUS_A="$RESP_STATUS"
    api_call "$R3_METHOD" "$R3_PATH" "$DAUGHTER_B_KEY"
    check_local "$RESP_STATUS" "$R3_STATUS_A" \
        "R3 $R3_METHOD $R3_PATH answers alike regardless of parentage"
done

# ── 38. RBAC_MODEL.md §4: visibility scopes and oracle discipline ───────────

log_section "38. Visibility scopes and oracle discipline (RBAC_MODEL.md §4)"

VIS_SCRIPT=$(make_hook_script "visibility.sh" 'echo "visible ran"')

# Two unrelated parents meeting only through one shared hook.
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$VIS_SCRIPT" '{name:"shared_visibility_hook",script_path:$p}')"
check "200" "create the shared hook"
VIS_SHARED_ID=$(echo "$RESP_BODY" | jq -r '.id')

create_scoped_key "Visibility Parent A" ',"can_manage_keys":true'
VISA_KEY="$CREATED_KEY"; VISA_ID="$CREATED_ID"
create_scoped_key "Visibility Parent B" ',"can_manage_keys":true,"can_manage_hooks":true'
VISB_KEY="$CREATED_KEY"; VISB_ID="$CREATED_ID"

api_call POST "/api/keys/$VISA_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$VIS_SHARED_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "parent A manages the shared hook"
api_call POST "/api/keys/$VISB_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$VIS_SHARED_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "parent B merely uses it"

# B also has a hook of its own, and a daughter — neither of which A may learn about.
api_call POST "/api/hooks" "$VISB_KEY" \
    "$(jq -nc --arg p "$VIS_SCRIPT" '{name:"parent_b_private_hook",script_path:$p}')"
check "200" "parent B creates a hook of its own"
create_key_as "$VISB_KEY" "Parent B Daughter"
VISB_DAUGHTER_ID="$CREATED_ID"

create_key_as "$VISA_KEY" "Parent A Daughter"
VISA_DAUGHTER_ID="$CREATED_ID"

# ── Scope 1 and 2: what parent A's key listing contains ────────────────────
api_call GET "/api/keys" "$VISA_KEY"
check "200" "parent A lists keys"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISA_DAUGHTER_ID" '[.[] | select(.id == $i)] | length')" "1" \
    "§4 scope 1: its own daughter is listed"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISA_DAUGHTER_ID" '[.[] | select(.id == $i) | select(.bound_ips != null)] | length')" "1" \
    "§4 scope 1: in full detail, bound_ips included"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISB_ID" '[.[] | select(.id == $i)] | length')" "1" \
    "§4 scope 2: the other parent is listed, via the shared hook"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISB_ID" '[.[] | select(.id == $i) | select(.partial == true)] | length')" "1" \
    "§4 scope 2: and marked as abridged"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISB_ID" '[.[] | select(.id == $i) | select(.bound_ips != null or .can_manage_keys != null or .prefix != null)] | length')" "0" \
    "§4 scope 2: no bound_ips, no global flags, no prefix"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISB_ID" '[.[] | select(.id == $i) | .hook_permissions[].hook_name] | unique | join(",")')" "shared_visibility_hook" \
    "§4 scope 2: rights on the shared hook alone, not its other memberships"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VISB_DAUGHTER_ID" '[.[] | select(.id == $i)] | length')" "0" \
    "§4: the other parent's daughter is not listed at all"
# The master *does* appear — it created the shared hook, so it holds a permission row on it and is
# a genuine shared-resource peer. What matters is that it appears abridged like any other: §4's
# minimal form has no carve-out that would let the root credential's configuration leak.
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$BOOTSTRAP_ID" '[.[] | select(.id == $i) | select(.partial == true)] | length')" "1" \
    "§4: even the master is abridged when met through a shared hook"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$BOOTSTRAP_ID" '[.[] | select(.id == $i) | select(.is_master != null or .bound_ips != null)] | length')" "0" \
    "§4: and discloses neither its master flag nor its bound_ips"

# ── Oracle discipline: invisible reads exactly like nonexistent ────────────
# The other parent's daughter exists; the UUID below never did. Both must answer identically —
# same status *and* same body — or the endpoint is a key-enumeration oracle.
api_call PUT "/api/keys/$VISB_DAUGHTER_ID" "$VISA_KEY" '{"name":"probed"}'
ORACLE_REAL_STATUS="$RESP_STATUS"; ORACLE_REAL_BODY="$RESP_BODY"
api_call PUT "/api/keys/11111111-2222-3333-4444-555555555555" "$VISA_KEY" '{"name":"probed"}'
check_local "$ORACLE_REAL_STATUS" "404" "§4 an invisible key reads as nonexistent"
check_local "$ORACLE_REAL_STATUS" "$RESP_STATUS" "§4 identical status to an id never issued"
check_local "$ORACLE_REAL_BODY" "$RESP_BODY" "§4 and an identical body"

# Same for hooks, by UUID and by name — names are guessable in a way UUIDs are not.
api_call GET "/api/hooks/parent_b_private_hook" "$VISA_KEY"
ORACLE_HOOK_STATUS="$RESP_STATUS"; ORACLE_HOOK_BODY="$RESP_BODY"
api_call GET "/api/hooks/a_hook_that_never_existed" "$VISA_KEY"
check_local "$ORACLE_HOOK_STATUS" "404" "§4 an invisible hook reads as nonexistent"
check_local "$ORACLE_HOOK_STATUS" "$RESP_STATUS" "§4 identical status for a name that never existed"
check_local "$ORACLE_HOOK_BODY" "$RESP_BODY" "§4 and an identical body"

# ── Scope 3: executions belong to the key that requested them ──────────────
api_call POST "/api/hooks/$VIS_SHARED_ID/execute" "$VISB_KEY" '{"parameters":{}}'
check "200" "parent B runs the shared hook"
VIS_EXEC_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/executions" "$VISB_KEY"
check "200" "parent B lists history"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VIS_EXEC_ID" '[.[] | select(.id == $i)] | length')" "1" \
    "§4 scope 3: a key sees its own run"

# A holds `can_manage` on the hook, which is one of the three named exceptions to creator-privacy:
# a key already entitled to rewrite the hook's dispatch configuration and delete its history cannot
# meaningfully be denied *reading* that history. The population that must still see nothing is an
# execute-only holder — asserted in §41, along with the byte-identical 404.
api_call GET "/api/executions" "$VISA_KEY"
check "200" "parent A lists history"
check_local "$(echo "$RESP_BODY" | jq -r --arg i "$VIS_EXEC_ID" '[.[] | select(.id == $i)] | length')" "1" \
    "§4 scope 3: a can_manage holder may read the history it may already delete"
api_call GET "/api/executions/$VIS_EXEC_ID" "$VISA_KEY"
check "200" "§4 scope 3: and may read one by id"

# ── The counterpart control: 401 vs 403 for unauthenticated callers ────────
# Making every refusal a 404 would break this; making every refusal a 403 would break the oracle
# checks above. Both must hold at once.
# `create_scoped_key` already sets `bound_ips`, and the key payloads are `deny_unknown_fields` with
# no duplicate-key tolerance, so the range is narrowed by a follow-up update instead.
create_scoped_key "Bound Elsewhere"
BOUND_ELSEWHERE_KEY="$CREATED_KEY"
api_call PUT "/api/keys/$CREATED_ID" "$MASTER_KEY" '{"bound_ips":"10.99.99.0/24"}'
check "200" "narrow that key to a range the test client is not in"

api_call GET "/api/hooks"
check "401" "§4 counterpart: no credential is 401"
api_call GET "/api/hooks" "a-key-that-was-never-issued"
check "401" "§4 counterpart: an unknown credential is 401, never 403"
api_call GET "/api/hooks" "$BOUND_ELSEWHERE_KEY"
check "403" "§4 counterpart: a real key from outside its bound_ips is 403"
# The asymmetry is the control: `403` is reachable only by someone already holding the secret, so
# it cannot be used to confirm that a guessed key string exists.

# ── 39. RBAC_MODEL.md §6: cascade deletion and pre-flight inventory ─────────

log_section "39. Cascade deletion and pre-flight inventory (RBAC_MODEL.md §6)"

CAS_SCRIPT=$(make_hook_script "cascade.sh" 'echo "cascade ran"')

# A three-level subtree: parent → daughter → granddaughter. Two levels is the minimum that
# distinguishes a real subtree walk from "what does this key own" — a one-level test passes against
# a walk that never recurses.
# Each key is created *by its parent*, so `parent_key_id` is real, and its global scopes are then
# granted by master — R4 forbids a non-master handing out `can_manage_keys` or `can_manage_hooks`,
# so a parent cannot mint a scoped daughter in one step. Two requests per level, deliberately.
create_scoped_key "Cascade Parent" ',"can_manage_keys":true,"can_manage_hooks":true'
CAS_PARENT_KEY="$CREATED_KEY"; CAS_PARENT_ID="$CREATED_ID"

create_key_as "$CAS_PARENT_KEY" "Cascade Daughter"
CAS_DAUGHTER_KEY="$CREATED_KEY"; CAS_DAUGHTER_ID="$CREATED_ID"
CAS_DAUGHTER_SIGNING_SECRET="$CREATED_SIGNING_SECRET"
api_call PUT "/api/keys/$CAS_DAUGHTER_ID" "$MASTER_KEY" '{"can_manage_keys":true,"can_manage_hooks":true}'
check "200" "master grants the daughter its scopes"
# Promoted to can_manage_keys above (it held only can_manage_hooks at creation, per R4), so its
# own requests must sign from this point on.
register_manager_key "$CAS_DAUGHTER_KEY" "$CAS_DAUGHTER_SIGNING_SECRET"

create_key_as "$CAS_DAUGHTER_KEY" "Cascade Granddaughter"
CAS_GRAND_KEY="$CREATED_KEY"; CAS_GRAND_ID="$CREATED_ID"
api_call PUT "/api/keys/$CAS_GRAND_ID" "$MASTER_KEY" '{"can_manage_hooks":true}'
check "200" "master grants the granddaughter its scope"

api_call POST "/api/hooks" "$CAS_GRAND_KEY" \
    "$(jq -nc --arg p "$CAS_SCRIPT" '{name:"granddaughters_hook",script_path:$p}')"
check "200" "the granddaughter creates a hook, two levels down"
CAS_DEEP_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call POST "/api/hooks" "$CAS_DAUGHTER_KEY" \
    "$(jq -nc --arg p "$CAS_SCRIPT" '{name:"daughters_hook",script_path:$p}')"
check "200" "the daughter creates one too"
CAS_MID_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# ── The pre-flight inventory ───────────────────────────────────────────────
api_call DELETE "/api/keys/$CAS_PARENT_ID" "$MASTER_KEY"
check "409" "§6 deletion is refused while the subtree owns anything"
check_local "$(echo "$RESP_BODY" | jq -r '.inventory | length')" "2" \
    "§6 both owned hooks are inventoried"
check_local "$(echo "$RESP_BODY" | jq -r --arg h "$CAS_DEEP_HOOK_ID" '[.inventory[] | select(.id == $h) | select(.current_owner == "'"$CAS_GRAND_ID"'")] | length')" "1" \
    "§6 the walk reaches two levels down and names the real owner"
check_local "$(echo "$RESP_BODY" | jq -r '[.inventory[] | select(.type == "hook" and .name != null and .current_owner != null)] | length')" "2" \
    "§6 every entry carries type, id, name and current_owner"
check_local "$(echo "$RESP_BODY" | jq -r '.subtree | length')" "3" \
    "§6 the reported blast radius is the whole subtree"

# Nothing happened — the refusal is a question, not a partial execution.
api_call GET "/api/auth/me" "$CAS_GRAND_KEY"
check "200" "§6 the refusal deleted nothing"

# ── Partial maps are refused ───────────────────────────────────────────────
api_call DELETE "/api/keys/$CAS_PARENT_ID" "$MASTER_KEY" \
    "$(jq -nc --arg h "$CAS_DEEP_HOOK_ID" '{resolutions:{($h):{action:"delete"}}}')"
check "409" "§6 a partial resolution map is refused"
check_local "$(echo "$RESP_BODY" | jq -r '.inventory | length')" "2" \
    "§6 and the full inventory comes back, not just the gap"

# A resolution for something the subtree does not own is a mistake, not a no-op.
api_call DELETE "/api/keys/$CAS_PARENT_ID" "$MASTER_KEY" \
    "$(jq -nc --arg a "$CAS_DEEP_HOOK_ID" --arg b "$CAS_MID_HOOK_ID" --arg c "$ECHO_HOOK_ID" \
        '{resolutions:{($a):{action:"delete"},($b):{action:"delete"},($c):{action:"delete"}}}')"
check "400" "§6 a resolution naming an unowned entity is refused"

# Reassigning into the doomed subtree resolves nothing, and is refused.
api_call DELETE "/api/keys/$CAS_PARENT_ID" "$MASTER_KEY" \
    "$(jq -nc --arg a "$CAS_DEEP_HOOK_ID" --arg b "$CAS_MID_HOOK_ID" --arg d "$CAS_DAUGHTER_ID" \
        '{resolutions:{($a):{action:"reassign",to:$d},($b):{action:"delete"}}}')"
check "400" "§6 reassigning to a key inside the doomed subtree is refused"
check_true '.error | contains("inside the subtree")' "and says why"

# ── The complete map executes ──────────────────────────────────────────────
create_scoped_key "Cascade Successor"
CAS_SUCCESSOR_ID="$CREATED_ID"

api_call DELETE "/api/keys/$CAS_PARENT_ID" "$MASTER_KEY" \
    "$(jq -nc --arg a "$CAS_DEEP_HOOK_ID" --arg b "$CAS_MID_HOOK_ID" --arg s "$CAS_SUCCESSOR_ID" \
        '{resolutions:{($a):{action:"reassign",to:$s},($b):{action:"delete"}}}')"
check "204" "§6 a total resolution map executes the cascade"

# The whole subtree is gone — recursively, not just the key that was named.
api_call GET "/api/auth/me" "$CAS_PARENT_KEY"
check "401" "§6 the parent key is gone"
api_call GET "/api/auth/me" "$CAS_DAUGHTER_KEY"
check "401" "§6 so is the daughter"
api_call GET "/api/auth/me" "$CAS_GRAND_KEY"
check "401" "§6 and the granddaughter, two levels down"

# The reassigned hook survives, owned by the successor. §6: hooks must never disappear as a side
# effect of removing a key.
api_call GET "/api/hooks/$CAS_DEEP_HOOK_ID" "$MASTER_KEY"
check "200" "§6 the reassigned hook survives"
check_jq ".owner_key_id" "$CAS_SUCCESSOR_ID" "§6 and ownership moved to the successor"
check_jq ".is_deleted" "false" "§6 reassignment is not deletion"

# The explicitly-deleted one is in the trash, not destroyed: history and definition both survive.
api_call GET "/api/hooks/$CAS_MID_HOOK_ID?include_deleted=true" "$MASTER_KEY"
check "200" "§6 the explicitly-deleted hook is still recoverable"
check_jq ".is_deleted" "true" "§6 it went to the trash rather than being dropped"

# ── A subtree owning nothing still deletes in one request ──────────────────
create_scoped_key "Cascade Empty Parent" ',"can_manage_keys":true'
CAS_EMPTY_KEY="$CREATED_KEY"; CAS_EMPTY_ID="$CREATED_ID"
create_key_as "$CAS_EMPTY_KEY" "Cascade Empty Daughter"
CAS_EMPTY_CHILD_KEY="$CREATED_KEY"
CAS_EMPTY_CHILD_ID="$CREATED_ID"

api_call DELETE "/api/keys/$CAS_EMPTY_ID" "$MASTER_KEY"
check "204" "§6 a subtree owning nothing needs no resolution map"
api_call GET "/api/auth/me" "$CAS_EMPTY_CHILD_KEY"
check "401" "§6 and the cascade still ran"

# ── 40. RBAC_MODEL.md R2: the conjunction over resource content ─────────────
#
# The dispatch-configuration clause in the Terminology section names `script_path` and `run_as_user`
# as this service's dispatch configuration and puts editing them under "R2 in full". Everything here
# is a Daughter — a `can_manage` row and no `can_manage_keys` — which is the population that could
# once rewrite `script_path` on an ordinary hook and then run it with `can_execute` from the same
# row. `require_master_for_privileged_hook` never covered this: it fires only for a hook that
# already carries a `run_as_user`, and the hook below deliberately does not.

log_section "40. Manage is a conjunction over resource content (RBAC_MODEL.md R2)"

R2_SCRIPT=$(make_hook_script "r2_benign.sh" 'echo benign')
R2_ATTACKER=$(make_hook_script "r2_attacker.sh" 'echo pwned')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$R2_SCRIPT" '{name:"r2_dispatch_hook",script_path:$p}')"
check "200" "R2 master creates an ordinary, unelevated hook"
R2_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# A Daughter holding *both* verbs on the hook. Half of R2, and the half that used to be enough.
create_scoped_key "R2 Daughter"
R2_DAUGHTER_KEY="$CREATED_KEY"; R2_DAUGHTER_ID="$CREATED_ID"
api_call POST "/api/keys/$R2_DAUGHTER_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$R2_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:true}')"
check "200" "R2 the daughter is granted execute and manage on the hook"

# It really does hold the row — otherwise the refusals below would be about visibility, not R2.
api_call GET "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY"
check "200" "R2 the daughter can see the hook it holds a row on"
check_jq ".can_manage" "true" "R2 and genuinely holds can_manage"

api_call PUT "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY" \
    "$(jq -nc --arg p "$R2_ATTACKER" '{script_path:$p}')"
check "403" "R2 a daughter cannot repoint script_path — this is the RCE path"
api_call PATCH "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY" \
    "$(jq -nc --arg p "$R2_ATTACKER" '{script_path:$p}')"
check "403" "R2 ...nor via PATCH"
api_call PUT "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY" '{"description":"seized"}'
check "403" "R2 no field of the definition is editable without the global conjunct"
api_call POST "/api/hooks/$R2_HOOK_ID/parameters" "$R2_DAUGHTER_KEY" \
    '{"param_key":"injected","default_value":"-c"}'
check "403" "R2 a parameter is argv for script_path, and is gated with it"
api_call DELETE "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY"
check "403" "R2 the lifecycle route is gated too"

# §4 is satisfied by a 403 rather than a 404 here, and deliberately: the daughter holds a row, so it
# can see this hook and a 404 would be a lie it could disprove with GET /api/auth/me.
api_call PUT "/api/hooks/$R2_HOOK_ID" "$R2_DAUGHTER_KEY" '{"description":"seized"}'
check_true '.error | contains("manage")' "R2 the refusal names the missing verb, not which half"

# The write never landed. A handler that refuses after writing has refused nothing.
api_call GET "/api/hooks/$R2_HOOK_ID" "$MASTER_KEY"
check "200" "R2 re-read the hook as master"
check_jq ".script_path" "$R2_SCRIPT" "R2 the script path was not repointed"

# The operational verb is untouched — this is a conjunction, not a blanket demotion.
api_call POST "/api/hooks/$R2_HOOK_ID/execute" "$R2_DAUGHTER_KEY" '{}'
check "200" "R2 the daughter may still run the hook"

# And a Parent holding the same row may edit it, so the refusals above are about the missing
# conjunct rather than about the route being broken.
create_scoped_key "R2 Parent" ',"can_manage_keys":true'
R2_PARENT_KEY="$CREATED_KEY"; R2_PARENT_ID="$CREATED_ID"
api_call POST "/api/keys/$R2_PARENT_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$R2_HOOK_ID" '{hook_id:$h,can_execute:false,can_manage:true}')"
check "200" "R2 the parent is granted manage on the same hook"
api_call PUT "/api/hooks/$R2_HOOK_ID" "$R2_PARENT_KEY" \
    "$(jq -nc --arg p "$R2_ATTACKER" '{script_path:$p}')"
check "200" "R2 both halves present, the same edit succeeds"
check_jq ".script_path" "$R2_ATTACKER" "R2 and it took effect"

# ── 41. Daughter keys, hook ownership, and execution privacy ────────────────

log_section "41. Daughter keys, ownership, and can_view_execution"

# ── R4: a Parent may only mint Daughters ────────────────────────────────────
create_scoped_key "R41 Parent" ',"can_manage_keys":true'
R41_PARENT_KEY="$CREATED_KEY"; R41_PARENT_ID="$CREATED_ID"

api_call POST "/api/keys" "$R41_PARENT_KEY" '{"name":"R41 Would-Be Parent","can_manage_keys":true}'
check "403" "R4 a Parent cannot mint another Parent"
check_true '.error | contains("can_manage_keys")' "R4 the refusal names the scope"
api_call POST "/api/keys" "$R41_PARENT_KEY" '{"name":"R41 Would-Be Creator","can_manage_hooks":true}'
check "403" "R4 a Parent cannot mint a hook creator either"

api_call POST "/api/keys" "$R41_PARENT_KEY" '{"name":"R41 Daughter","bound_ips":"0.0.0.0/0"}'
check "200" "R4 a Parent may mint a Daughter"
R41_DAUGHTER_ID=$(echo "$RESP_BODY" | jq -r '.id')
# Asserted from the key listing rather than the creation response: the latter deliberately carries
# only the freshly-minted credentials, so scope fields are not there to check.
api_call GET "/api/keys" "$MASTER_KEY"
check "200" "R4 list keys as master"
check_true "[.[] | select(.id == \"$R41_DAUGHTER_ID\") | .can_manage_keys == false and .can_manage_hooks == false] | length == 1" \
    "R4 the minted key is a Daughter, holding neither global right"

api_call PUT "/api/keys/$R41_DAUGHTER_ID" "$R41_PARENT_KEY" '{"can_manage_keys":true}'
check "403" "R4 nor can a Parent promote one afterwards"

# ── §3: a Daughter that owns a hook may maintain it ─────────────────────────
OWN_E2E_SCRIPT=$(make_hook_script "owner_edit.sh" 'echo owned')
OWN_E2E_REPLACEMENT=$(make_hook_script "owner_edit_v2.sh" 'echo replaced')

# `can_manage_hooks` and nothing else — a Daughter by definition, since it lacks can_manage_keys.
create_scoped_key "R41 Hook Owner" ',"can_manage_hooks":true'
R41_OWNER_KEY="$CREATED_KEY"; R41_OWNER_ID="$CREATED_ID"

api_call POST "/api/hooks" "$R41_OWNER_KEY" \
    "$(jq -nc --arg p "$OWN_E2E_SCRIPT" '{name:"r41_owned_hook",script_path:$p}')"
check "200" "§3 the daughter creates a hook"
R41_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".is_owner" "true" "§3 and is recorded as its owner"

# SHE-1: dispatch configuration (`script_path`, `run_as_user`) is governed by R2's conjunction
# *in full* — RBAC_MODEL.md's Dispatch configuration clause carries no ownership exception — so
# owning the hook is not enough on its own. Without this, revoking `can_manage_hooks` from a key
# that had already created hooks would not contain it: it could still repoint, and then run,
# every hook it had already made. `R41_OWNER_KEY` is a Daughter (`can_manage_hooks` only, no
# `can_manage_keys`), so it clears none of R2 and must be refused here even though it owns the hook.
api_call PUT "/api/hooks/$R41_HOOK_ID" "$R41_OWNER_KEY" \
    "$(jq -nc --arg p "$OWN_E2E_REPLACEMENT" '{script_path:$p}')"
check "403" "SHE-1: the owner alone may not repoint script_path without the full R2 conjunction"
api_call GET "/api/hooks/r41_owned_hook" "$MASTER_KEY"
check "200" "confirm the row directly"
check_jq ".script_path" "$OWN_E2E_SCRIPT" "SHE-1: the refusal is real — the original script_path survives"

api_call POST "/api/hooks/$R41_HOOK_ID/parameters" "$R41_OWNER_KEY" \
    '{"param_key":"owned_param","default_value":"v"}'
check "200" "§3 ...but declaring parameters is general content, not dispatch config"
api_call PUT "/api/hooks/$R41_HOOK_ID" "$R41_OWNER_KEY" '{"name":"r41_renamed_hook"}'
check "200" "§3 ...and rename it, which is a lifecycle action the owner holds"

# ── R2: owning is not delegating ────────────────────────────────────────────
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"R41 Grantee","bound_ips":"0.0.0.0/0"}'
check "200" "create a grantee key"
R41_GRANTEE_ID=$(echo "$RESP_BODY" | jq -r '.id')
R41_GRANTEE_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call POST "/api/keys/$R41_GRANTEE_ID/permissions" "$R41_OWNER_KEY" \
    "$(jq -nc --arg h "$R41_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "403" "R2 the owner cannot delegate rights on its own hook without can_manage_keys"

api_call POST "/api/keys/$R41_GRANTEE_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$R41_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "R2 master delegates the same grant"

# ── §4 scope 3: execution privacy and can_view_execution ───────────────────
api_call POST "/api/hooks/$R41_HOOK_ID/execute" "$R41_GRANTEE_KEY" '{}'
check "200" "the grantee runs the hook"
R41_EXECUTION_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call GET "/api/executions/$R41_EXECUTION_ID" "$R41_GRANTEE_KEY"
check "200" "§4 the acting key reads its own execution"
api_call GET "/api/executions/$R41_EXECUTION_ID" "$R41_OWNER_KEY"
check "200" "§4 the hook's owner reads it too"

# An execute-only key that did not run it: inside the shared-resource scope, outside scope 3.
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"R41 Peer Executor","bound_ips":"0.0.0.0/0"}'
check "200" "create a peer executor key"
R41_PEER_ID=$(echo "$RESP_BODY" | jq -r '.id')
R41_PEER_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
api_call POST "/api/keys/$R41_PEER_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$R41_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false}')"
check "200" "grant the peer execute-only rights"

api_call GET "/api/executions/$R41_EXECUTION_ID" "$R41_PEER_KEY"
check "404" "§4 can_execute is not licence to read another key's run"
R41_UNREADABLE_BODY="$RESP_BODY"
api_call GET "/api/executions/00000000-0000-0000-0000-000000000000" "$R41_PEER_KEY"
check "404" "§4 ...and a record that never existed answers the same"
if [ "$R41_UNREADABLE_BODY" = "$RESP_BODY" ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts)   ${GREEN}✓ PASS${RESET} §4 the two refusals are byte-identical (oracle discipline)" >&2
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts)   ${RED}✗ FAIL${RESET} §4 unreadable and nonexistent executions differ in body" >&2
fi
api_call GET "/api/executions" "$R41_PEER_KEY"
check "200" "§4 the peer may list executions"
check_true 'length == 0' "§4 ...and sees none of them"

# Granting can_view_execution turns exactly that around, and nothing else.
api_call POST "/api/keys/$R41_PEER_ID/permissions" "$MASTER_KEY" \
    "$(jq -nc --arg h "$R41_HOOK_ID" '{hook_id:$h,can_execute:true,can_manage:false,can_view_execution:true}')"
check "200" "grant the peer can_view_execution"

api_call GET "/api/executions/$R41_EXECUTION_ID" "$R41_PEER_KEY"
check "200" "§4 with can_view_execution the same record is readable"
api_call GET "/api/executions" "$R41_PEER_KEY"
check "200" "§4 and it appears in the listing"
check_true 'length >= 1' "§4 ...with at least the one run"

api_call DELETE "/api/executions/$R41_EXECUTION_ID" "$R41_PEER_KEY"
check "403" "§4 can_view_execution is read-only: it may not delete the record"
api_call PUT "/api/hooks/$R41_HOOK_ID" "$R41_PEER_KEY" '{"description":"seized"}'
check "403" "§4 nor edit the hook"

# The verb round-trips through the API rather than only through the database.
api_call GET "/api/auth/me" "$R41_PEER_KEY"
check "200" "§4 fetch the peer's own profile"
check_true '[.hook_permissions[] | select(.can_view_execution == true)] | length == 1' \
    "§4 the profile reports can_view_execution so a client can render it"

# ── 42. System binary execution (a wrapper around a real coreutil) ──────────

log_section "42. System Binary Execution (ls wrapper)"

# Everything above executes scripts this suite wrote. That leaves one thing unproven: whether a hook
# can drive an *ordinary system binary* under the executor's own environment. It is not obvious that
# it can. `run_process` builds its environment with `env_clear()` and re-adds only ALLOWED_ENV_VARS
# plus the `HOOK_PARAM_*` injections, so **PATH is not inherited** — a hook calling `ls` by bare name
# depends entirely on `/bin/sh` falling back to its compiled-in default PATH. That fallback is a
# property of the shell, not of this service, and a hook author will absolutely write `ls` rather
# than `/bin/ls`. If it ever stopped holding, every hook in the wild that calls a coreutil by name
# would break at once and nothing else in this suite would notice.
LS_SCRIPT=$(make_hook_script "ls_hook.sh" 'ls -la "${HOOK_PARAM_DIR:-.}"')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "{\"name\":\"ls_hook\",\"script_path\":\"$LS_SCRIPT\",\"parameters\":[{\"param_key\":\"dir\",\"default_value\":\".\",\"is_required\":false}]}"
check "200" "register a hook wrapping a system binary"
LS_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$LS_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"dir":"/tmp"}}'
check "200" "execute the ls wrapper against /tmp"
check_jq ".status" "SUCCESS" "a system binary invoked by bare name resolves and succeeds"
check_jq ".exit_code" "0" "the coreutil's own exit status is recorded"

# `total <blocks>` is the header GNU and BusyBox `ls -la` both emit for a directory listing. Asserting
# it — rather than merely that stdout is non-empty — is what distinguishes "ls ran" from "the shell
# printed a not-found diagnostic and the script still exited 0".
check_stdout_contains "total " "stdout carries the ls -la header, so the listing really happened"
check_true '.stdout | contains("\n")' "a multi-line listing was captured, not a one-line error"
check_jq ".stderr" "" "nothing was written to stderr"
check_jq ".parameters.dir" "/tmp" "the supplied directory is recorded on the execution"

# The declared default is what makes the parameter optional, and it has to survive the round trip
# through the contract rather than being re-invented by the `${HOOK_PARAM_DIR:-.}` fallback in the
# script. Those are two different defaults that happen to agree; this asserts the service's one.
api_call POST "/api/hooks/$LS_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "the parameter is genuinely optional"
check_jq ".status" "SUCCESS" "the declared default is substituted when the caller omits it"
check_jq ".parameters.dir" "." "the recorded parameter is the contract's default, not the shell's"

# ── 43. Output stream saturation ────────────────────────────────────────────

log_section "43. Output Stream Saturation (10 MiB on both streams)"

# A hook that prints more than the daemon can hold is not an exotic case — it is `set -x` left on, or
# a build log, or a `find /`. The failure mode being tested for is unbounded buffering: if the pumps
# accumulated everything a child writes, a single verbose hook would decide this daemon's memory
# ceiling, and `max_concurrent_jobs` would bound *processes* while bounding nothing that matters.
#
# `MAX_OUTPUT_BYTES` (1 MiB by default) is the control, and the assertion below is deliberately about
# the **cap** rather than about survival alone. "The daemon did not crash" is satisfied by a daemon
# that buffered all 20 MiB and got lucky on a machine with free RAM; "stdout came back at 1 MiB when
# the child wrote 10" can only be satisfied by the bound actually being enforced.
FLOOD_SCRIPT=$(make_hook_script "flood_hook.sh" 'head -c 10485760 /dev/zero | tr "\0" "A"
head -c 10485760 /dev/zero | tr "\0" "B" >&2')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "{\"name\":\"flood_hook\",\"script_path\":\"$FLOOD_SCRIPT\",\"default_timeout_seconds\":120}"
check "200" "register the flooding hook"
FLOOD_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$FLOOD_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "20 MiB of child output does not fail the request"
check_jq ".status" "SUCCESS" "the execution completes normally despite saturating both streams"
check_jq ".exit_code" "0" "the child's exit status survives the flood"

# Bounded, and bounded on *both* streams — a cap applied to stdout alone would leave stderr as the
# unbounded path, which is the one a runaway `set -x` writes to.
FLOOD_OUT_BYTES=$(echo "$RESP_BODY" | jq -r '.stdout' | wc -c)
FLOOD_ERR_BYTES=$(echo "$RESP_BODY" | jq -r '.stderr' | wc -c)
check_local "$([ "$FLOOD_OUT_BYTES" -lt 2097152 ] && echo bounded || echo unbounded)" "bounded" \
    "stdout is capped well below the 10 MiB written ($FLOOD_OUT_BYTES bytes)"
check_local "$([ "$FLOOD_ERR_BYTES" -lt 2097152 ] && echo bounded || echo unbounded)" "bounded" \
    "stderr is capped well below the 10 MiB written ($FLOOD_ERR_BYTES bytes)"

# The marker is the difference between a truncated log and a log that silently lies about being
# complete. An operator reading 1 MiB of output has to be able to tell which one they have.
check_true '.stdout | contains("[output truncated: exceeded MAX_OUTPUT_BYTES]")' \
    "truncated stdout says so, so a partial log is never mistaken for a whole one"
check_true '.stderr | contains("[output truncated: exceeded MAX_OUTPUT_BYTES]")' \
    "truncated stderr says so too"

# Persistence is the half that a purely in-memory test would miss: a ~1 MiB TEXT column per stream
# still has to reach SQLite and come back out through the history endpoint.
FLOOD_EXEC_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call GET "/api/executions/$FLOOD_EXEC_ID" "$MASTER_KEY"
check "200" "the saturated execution was persisted and is readable back"
check_jq ".status" "SUCCESS" "the stored row agrees with the response"
check_true '(.stdout | length) > 1000' "the stored stdout survived the round trip to the database"

# And the daemon is still the same process, still serving. A panic in a stream pump would have taken
# the worker down without necessarily failing the request that caused it.
api_call GET "/health"
check "200" "the daemon is still serving after the flood"

# ── 44. SQLite write concurrency ────────────────────────────────────────────

log_section "44. Concurrent Execution Storm (SQLite write contention)"

# `SQLITE_MAX_CONNECTIONS = 1`: every request in this service — the auth middleware's key lookup, the
# execution row, the audit row — contends for a single pooled connection, and SQLite itself takes a
# database-wide write lock. That is a deliberate design (see `src/db.rs`), and the risk it carries is
# `SQLITE_BUSY` surfacing as a 500 under a burst. `busy_timeout=5000` is the mitigation; this section
# is what proves the mitigation is load-bearing rather than aspirational.
FAST_SCRIPT=$(make_hook_script "fast_hook.sh" 'echo ok')

api_call POST "/api/hooks" "$MASTER_KEY" "{\"name\":\"fast_hook\",\"script_path\":\"$FAST_SCRIPT\"}"
check "200" "register the lightweight hook"
FAST_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

STORM_N=20
STORM_DIR="$WORK_DIR/storm"
mkdir -p "$STORM_DIR"
# Collected explicitly, and never waited on with a bare `wait`. This suite keeps the API server
# itself in the background ($SERVER_PID), so an argument-less `wait` would block until the *server*
# exits — which it never does mid-run. That hangs the whole suite with no output and no timeout, and
# it is an easy mistake to make because a bare `wait` is the idiom everywhere else.
STORM_PIDS=()

for i in $(seq 1 "$STORM_N"); do
    # -m 30 so a genuinely wedged request fails the check instead of stalling the suite.
    curl -s -m 30 -o "$STORM_DIR/body_$i" -w "%{http_code}" \
        -X POST "$BASE_URL/api/hooks/$FAST_HOOK_ID/execute" \
        -H "X-API-Key: $MASTER_KEY" -H "Content-Type: application/json" -d '{}' \
        > "$STORM_DIR/status_$i" 2>/dev/null &
    STORM_PIDS+=($!)
done
for pid in "${STORM_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done

STORM_OK=0; STORM_THROTTLED=0; STORM_5XX=0; STORM_EMPTY=0
for i in $(seq 1 "$STORM_N"); do
    SC=$(cat "$STORM_DIR/status_$i" 2>/dev/null)
    case "$SC" in
        200) STORM_OK=$((STORM_OK + 1)) ;;
        429) STORM_THROTTLED=$((STORM_THROTTLED + 1)) ;;
        5??) STORM_5XX=$((STORM_5XX + 1)) ;;
        *) STORM_EMPTY=$((STORM_EMPTY + 1)) ;;
    esac
done
log "Storm outcome: $STORM_OK ok, $STORM_THROTTLED throttled, $STORM_5XX server errors, $STORM_EMPTY no-response"

# 429 is a *correct* answer here, not a failure: the master key's default budget is 10 concurrent
# jobs, so a 20-wide burst is expected to shed load. What must never appear is a 5xx — that is the
# shape a lock timeout would take.
check_local "$STORM_5XX" "0" "no request in a ${STORM_N}-wide burst failed with a server error"
check_local "$STORM_EMPTY" "0" "every request in the burst got an HTTP response"
check_local "$([ "$((STORM_OK + STORM_THROTTLED))" -eq "$STORM_N" ] && echo all || echo partial)" "all" \
    "every outcome is either success or deliberate throttling"
check_local "$([ "$STORM_OK" -ge 1 ] && echo yes || echo no)" "yes" \
    "at least one execution completed rather than the burst being shed entirely"

STORM_LOCKED=$(cat "$STORM_DIR"/body_* 2>/dev/null | grep -ci "database is locked" || true)
check_local "$STORM_LOCKED" "0" "no response body mentions a SQLite lock"
SERVER_LOCKED=$(grep -ci "database is locked" "$SERVER_LOG" 2>/dev/null || true)
check_local "$SERVER_LOCKED" "0" "the server log records no SQLite lock contention"

# Every accepted execution left a durable row: the burst must not have traded persistence for speed.
# The filter is `hook` (an id *or* a name) and the body is a bare array — `?hook_id=` would be
# silently ignored as an unknown query key, quietly turning this into an assertion about every
# execution in the run rather than about this hook's.
api_call GET "/api/executions?hook=fast_hook&limit=100" "$MASTER_KEY"
check "200" "the burst's execution history is readable"
check_true "length >= $STORM_OK" "every accepted execution was persisted"
check_true 'all(.[]; .status == "SUCCESS")' "every persisted row from the burst recorded a clean run"

# ── 45. Graceful shutdown ───────────────────────────────────────────────────

log_section "45. Graceful Shutdown (SIGTERM with work in flight)"

# `main.rs` wires `axum::serve(...).with_graceful_shutdown(shutdown_signal())`. The contract that
# buys is precise, and each half is worth an assertion because they fail independently:
#
#   1. The listener closes at once, so no *new* work is accepted. A daemon that kept accepting
#      during the drain would never finish draining under load.
#   2. Work already in flight runs to completion. A hook is a side effect on the host — half a
#      deployment script is worse than none — so abandoning it at the signal would be the
#      destructive choice, not the safe one.
#   3. The process then exits **0**, having also stopped the retention worker. An exit status of
#      143 would mean the signal killed it rather than it choosing to stop.
#
# Run against its own instance and its own database: the whole point is to terminate the server, and
# the primary instance has 40-odd sections' worth of state the rest of this suite still needs.
SHUTDOWN_DB="$WORK_DIR/shutdown.db"
SHUTDOWN_LOG="$WORK_DIR/shutdown_server.log"
SHUTDOWN_HOOK_SCRIPT=$(make_hook_script "shutdown_sleeper.sh" 'sleep 15')
SHUTDOWN_KEY="5147d0000000000000000000000000000000000000000000000000000051470d"
SHUTDOWN_PORT=$((SERVER_PORT + 20))
while port_in_use "$SHUTDOWN_PORT"; do SHUTDOWN_PORT=$((SHUTDOWN_PORT + 1)); done
SHUTDOWN_URL="http://$BIND_HOST:$SHUTDOWN_PORT"

DATABASE_URL="sqlite://$SHUTDOWN_DB?mode=rwc" RUST_LOG=info \
    INITIAL_MASTER_KEY="$SHUTDOWN_KEY" BIND_HOST="$BIND_HOST" PORT="$SHUTDOWN_PORT" \
    "$PROJECT_ROOT/target/debug/simply_hook_executor" >"$SHUTDOWN_LOG" 2>&1 &
SHUTDOWN_SERVER_PID=$!

SHUTDOWN_READY=0
for _ in $(seq 1 60); do
    if ! kill -0 "$SHUTDOWN_SERVER_PID" 2>/dev/null; then break; fi
    SC=$(curl -s -o /dev/null -w "%{http_code}" "$SHUTDOWN_URL/api/hooks" 2>/dev/null)
    case "$SC" in 200|401) SHUTDOWN_READY=1; break ;; esac
    sleep 0.5
done
check_local "$SHUTDOWN_READY" "1" "the short-lived shutdown instance came up"

if [ "$SHUTDOWN_READY" = "1" ]; then
    SLEEPER_ID=$(curl -s -X POST "$SHUTDOWN_URL/api/hooks" -H "X-API-Key: $SHUTDOWN_KEY" \
        -H "Content-Type: application/json" \
        -d "{\"name\":\"sleeper\",\"script_path\":\"$SHUTDOWN_HOOK_SCRIPT\",\"default_timeout_seconds\":60}" \
        2>/dev/null | jq -r '.id')
    check_local "$([ -n "$SLEEPER_ID" ] && [ "$SLEEPER_ID" != "null" ] && echo created || echo missing)" \
        "created" "registered a 15-second hook on the shutdown instance"

    SLEEPER_RESP="$WORK_DIR/sleeper_resp.json"
    curl -s -m 60 -o "$SLEEPER_RESP" -X POST "$SHUTDOWN_URL/api/hooks/$SLEEPER_ID/execute" \
        -H "X-API-Key: $SHUTDOWN_KEY" -H "Content-Type: application/json" -d '{}' 2>/dev/null &
    SLEEPER_CURL_PID=$!

    # Long enough for the request to be accepted and the child spawned, short enough that the hook
    # is unambiguously still running when the signal lands.
    sleep 3
    SLEEPER_RUNNING=$(pgrep -f "$SHUTDOWN_HOOK_SCRIPT" 2>/dev/null | wc -l)
    check_local "$([ "$SLEEPER_RUNNING" -ge 1 ] && echo running || echo absent)" "running" \
        "the hook's child process is alive when the signal is sent"

    log "Sending SIGTERM to the shutdown instance (pid $SHUTDOWN_SERVER_PID)..."
    kill -TERM "$SHUTDOWN_SERVER_PID" 2>/dev/null
    sleep 1

    # (1) The listener is gone immediately — the drain does not keep taking new work.
    if port_in_use "$SHUTDOWN_PORT"; then
        check_local "accepting" "refusing" "the listener stops accepting new connections at once"
    else
        check_local "refusing" "refusing" "the listener stops accepting new connections at once"
    fi

    # (2)+(3) It exits on its own, and the wait status says how. 0 = it chose to stop; 143 would mean
    # SIGTERM killed it outright, which is the ungraceful outcome this test exists to exclude.
    SHUTDOWN_EXITED=0
    for _ in $(seq 1 120); do
        if ! kill -0 "$SHUTDOWN_SERVER_PID" 2>/dev/null; then SHUTDOWN_EXITED=1; break; fi
        sleep 0.5
    done
    check_local "$SHUTDOWN_EXITED" "1" "the server exits on its own after SIGTERM"

    wait "$SHUTDOWN_SERVER_PID" 2>/dev/null
    SHUTDOWN_STATUS=$?
    check_local "$SHUTDOWN_STATUS" "0" "it exits cleanly rather than being killed by the signal"

    # The in-flight execution was not abandoned: the caller still gets its record, with the hook's
    # real outcome in it.
    wait "$SLEEPER_CURL_PID" 2>/dev/null || true
    SLEEPER_STATUS=$(jq -r '.status' "$SLEEPER_RESP" 2>/dev/null)
    check_local "$SLEEPER_STATUS" "SUCCESS" "the in-flight hook ran to completion and answered its caller"

    # Nothing outlives the daemon. An orphaned child would keep holding whatever the hook held.
    sleep 1
    SLEEPER_ORPHANS=$(pgrep -f "$SHUTDOWN_HOOK_SCRIPT" 2>/dev/null | wc -l)
    check_local "$SLEEPER_ORPHANS" "0" "no hook process outlives the daemon that spawned it"

    if grep -qF "Graceful shutdown complete." "$SHUTDOWN_LOG"; then
        check_local "complete" "complete" "the shutdown path ran to its end and said so"
    else
        check_local "incomplete" "complete" "the shutdown path ran to its end and said so"
    fi
    if grep -qF "Stopping log retention worker" "$SHUTDOWN_LOG"; then
        check_local "stopped" "stopped" "the background retention worker is stopped, not abandoned"
    else
        check_local "abandoned" "stopped" "the background retention worker is stopped, not abandoned"
    fi
fi
SHUTDOWN_SERVER_PID=""

# The primary instance is untouched by any of the above.
api_call GET "/health"
check "200" "the primary instance is unaffected by the second instance's shutdown"

# ── 46. Interrupted connections ─────────────────────────────────────────────

log_section "46. Interrupted Connection Resilience"

# Clients vanish mid-request: a proxy times out, a laptop lid closes, a CI job is cancelled. What
# must not happen is a leaked task or a held connection slot — a daemon that parks a worker on every
# abandoned upload is one a bored client can wedge without ever completing a request.
#
# Two different cuts, because they exercise different code:
#
#   (a) A half-open request: headers promise `Content-Length: 4096`, a fragment of body arrives, and
#       the socket closes. The body reader is left waiting for bytes that will never come.
#   (b) A real client killed mid-upload of a large body, which is the same shape a cancelled `curl`
#       produces in practice.
#
# Written with bash's own `/dev/tcp` rather than `nc`, which is not a dependency of this suite and is
# absent on plenty of minimal images — the same reason `port_in_use` is written that way.
# The socket work happens inside a subshell, exactly as `port_in_use` does it and for the same
# reason: a failed `exec` redirection in the *main* shell of a non-interactive bash terminates the
# script outright. Written the direct way, this section ended the suite here — after §45 and before
# the summary — with an exit status and no report. In a subshell the descriptor dies with the child,
# which is also precisely the connection cut being tested.
CUT_ISSUED=0
if (
    exec 9<>"/dev/tcp/$BIND_HOST/$SERVER_PORT" || exit 1
    printf 'POST /api/hooks HTTP/1.1\r\nHost: %s:%s\r\nX-API-Key: %s\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{"name":"this_body_never_arrives"' \
        "$BIND_HOST" "$SERVER_PORT" "$MASTER_KEY" >&9
) 2>/dev/null; then
    CUT_ISSUED=1
fi
check_local "$CUT_ISSUED" "1" "a truncated request with an unfulfilled Content-Length was issued"

CUT_PAYLOAD="$WORK_DIR/cut_payload.bin"
head -c 2000000 /dev/zero | tr '\0' 'x' > "$CUT_PAYLOAD"
# Aborts the transfer well before 2 MB can be sent. curl exits non-zero (28, timed out); the
# interesting party is the server, not curl, so the exit status is deliberately not asserted.
curl -s -m 0.25 -o /dev/null -X POST "$BASE_URL/api/hooks" \
    -H "X-API-Key: $MASTER_KEY" -H "Content-Type: application/json" \
    --data-binary "@$CUT_PAYLOAD" >/dev/null 2>&1 || true
log "Issued an upload aborted mid-stream."

# "Immediately afterwards", with no grace period and no retry loop: a daemon that needs a moment to
# recover from a dropped connection is a daemon whose recovery is a race.
api_call GET "/health"
check "200" "liveness answers immediately after both connection cuts"
api_call GET "/ready"
check "200" "readiness answers, so the database handle was not lost with the connection"
check_jq ".database" "up" "the pool is still up after the interrupted writes"

api_call GET "/api/hooks" "$MASTER_KEY"
check "200" "an authenticated request succeeds immediately after the cuts"

# The truncated POST must not have been *acted on*. It named a hook; a partial body that got parsed
# anyway would be a far worse bug than a leaked connection.
check_true '[.[] | select(.name == "this_body_never_arrives")] | length == 0' \
    "the abandoned request created nothing"

# Throughput is unchanged: three sequential requests still complete promptly, which is the observable
# form of "no worker was parked". A leaked task holding the single pooled connection would show up
# here as a stall, not as an error.
CUT_T0=$(date +%s)
for _ in 1 2 3; do
    curl -s -m 10 -o /dev/null -w "" "$BASE_URL/health" 2>/dev/null || true
done
CUT_ELAPSED=$(( $(date +%s) - CUT_T0 ))
check_local "$([ "$CUT_ELAPSED" -le 5 ] && echo prompt || echo stalled)" "prompt" \
    "subsequent requests are served without delay (${CUT_ELAPSED}s for three)"

# And a full execution still runs end to end — the path that touches the database twice.
api_call POST "/api/hooks/$FAST_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "a full execution round trip still works after the interruptions"
check_jq ".status" "SUCCESS" "the executor is unaffected by the dropped connections"

# ── 47. Error-envelope contract on every extractor ──────────────────────────

log_section "47. Error Envelope on Every Extractor"

# Every documented refusal in this service is `{"error": "…"}` served as `application/json`. Until
# now that held for everything a *handler* produced and for nothing rejected *before* one ran: a
# malformed body, a mistyped identifier, a bad query value and an oversized raw body were all
# refused with the right status and a bare `text/plain` body carrying no `error` field at all.
#
# Those are the most common things a caller gets wrong, which made them the worst possible place for
# the contract to lapse — and because no handler is involved, no handler test could see it. Each of
# the five extractors is now wrapped (`src/extract.rs`), and each is asserted here rather than one
# being taken as representative: a contract verified at one of five sites has four places left to
# drift.

envelope_call POST "/api/hooks" "$MASTER_KEY" '{not json'
check_envelope "400" "a malformed JSON body is refused in the envelope"
check_true '.error | test("JSON"; "i")' "and the message still names the problem"

envelope_call GET "/api/executions/not-a-uuid" "$MASTER_KEY"
check_envelope "400" "an unparseable UUID path parameter is refused in the envelope"

envelope_call DELETE "/api/hooks/echo_hook/parameters/not-a-uuid" "$MASTER_KEY"
check_envelope "400" "an unparseable UUID inside a two-segment path is too"

envelope_call GET "/api/executions?limit=abc" "$MASTER_KEY"
check_envelope "400" "a non-numeric query parameter is refused in the envelope"

envelope_call GET "/api/hooks?include_deleted=maybe" "$MASTER_KEY"
check_envelope "400" "a non-boolean query flag is refused in the envelope"

# The raw-body routes reject through a different extractor again, and they are the endpoints most
# likely to receive a body worth rejecting. The status stays 413 rather than being flattened to 400:
# demoting it would lose the one bit that tells a client to send *less* rather than send *different*.
envelope_call POST "/api/hooks/$ARGV_HOOK_ID/execute" "$MASTER_KEY" "@$WORK_DIR/oversized.bin"
check_envelope "413" "an oversized raw body is refused in the envelope, still as 413"

# A refusal that *is* a handler decision must be unchanged — this section is about harmonising the
# shape of extractor rejections, not about rewriting anything else into it.
envelope_call POST "/api/hooks" "$MASTER_KEY" '{"name":"","script_path":"/bin/true"}'
check_envelope "400" "a handler-level validation refusal keeps the same envelope"

# And the daemon is unaffected by the sweep.
api_call GET "/api/hooks" "$MASTER_KEY"
check "200" "an ordinary request still succeeds after every malformed shape"

# ── 48. Hook CRUD edge cases & concurrency race conditions ─────────────────

log_section "48. Hook CRUD Edge Cases & Concurrency Race Conditions"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    # 48.1 — Partial auth updates via PATCH: naming only one of hmac_secret/signature_header/
    # signature_prefix must merge over the existing configuration, not reset the fields left unnamed
    # — `update_hook`'s `effective_auth_mode = payload.auth_mode.unwrap_or(model.auth_mode)` and the
    # per-field `if let Some(...)` blocks are what make that true; this proves it end to end rather
    # than by reading the handler.
    PATCH_SCRIPT=$(make_hook_script "patch_auth_hook.sh" 'echo patch-ok')
    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$PATCH_SCRIPT" '{name:"patch_auth_hook",script_path:$p,auth_mode:"HMAC_ONLY",hmac_secret:"first-secret",signature_header:"X-Patch-Sig",signature_prefix:"pfx="}')"
    check "200" "create an HMAC_ONLY hook with a custom header and prefix"
    PATCH_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

    # PATCH only hmac_secret, naming neither auth_mode nor the header/prefix at all.
    api_call PATCH "/api/hooks/$PATCH_HOOK_ID" "$MASTER_KEY" '{"hmac_secret":"second-secret"}'
    check "200" "PATCH rotates hmac_secret alone, omitting auth_mode entirely"
    check_jq ".auth_mode" "HMAC_ONLY" "auth_mode survives untouched, having never been named"
    check_jq ".signature_header" "X-Patch-Sig" "the custom header survives a secret-only PATCH"
    check_jq ".signature_prefix" "pfx=" "the custom prefix survives a secret-only PATCH"

    # PATCH only signature_prefix this time — the just-rotated secret and the header must survive.
    api_call PATCH "/api/hooks/$PATCH_HOOK_ID" "$MASTER_KEY" '{"signature_prefix":"v2="}'
    check "200" "PATCH updates only signature_prefix"
    check_jq ".auth_mode" "HMAC_ONLY" "auth_mode is still untouched after a second partial PATCH"
    check_jq ".signature_header" "X-Patch-Sig" "the custom header still survives"
    check_jq ".signature_prefix" "v2=" "the prefix reflects the latest partial update"
    check_true '.hmac_secret_configured' "a secret is still configured after two updates that never cleared it"

    # Functional proof, not just reported fields: the *second* secret, under the *original* header,
    # with the *newest* prefix — the exact merge of three separate partial updates — is what verifies.
    PATCH_BODY='{}'
    PATCH_SIG=$(printf '%s' "$PATCH_BODY" | openssl dgst -sha256 -hmac "second-secret" -r | cut -d' ' -f1)
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "Content-Type: application/json" \
        -H "X-Patch-Sig: v2=$PATCH_SIG" -d "$PATCH_BODY" "$BASE_URL/webhook/patch_auth_hook")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "the merged configuration — new secret, original header, newest prefix — verifies end to end"
else
    skip "§48.1 partial auth updates via PATCH: openssl is not available to compute signatures."
fi

# 48.2 — Concurrent modification during execution: updating a hook's script_path and description
# while an invocation against it is still in flight must not deadlock or 500 (SQLite is WAL-mode
# with a busy_timeout — see src/db.rs), the in-flight process must run to completion against the
# script it was actually spawned from (changing the DB pointer cannot retroactively affect an already
# `execve`'d child), and the *next* invocation must pick up the new script.
CONC_MARKER="$WORK_DIR/conc_started"
CONC_ORIG_SCRIPT=$(make_hook_script "conc_original.sh" 'touch "$HOOK_PARAM_MARKER"
sleep 5
echo original-script-ran')
CONC_NEW_SCRIPT=$(make_hook_script "conc_updated.sh" 'echo updated-script-ran')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "{\"name\":\"conc_hook\",\"script_path\":\"$CONC_ORIG_SCRIPT\",\"default_timeout_seconds\":30,\"description\":\"original description\",\"parameters\":[{\"param_key\":\"marker\",\"default_value\":\"$CONC_MARKER\",\"is_required\":true}]}"
check "200" "create a long-running hook to modify mid-execution"
CONC_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

log "Starting a long-running (5s) background execution of conc_hook..."
curl -s -o "$WORK_DIR/conc_resp" -w "%{http_code}" -X POST \
    -H "X-API-Key: $MASTER_KEY" -H "Content-Type: application/json" -d '{}' \
    "$BASE_URL/api/hooks/$CONC_HOOK_ID/execute" > "$WORK_DIR/conc_status" &
CONC_REQ_PID=$!

CONC_STARTED=0
for _ in $(seq 1 100); do
    if [ -e "$CONC_MARKER" ]; then
        CONC_STARTED=1
        break
    fi
    sleep 0.05
done
check_local "$CONC_STARTED" "1" "the long-running execution actually started before the update"

api_call PATCH "/api/hooks/$CONC_HOOK_ID" "$MASTER_KEY" \
    "$(jq -nc --arg p "$CONC_NEW_SCRIPT" '{script_path:$p,description:"updated mid-flight"}')"
check "200" "script_path and description update cleanly while an execution against the hook is in flight — no SQLite lock error"
check_jq ".description" "updated mid-flight" "the description update was applied"
check_jq ".script_path" "$CONC_NEW_SCRIPT" "the script_path update was applied"

api_call GET "/api/hooks/$CONC_HOOK_ID" "$MASTER_KEY"
check "200" "an ordinary read against the hook succeeds too, concurrently with the in-flight execution"

wait "$CONC_REQ_PID" 2>/dev/null || true
check_local "$(cat "$WORK_DIR/conc_status" 2>/dev/null)" "200" "the in-flight execution completed successfully despite the concurrent update"
check_local "$(jq -r '.stdout' "$WORK_DIR/conc_resp" 2>/dev/null | tr -d '\n')" "original-script-ran" \
    "the in-flight execution ran the *original* script — a DB pointer change cannot rewrite an already-spawned process"

api_call POST "/api/hooks/$CONC_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "a fresh execution after the update succeeds"
check_jq ".stdout | rtrimstr(\"\n\")" "updated-script-ran" "the fresh execution runs the *newly assigned* script"

# 48.3 — Unauthorized hook modification: an execute-only key (can_execute, no can_manage) must be
# refused 403 when it attempts to change hook configuration, even a field as innocuous as the
# timeout — RBAC_MODEL.md R2 makes managing a resource a conjunction, and holding the operational
# verb alone satisfies neither half of it.
api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$EXEC_KEY" '{"default_timeout_seconds":99}'
check "403" "an execute-only key cannot modify a hook's timeout"
api_call PUT "/api/hooks/$ECHO_HOOK_ID" "$EXEC_KEY" '{"description":"hijacked"}'
check "403" "...nor any other content field, description included"
api_call GET "/api/hooks/$ECHO_HOOK_ID" "$MASTER_KEY"
check_true '.default_timeout_seconds != 99' "the refused timeout change did not take effect"
check_true '.description != "hijacked"' "the refused description change did not take effect either"

# ── 49. Non-UTF8 binary streams & complex parameter encoding ───────────────

log_section "49. Non-UTF8 Binary Streams & Complex Parameter Encoding"

# 49.1 — Raw binary bytes on stdout and stderr must come back as a lossily-converted JSON string
# (src/executor.rs uses String::from_utf8_lossy when a captured stream is finalized), never as a 500
# from a JSON encoder choking on invalid UTF-8.
BINARY_SCRIPT=$(make_hook_script "binary_output_hook.sh" 'head -c 200 /dev/urandom
head -c 100 /dev/urandom >&2
exit 0')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$BINARY_SCRIPT" '{name:"binary_output_hook",script_path:$p}')"
check "200" "create a hook that writes raw random bytes to stdout and stderr"
BINARY_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$BINARY_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "raw non-UTF8 binary output does not fail the request"
check_jq ".status" "SUCCESS" "the execution itself completed normally"
check_true '(.stdout | type) == "string"' "binary stdout was captured as a JSON string, not a serialization failure"
check_true '(.stderr | type) == "string"' "binary stderr was captured as a JSON string too"
check_true '(.stdout | length) > 0' "stdout is non-empty"
check_true '(.stderr | length) > 0' "stderr is non-empty"
# 200 random bytes forming valid UTF-8 by chance is astronomically unlikely (each of the ~140
# possible invalid lead/continuation byte values would have to happen not to appear at all), so the
# lossy replacement marker's presence is a reliable, not merely probable, signal that the conversion
# actually ran rather than the bytes happening to already be valid text.
check_stdout_contains $'\xef\xbf\xbd' "non-UTF8 bytes were lossily replaced with U+FFFD rather than corrupting the response"

# 49.2 — Complex parameter encoding: an emoji, a real embedded newline (not "\n" as two characters),
# runs of consecutive spaces, and mixed single/double quotes must all survive byte-for-byte into both
# HOOK_PARAM_TEXT and the $1 positional argument — hooks are never spawned through a shell (see
# §6/§27), so there is no second round of interpretation to corrupt them.
COMPLEX_SCRIPT=$(make_hook_script "complex_param_hook.sh" 'printf "ENV_START>>>%s<<<ENV_END\n" "$HOOK_PARAM_TEXT"
printf "ARG_START>>>%s<<<ARG_END\n" "$1"')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$COMPLEX_SCRIPT" '{name:"complex_param_hook",script_path:$p,parameters:[{param_key:"text",is_required:true}]}')"
check "200" "create a hook that echoes its parameter back both ways"
COMPLEX_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

COMPLEX_VALUE="🚀 rocket"$'\n'"second line   with    consecutive spaces and \"double\" 'single' quotes"

api_call POST "/api/hooks/$COMPLEX_HOOK_ID/execute" "$MASTER_KEY" \
    "$(jq -nc --arg v "$COMPLEX_VALUE" '{parameters:{text:$v}}')"
check "200" "an emoji/newline/quote-laden parameter is accepted"
check_jq ".status" "SUCCESS" "the execution completed"
check_jq ".parameters.text" "$COMPLEX_VALUE" "the resolved parameter round-trips exactly through the execution record"
check_stdout_contains "ENV_START>>>$COMPLEX_VALUE<<<ENV_END" \
    "the HOOK_PARAM_* environment variable carries the exact bytes supplied, uncorrupted"
check_stdout_contains "ARG_START>>>$COMPLEX_VALUE<<<ARG_END" \
    "the positional \$1 argument carries the exact same bytes"

# ── 50. AuthMode precedence & custom template exclusions ───────────────────

log_section "50. AuthMode Precedence & Custom Template Exclusions"

# 50.1 — A valid, permitted X-API-Key always bypasses a hook's own HMAC_ONLY requirement: holding a
# real key is sufficient authentication and authorization on its own, regardless of what the hook
# additionally accepts from a *keyless* sender (hooks.auth_mode's doc comment is explicit that it
# "only ever adds a way in for a keyless caller; it never removes the always-available keyed path").
# No signature header is sent at all — plain X-API-Key only.
BYPASS_SCRIPT=$(make_hook_script "bypass_hmac_hook.sh" 'echo bypass-ok')
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$BYPASS_SCRIPT" '{name:"bypass_hmac_hook",script_path:$p,auth_mode:"HMAC_ONLY",hmac_secret:"bypass-secret"}')"
check "200" "create an HMAC_ONLY hook for the API-key-bypass check"
BYPASS_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

create_scoped_key "HMAC Bypass Key"
BYPASS_KEY="$CREATED_KEY"; BYPASS_ID="$CREATED_ID"
api_call POST "/api/keys/$BYPASS_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$BYPASS_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
check "200" "grant the new key execute rights on the HMAC_ONLY hook"

api_call POST "/api/hooks/$BYPASS_HOOK_ID/execute" "$BYPASS_KEY" '{}'
check "200" "a valid X-API-Key with can_execute succeeds with no HMAC signature header at all"
check_jq ".status" "SUCCESS" "the bypassed execution actually ran"

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    # 50.2 — A canonical_template that omits {body} does not authenticate the body at all: an operator
    # who chooses this template has explicitly opted the body out of what the signature covers
    # (hooks.canonical_template's doc comment: substitution is textual and this service does not
    # validate a template's shape beyond that placeholder list). Exercised with a single request, not
    # two identical-signature replays of it — reusing the very same digest a second time would
    # correctly be refused by single-use replay protection (src/replay.rs), which is an orthogonal
    # property this test is not about.
    NOBODY_SCRIPT=$(make_hook_script "nobody_template_hook.sh" 'printf "marker=%s\n" "$HOOK_PARAM_MARKER"')
    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$NOBODY_SCRIPT" '{name:"nobody_template_hook",script_path:$p,canonical_template:"{method}:{path}:{timestamp}",parameters:[{param_key:"marker",default_value:"none",is_required:false}]}')"
    check "200" "create a hook whose canonical_template omits {body}"
    NOBODY_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
    check_jq ".canonical_template" "{method}:{path}:{timestamp}" "the hook reports the body-excluding template"

    create_scoped_key "No-Body Template Key"
    NOBODY_KEY="$CREATED_KEY"; NOBODY_SECRET="$CREATED_SIGNING_SECRET"; NOBODY_ID="$CREATED_ID"
    api_call POST "/api/keys/$NOBODY_ID/permissions" "$MASTER_KEY" "{\"hook_id\":\"$NOBODY_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
    check "200" "grant the templated key rights on the no-body hook"

    NOBODY_PATH="/api/hooks/$NOBODY_HOOK_ID/execute"
    NOBODY_TS=$(date +%s)
    NOBODY_SIG=$(printf 'POST:%s:%s' "$NOBODY_PATH" "$NOBODY_TS" | openssl dgst -sha256 -hmac "$NOBODY_SECRET" -r | cut -d' ' -f1)

    # This body was never referenced while computing the signature above — the template simply has
    # nowhere to put it — so any body at all must verify against this one signature.
    NOBODY_BODY='{"marker":"a-body-the-signer-never-committed-to"}'
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w "%{http_code}" -X POST \
        -H "X-API-Key: $NOBODY_KEY" -H "Content-Type: application/json" \
        -H "X-Timestamp: $NOBODY_TS" -H "X-Signature-256: sha256=$NOBODY_SIG" \
        -d "$NOBODY_BODY" "$BASE_URL$NOBODY_PATH")
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    check "200" "a signature over a {body}-excluding template verifies regardless of the body actually sent"
    check_jq ".parameters.marker" "a-body-the-signer-never-committed-to" \
        "the unauthenticated body was still applied — its content, just not its authenticity, is what the template excludes"
else
    skip "§50.2 body-excluding canonical templates: openssl is not available to compute signatures."
fi

# ── 51. Environment variable collision isolation ────────────────────────────

log_section "51. Environment Variable Collision Isolation (HOOK_PARAM_PATH / HOOK_PARAM_IFS)"

# A parameter named PATH or IFS becomes HOOK_PARAM_PATH / HOOK_PARAM_IFS — a distinct environment
# variable name from PATH/IFS themselves, by construction (build_command_plan only ever writes
# `HOOK_PARAM_<UPPERCASED_KEY>`). This proves that structural guarantee end to end: the shell's own
# PATH must still resolve commands and its own IFS must still split words normally, while the
# HOOK_PARAM_* variables carry the caller-supplied values and nothing overwrites the other.
ENV_COLLISION_SCRIPT=$(make_hook_script "env_collision_hook.sh" 'printf "SYS_PATH:%s\n" "$PATH"
WORDS="alpha beta gamma"
set -- $WORDS
printf "SYS_IFS_WORDCOUNT:%s\n" "$#"
printf "PARAM_PATH:[%s]\n" "$HOOK_PARAM_PATH"
printf "PARAM_IFS:[%s]\n" "$HOOK_PARAM_IFS"')

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ENV_COLLISION_SCRIPT" '{name:"env_collision_hook",script_path:$p,parameters:[{param_key:"PATH",is_required:true},{param_key:"IFS",is_required:true}]}')"
check "200" "create a hook declaring parameters literally named PATH and IFS"
ENV_COLLISION_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$ENV_COLLISION_HOOK_ID/execute" "$MASTER_KEY" \
    '{"parameters":{"PATH":"not-a-real-path","IFS":"X"}}'
check "200" "execute with attacker-chosen PATH and IFS parameter values"
check_jq ".status" "SUCCESS" "the script ran to completion — the real PATH was not clobbered into unusability"
check_jq ".parameters.PATH" "not-a-real-path" "the supplied PATH parameter value is recorded as-is"
check_jq ".parameters.IFS" "X" "the supplied IFS parameter value is recorded as-is"

check_stdout_contains "SYS_PATH:$PATH" \
    "the interpreter's own \$PATH is untouched — HOOK_PARAM_PATH is a distinct variable, never PATH itself"
check_stdout_contains "SYS_IFS_WORDCOUNT:3" \
    "the interpreter's own \$IFS still splits words normally — HOOK_PARAM_IFS never touches it"
check_stdout_contains "PARAM_PATH:[not-a-real-path]" \
    "the PATH parameter's value reaches the script as HOOK_PARAM_PATH, not as PATH"
check_stdout_contains "PARAM_IFS:[X]" \
    "the IFS parameter's value reaches the script as HOOK_PARAM_IFS, not as IFS"

# ── 52. WebUI subpath-agnostic API resolution ───────────────────────────────

log_section "52. WebUI Subpath-Agnostic API Resolution"

# Same constraint as §35: no JS runtime and no headless browser here, so a reverse-proxy subpath
# deployment (Traefik `PathPrefix('/hook_executor')`, with or without a trailing slash, with or
# without the prefix stripped before forwarding upstream) cannot be driven end to end. What can be
# pinned is that the SPA has exactly one way of computing each of two genuinely different paths —
# where a request is *sent* (browser-relative, so it reaches this page's own proxy mount) and what
# gets *signed* (the daemon's own view of its path, which a prefix-stripping proxy makes different)
# — rather than the single hardcoded `/api` this section exists because of.

# The old failure mode: a fixed absolute base that ignores wherever the page itself was loaded from,
# and escapes any subpath a reverse proxy put it under.
if grep -qF "this.apiBase = '/api'" "$SPA_JS"; then
    check_local "hardcoded" "derived" "static/app.js no longer hardcodes a fixed /api base"
else
    check_local "derived" "derived" "static/app.js no longer hardcodes a fixed /api base"
fi

# requestBase: derived from window.location.pathname, so it inherits whatever prefix the browser
# actually loaded this page under, with no configuration.
if grep -qF 'window.location.pathname' "$SPA_JS" && grep -qF 'static deriveRequestBase()' "$SPA_JS"; then
    check_local "present" "present" "requestBase is derived from the page's own location"
else
    check_local "missing" "present" "requestBase is derived from the page's own location"
fi

# signingBase: independently overridable, because a prefix-stripping proxy makes it genuinely
# different from requestBase and no amount of browser-side introspection can discover it.
if grep -qF 'static normalizeBasePath(raw)' "$SPA_JS" && grep -qF 'setApiBaseOverride(raw)' "$SPA_JS"; then
    check_local "present" "present" "signingBase has its own override, independent of requestBase"
else
    check_local "missing" "present" "signingBase has its own override, independent of requestBase"
fi

# The two must actually be used where it matters: fetch() sent to requestBase, the signature
# computed over signingBase — never the reverse, and never the same variable doing both jobs.
if grep -qF 'fetch(requestPath' "$SPA_JS" && grep -qF 'this.signer.headers(method, signedPath' "$SPA_JS"; then
    check_local "split" "split" "the request target and the signed path are built from different bases"
else
    check_local "unified" "split" "the request target and the signed path are built from different bases"
fi

# The login form carries the override control, and app.js actually reads it before the very first
# (already-signed) request a session makes.
if grep -qF 'id="login-api-base"' "$SPA_HTML"; then
    check_local "present" "present" "index.html carries the API base path override field"
else
    check_local "missing" "present" "index.html carries the API base path override field"
fi
if grep -qF "this.setApiBaseOverride(document.getElementById('login-api-base').value)" "$SPA_JS"; then
    check_local "wired" "wired" "the override is applied before login()'s first signed request"
else
    check_local "unwired" "wired" "the override is applied before login()'s first signed request"
fi

# And the daemon itself still serves the (now-modified) static files without incident — the fix is
# purely client-side, so this pins that nothing on the serving path regressed alongside it.
api_call GET "/"
check "200" "the index page still serves"
api_call GET "/app.js"
check "200" "the modified app.js still serves"
check_not_contains "this.apiBase = '/api'" \
    "the served app.js response is the fixed file, not a stale cached copy of the old hardcoded base"

# ── 53. Global settings, bearer-only keys, independent regeneration & sample payloads ──────

log_section "53. Bearer-Only Keys, Independent Regenerate-Key/Secret & Sample Payloads"

# --- Standard API Key Only Mode: a key can be created with no signing secret at all ---
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Bearer Only Key","generate_signing_secret":false}'
check "200" "a key can be created with generate_signing_secret:false"
check_jq ".key_id" "null" "no key_id is minted for a bearer-only key"
check_jq ".signing_secret" "null" "no signing secret is minted for a bearer-only key"
BEARER_ONLY_ID=$(echo "$RESP_BODY" | jq -r '.id')
BEARER_ONLY_KEY=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call GET "/api/auth/me" "$BEARER_ONLY_KEY"
check "200" "the bearer-only key authenticates with no signature at all"

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Escalated Bearer Only","can_manage_keys":true,"generate_signing_secret":false}'
check "400" "can_manage_keys always requires a signing secret — generate_signing_secret:false is refused for it"

# --- Independent regenerate-key / regenerate-secret endpoints (distinct from the existing
# both-halves /rotate) — target holds can_manage_keys so every request against it is mandatorily
# signed, which lets each regeneration be proven by which half of the credential pair still works ---
api_call POST "/api/keys" "$MASTER_KEY" '{"name":"Regen Target","can_manage_keys":true}'
check "200" "create a can_manage_keys target key for the regeneration endpoints"
REGEN_ID=$(echo "$RESP_BODY" | jq -r '.id')
REGEN_BEARER=$(echo "$RESP_BODY" | jq -r '.plaintext_key')
REGEN_SECRET=$(echo "$RESP_BODY" | jq -r '.signing_secret')
register_manager_key "$REGEN_BEARER" "$REGEN_SECRET"

api_call GET "/api/auth/me" "$REGEN_BEARER"
check "200" "the original bearer+secret pair authenticates before any regeneration"

api_call POST "/api/keys/$REGEN_ID/regenerate-key" "$MASTER_KEY"
check "200" "regenerate-key succeeds"
check_true '(.plaintext_key | length) > 10' "a new plaintext bearer key is returned"
NEW_BEARER=$(echo "$RESP_BODY" | jq -r '.plaintext_key')

api_call GET "/api/auth/me" "$REGEN_BEARER"
check "401" "the old bearer key no longer authenticates once its bearer half is regenerated"

register_manager_key "$NEW_BEARER" "$REGEN_SECRET"
api_call GET "/api/auth/me" "$NEW_BEARER"
check "200" "the new bearer key, signed with the UNTOUCHED original secret, authenticates — regenerate-key leaves the signing pair alone"

api_call POST "/api/keys/$REGEN_ID/regenerate-secret" "$MASTER_KEY"
check "200" "regenerate-secret succeeds"
check_true '(.signing_secret | length) > 10' "a new signing secret is returned"
NEW_SECRET=$(echo "$RESP_BODY" | jq -r '.signing_secret')

next_sign_ts
OLD_SIG=$(sign_canonical "$REGEN_SECRET" "GET" "/api/auth/me" "$NEXT_SIGN_TS" "")
OLD_SECRET_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "X-API-Key: $NEW_BEARER" -H "X-Timestamp: $NEXT_SIGN_TS" -H "X-Signature-256: sha256=$OLD_SIG" \
    "$BASE_URL/api/auth/me")
check_local "$OLD_SECRET_STATUS" "401" "the old signing secret no longer authenticates once regenerate-secret runs"

register_manager_key "$NEW_BEARER" "$NEW_SECRET"
api_call GET "/api/auth/me" "$NEW_BEARER"
check "200" "the UNCHANGED bearer key, now signed with the newly regenerated secret, authenticates — regenerate-secret leaves the bearer half alone"

api_call GET "/api/auth/me" "$MASTER_KEY"
MASTER_ID=$(echo "$RESP_BODY" | jq -r '.id')
api_call POST "/api/keys/$MASTER_ID/regenerate-key" "$MASTER_KEY"
check "403" "the master key itself refuses regenerate-key (lifecycle-protected, same as rotate/delete)"
api_call POST "/api/keys/$MASTER_ID/regenerate-secret" "$MASTER_KEY"
check "403" "the master key itself refuses regenerate-secret too"

# --- Hook sample_payload_json: validated against the hook's own declared parameters ---
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"sample_payload_hook",script_path:$p,parameters:[{param_key:"target",is_required:true}],sample_payload_json:"{\"target\":\"1.2.3.4\"}"}')"
check "200" "a sample payload naming every declared parameter is accepted"
SAMPLE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')
check_jq ".sample_payload_json" '{"target":"1.2.3.4"}' "the sample payload is stored and returned verbatim"

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"sample_payload_malformed",script_path:$p,parameters:[{param_key:"target",is_required:true}],sample_payload_json:"{not json"}')"
check "400" "malformed JSON in sample_payload_json is rejected at creation time"

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"sample_payload_missing_key",script_path:$p,parameters:[{param_key:"target",is_required:true}],sample_payload_json:"{\"wrong_key\":\"nope\"}"}')"
check "400" "a sample payload missing a declared parameter key is rejected"
check_true '.error | contains("target")' "the error names the missing declared parameter"

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$ECHO_SCRIPT" '{name:"sample_payload_array",script_path:$p,sample_payload_json:"[1,2,3]"}')"
check "400" "a non-object top-level sample payload is rejected"

api_call PUT "/api/hooks/$SAMPLE_HOOK_ID" "$MASTER_KEY" '{"sample_payload_json":"{\"still_wrong\":\"x\"}"}'
check "400" "updating a hook to a sample payload that no longer names its declared parameters is rejected the same way"

# --- Execution history: acting API key is named, and the new api_key/since/until filters work ---
api_call POST "/api/hooks/$SAMPLE_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"target":"filter-probe"}}'
check "200" "run the sample-payload hook once, as Master, to anchor the new execution filters"

api_call GET "/api/executions?hook=sample_payload_hook&limit=5" "$MASTER_KEY"
check "200" "list executions for the sample-payload hook"
check_jq ".[0].api_key_name" "System Master" "the acting key's name is denormalized onto the execution record"

api_call GET "/api/executions?api_key=System+Master&hook=sample_payload_hook&limit=5" "$MASTER_KEY"
check "200" "filter execution history by acting API key name"
check_true 'length >= 1' "the Master-run execution is found by its acting key's name"

api_call GET "/api/executions?api_key=no-such-key-anywhere&limit=5" "$MASTER_KEY"
check "200" "an unmatched api_key filter is accepted"
check_true 'length == 0' "...and returns no rows, not everything"

EXEC_SINCE_BOUNDARY=$(date -u -d '1 hour' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+1H +%Y-%m-%dT%H:%M:%SZ)
api_call GET "/api/executions?since=$EXEC_SINCE_BOUNDARY&limit=5" "$MASTER_KEY"
check "200" "an execution-history since filter one hour in the future is accepted"
check_true 'length == 0' "...and correctly excludes everything that already happened"

api_call GET "/api/executions?until=$EXEC_SINCE_BOUNDARY&hook=sample_payload_hook&limit=5" "$MASTER_KEY"
check "200" "the same boundary as until instead includes the already-run execution"
check_true 'length >= 1' "the probe execution is found under until"

api_call GET "/api/executions?since=not-a-timestamp" "$MASTER_KEY"
check "400" "a malformed since on execution history is refused rather than silently ignored"

# --- Audit logs: the new api_key filter ---
api_call GET "/api/audit-logs?api_key=System+Master&action=HOOK_CREATE&limit=50" "$MASTER_KEY"
check "200" "filter audit logs by the acting API key's name"
check_true 'length >= 1' "Master's own HOOK_CREATE entries are found by acting key name"

api_call GET "/api/audit-logs?api_key=no-such-key-anywhere&limit=5" "$MASTER_KEY"
check "200" "an unmatched audit-log api_key filter is accepted"
check_true 'length == 0' "...and returns no rows"

api_call DELETE "/api/hooks/$SAMPLE_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "clean up the sample-payload probe hook"
api_call DELETE "/api/keys/$REGEN_ID" "$MASTER_KEY"
check "204" "clean up the regen-target key"
api_call DELETE "/api/keys/$BEARER_ONLY_ID" "$MASTER_KEY"
check "204" "clean up the bearer-only key"

# ── 54. args_template: templated argument-vector substitution ──────────────

log_section "54. args_template — Templated Argument-Vector Substitution"

TEMPLATE_SCRIPT=$(make_hook_script "args_template_hook.sh" 'echo "argv:$1|$2"')

# --- A template referencing a parameter not declared in the same request is accepted at creation
# — the WebUI's create flow has no parameter-declaring fields of its own, so a hook's parameters
# are routinely added afterward via the Parameters modal's own endpoints, and requiring every
# `$var` to already be declared in one request would make that ordinary flow fail with a 400
# unrelated to anything the caller actually got wrong. The allowlist discipline is only deferred,
# not abandoned: a dry run against the still-undeclared parameter blocks below. ---
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$TEMPLATE_SCRIPT" '{name:"args_template_undeclared",script_path:$p,parameters:[{param_key:"target_ip",is_required:true}],args_template:"add bad_ip ${target_ip} port ${target_port}"}')"
check "200" "args_template referencing an undeclared parameter is accepted at creation, deferred"
UNDECLARED_TEMPLATE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$UNDECLARED_TEMPLATE_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target_ip":"203.0.113.5"}}'
check "200" "dry run against the still-undeclared template is itself a normal request"
check_true '.would_execute == false' "...but reports it would not actually execute"
check_true '.command == null' "...with no command to show, since the template could not resolve"
check_true '.blocking_reason | contains("target_port")' "the blocking reason names the undeclared parameter"

api_call DELETE "/api/hooks/$UNDECLARED_TEMPLATE_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "clean up the deferred-validation probe hook"

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$TEMPLATE_SCRIPT" '{name:"args_template_hook",script_path:$p,parameters:[{param_key:"target_ip",is_required:true},{param_key:"port",default_value:"443",is_required:true}],args_template:"add bad_ip ${target_ip}:$port"}')"
check "200" "a template naming only declared parameters is accepted"
check_jq ".args_template" 'add bad_ip ${target_ip}:$port' "the template is stored and returned verbatim"
TEMPLATE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

# --- Updating to reference an undeclared variable is refused the same way ---
api_call PUT "/api/hooks/$TEMPLATE_HOOK_ID" "$MASTER_KEY" '{"args_template":"add ${nonexistent}"}'
check "400" "updating to reference an undeclared parameter is refused"

# --- Dry run: the real command preview reflects the substituted template, both syntaxes ---
api_call POST "/api/hooks/$TEMPLATE_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target_ip":"10.12.8.93"}}'
check "200" "dry run against the templated hook succeeds"
check_true '.would_execute' "the template resolves with the required parameter supplied"
check_jq ".command.args | join(\",\")" "add,bad_ip,10.12.8.93:443" \
    "positional args are the substituted template, not the bare declared-parameter list"

# --- Execute: the script actually receives the substituted, templated argv ---
api_call POST "/api/hooks/$TEMPLATE_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"target_ip":"10.12.8.93"}}'
check "200" "execute the templated hook for real"
# check_jq's own `actual=$(...)` capture strips trailing newlines regardless of the JSON string's
# real content, so the expected value here must be newline-free too, matching that extraction.
check_jq ".stdout" "argv:add|bad_ip" "the script received the templated positional arguments"

# --- An args_template referencing a parameter with no resolved value blocks, dry run and real ---
api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$TEMPLATE_SCRIPT" '{name:"args_template_optional_gap",script_path:$p,parameters:[{param_key:"opt",is_required:false}],args_template:"run ${opt}"}')"
check "200" "create a hook whose template references an optional, undefaulted parameter"
GAP_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$GAP_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{}}'
check "200" "dry run still succeeds as a request"
check_true '.would_execute == false' "but reports it would not execute"
check_true '.command == null' "no command can be shown when the template cannot be resolved"
check_true '.blocking_reason | contains("opt")' "the reason names the unresolved variable"

api_call POST "/api/hooks/$GAP_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{}}'
check "400" "a real execution refuses rather than silently dropping the variable"

# --- A resolved value containing a forbidden character blocks too ---
api_call POST "/api/hooks/$TEMPLATE_HOOK_ID/test" "$MASTER_KEY" \
    '{"parameters":{"target_ip":"safe; rm -rf /"}}'
check "200" "dry run accepts the request"
check_true '.would_execute == false' "but blocks on the forbidden character"

api_call POST "/api/hooks/$TEMPLATE_HOOK_ID/execute" "$MASTER_KEY" \
    '{"parameters":{"target_ip":"safe; rm -rf /"}}'
check "400" "the real execution is refused the same way"

# --- Clearing the template (empty string) reverts to plain positional arguments ---
api_call PUT "/api/hooks/$TEMPLATE_HOOK_ID" "$MASTER_KEY" '{"args_template":""}'
check "200" "clearing args_template with an empty string succeeds"
check_jq ".args_template" "null" "the template is gone"
api_call POST "/api/hooks/$TEMPLATE_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target_ip":"10.12.8.93"}}'
check_jq ".command.args | join(\",\")" "10.12.8.93,443" \
    "with no template, positional args are back to the bare declared-parameter list in order"

for CLEANUP_ID in "$TEMPLATE_HOOK_ID" "$GAP_HOOK_ID"; do
    api_call DELETE "/api/hooks/$CLEANUP_ID?hard=true" "$MASTER_KEY"
    check "204" "clean up an args_template probe hook"
done

# --- A real Python argparse script, not just /bin/sh's bare $1/$2 — proves flag-style literal
# tokens (--target, --port) survive untouched alongside the substituted $var/${var} values, since
# args_template is plain whitespace tokenization, nothing shell/interpreter-specific. Skipped, not
# failed, on a host with no python3 — the same treatment §19 gives an absent openssl. ---
if command -v python3 >/dev/null 2>&1; then
    PYTHON_HOOK_SCRIPT="$HOOK_DIR/ban_argparse.py"
    cat > "$PYTHON_HOOK_SCRIPT" <<'PYEOF'
#!/usr/bin/env python3
import argparse
p = argparse.ArgumentParser()
p.add_argument('--target', required=True)
p.add_argument('--port', required=True)
p.add_argument('--dry-run', action='store_true')
args = p.parse_args()
print(f"banned target={args.target} port={args.port} dry_run={args.dry_run}")
PYEOF
    chmod 755 "$PYTHON_HOOK_SCRIPT"

    api_call POST "/api/hooks" "$MASTER_KEY" \
        "$(jq -nc --arg p "$PYTHON_HOOK_SCRIPT" '{name:"argparse_hook",script_path:$p,parameters:[{param_key:"target_ip",is_required:true},{param_key:"port",default_value:"443",is_required:true}],args_template:"--target ${target_ip} --port $port --dry-run"}')"
    check "200" "create a hook wrapping a real python argparse script"
    PYTHON_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

    api_call POST "/api/hooks/$PYTHON_HOOK_ID/test" "$MASTER_KEY" '{"parameters":{"target_ip":"203.0.113.9"}}'
    check "200" "dry run against the argparse hook succeeds"
    check_jq ".command.args | join(\",\")" "--target,203.0.113.9,--port,443,--dry-run" \
        "flag-style literal tokens survive untouched alongside the substituted values"

    api_call POST "/api/hooks/$PYTHON_HOOK_ID/execute" "$MASTER_KEY" '{"parameters":{"target_ip":"203.0.113.9"}}'
    check "200" "execute the argparse hook for real"
    check_jq ".status" "SUCCESS" "the real python interpreter actually parsed the substituted flags"
    check_jq ".stdout" "banned target=203.0.113.9 port=443 dry_run=True" "the script's own output confirms it received and parsed the substituted flags"

    api_call DELETE "/api/hooks/$PYTHON_HOOK_ID?hard=true" "$MASTER_KEY"
    check "204" "clean up the argparse probe hook"
else
    skip "§54 python argparse args_template check: python3 not found on PATH"
fi

# ── 55. Edge-Case / Boundary / Security E2E ──────────────────────────────────

log_section "55. Edge-Case / Boundary / Security E2E"

# 55a. Deleted-key audit snapshot search (by name AND by prefix) + inclusive `until` boundary.
create_scoped_key "EphemeralKey" ',"can_manage_hooks":true'
EPHEMERAL_KEY="$CREATED_KEY"
EPHEMERAL_ID="$CREATED_ID"
EPHEMERAL_PREFIX="${EPHEMERAL_KEY:0:8}"

EPH_NOOP_SCRIPT=$(make_hook_script "ephemeral_audit_noop.sh" 'echo "ephemeral"')
api_call POST "/api/hooks" "$EPHEMERAL_KEY" \
    "$(jq -nc --arg p "$EPH_NOOP_SCRIPT" '{name:"ephemeral_audit_probe_hook",script_path:$p}')"
check "200" "#55a EphemeralKey performs a mutating action (POST /api/hooks) recorded in audit_logs"
EPH_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call DELETE "/api/hooks/$EPH_HOOK_ID" "$EPHEMERAL_KEY"
check "204" "#55a EphemeralKey soft-deletes its probe hook (records HOOK_DELETE in audit_logs)"

api_call DELETE "/api/hooks/$EPH_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "#55a Master hard-deletes the probe hook so EphemeralKey owns no resources"

api_call DELETE "/api/keys/$EPHEMERAL_ID" "$MASTER_KEY"
check "204" "#55a Master deletes EphemeralKey (ON DELETE SET NULL on audit_logs.api_key_id)"

api_call GET "/api/audit-logs?api_key=EphemeralKey" "$MASTER_KEY"
check "200" "#55a GET /api/audit-logs?api_key=EphemeralKey (by name) after key deletion"
check_true 'length >= 2 and all(.[]; .api_key_name == "EphemeralKey" and .api_key_id == null)' \
    "#55a deleted key's audit entries are still found by name snapshot with api_key_id=null"

api_call GET "/api/audit-logs?api_key=$EPHEMERAL_PREFIX" "$MASTER_KEY"
check "200" "#55a GET /api/audit-logs?api_key=<prefix> (by prefix) after key deletion"
check_true "length >= 2 and all(.[]; .api_key_prefix == \"$EPHEMERAL_PREFIX\" and .api_key_name == \"EphemeralKey\")" \
    "#55a deleted key's audit entries are still found by prefix snapshot"

EPH_AUDIT_ID=$(echo "$RESP_BODY" | jq -r '.[0].id')
EPH_AUDIT_TS=$(echo "$RESP_BODY" | jq -r '.[0].timestamp')
EPH_AUDIT_RFC3339="${EPH_AUDIT_TS%Z}Z"
api_call GET "/api/audit-logs?api_key=EphemeralKey&until=$EPH_AUDIT_RFC3339" "$MASTER_KEY"
check "200" "#55a GET /api/audit-logs with exact until boundary succeeds"
check_true "any(.[]; .id == \"$EPH_AUDIT_ID\")" \
    "#55a /api/audit-logs 'until' boundary is inclusive (<= includes row at exact timestamp)"

# 55b. Settings parity: GET /api/settings contains integer audit_log_count (>= 1).
api_call GET "/api/settings" "$MASTER_KEY"
check "200" "#55b GET /api/settings returns 200"
check_true '(.audit_log_count | type == "number") and (.audit_log_count == (.audit_log_count | floor)) and (.audit_log_count >= 1)' \
    "#55b GET /api/settings contains integer audit_log_count >= 1"

# 55c. Process-group timeout isolation (kill_process_group sans unsafe).
PG_PIDFILE="$WORK_DIR/pg_grandchild.pid"
rm -f "$PG_PIDFILE"
PG_TIMEOUT_SCRIPT=$(make_hook_script "pg_timeout_isolation.sh" "sleep 60 >/dev/null 2>&1 &
echo \$! > \"$PG_PIDFILE\"
sleep 60")

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$PG_TIMEOUT_SCRIPT" '{name:"pg_timeout_isolation_hook",script_path:$p,default_timeout_seconds:1}')"
check "200" "#55c register hook spawning background child with default_timeout_seconds=1"
PG_TIMEOUT_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

api_call POST "/api/hooks/$PG_TIMEOUT_HOOK_ID/execute" "$MASTER_KEY" '{}'
check "200" "#55c execute hook that times out after 1s"
check_jq ".status" "TIMEOUT" "#55c execution times out cleanly (status=TIMEOUT)"
check_jq ".exit_code" "137" "#55c execution records SIGKILL exit_code 137"

GRANDCHILD_PID="$(tr -d ' \n\r' < "$PG_PIDFILE" 2>/dev/null || true)"
if [ -n "$GRANDCHILD_PID" ] && [[ "$GRANDCHILD_PID" =~ ^[0-9]+$ ]]; then
    check_local "recorded" "recorded" "#55c background child PID ($GRANDCHILD_PID) was written to pidfile"
else
    check_local "${GRANDCHILD_PID:-empty}" "recorded" "#55c background child PID was written to pidfile"
fi

for _ in $(seq 1 15); do
    if [ -n "$GRANDCHILD_PID" ] && ! kill -0 "$GRANDCHILD_PID" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if [ -n "$GRANDCHILD_PID" ] && ! kill -0 "$GRANDCHILD_PID" 2>/dev/null; then
    check_local "dead" "dead" "#55c background grandchild process ($GRANDCHILD_PID) is dead (! kill -0) after timeout"
else
    [ -n "$GRANDCHILD_PID" ] && kill -9 "$GRANDCHILD_PID" 2>/dev/null || true
    check_local "leaked" "dead" "#55c background grandchild process ($GRANDCHILD_PID) is dead (! kill -0) after timeout"
fi

api_call DELETE "/api/hooks/$PG_TIMEOUT_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "#55c clean up pg_timeout_isolation_hook"

# 55d. Concurrency limit (max_concurrent_jobs = 1): limit enforcement (429) and clean recovery.
CONC_READY_FILE="$WORK_DIR/conc_edge_started"
rm -f "$CONC_READY_FILE"
CONC_EDGE_SCRIPT=$(make_hook_script "conc_edge_hook.sh" "touch \"$CONC_READY_FILE\"
sleep 2
echo \"slot-released\"")

api_call POST "/api/hooks" "$MASTER_KEY" \
    "$(jq -nc --arg p "$CONC_EDGE_SCRIPT" '{name:"conc_edge_budget_hook",script_path:$p,default_timeout_seconds:15}')"
check "200" "#55d register hook for max_concurrent_jobs=1 enforcement test"
CONC_EDGE_HOOK_ID=$(echo "$RESP_BODY" | jq -r '.id')

create_scoped_key "EdgeConcurrencyOneKey" ',"max_concurrent_jobs":1'
CONC_EDGE_KEY="$CREATED_KEY"
CONC_EDGE_KEY_ID="$CREATED_ID"

api_call POST "/api/keys/$CONC_EDGE_KEY_ID/permissions" "$MASTER_KEY" \
    "{\"hook_id\":\"$CONC_EDGE_HOOK_ID\",\"can_execute\":true,\"can_manage\":false}"
check "200" "#55d grant EdgeConcurrencyOneKey can_execute on conc_edge_budget_hook"

curl -s -o "$WORK_DIR/conc_edge_bg_body" -w "%{http_code}" -X POST \
    -H "X-API-Key: $CONC_EDGE_KEY" -H "Content-Type: application/json" -d '{}' \
    "$BASE_URL/api/hooks/$CONC_EDGE_HOOK_ID/execute" > "$WORK_DIR/conc_edge_bg_status" &
CONC_BG_PID=$!

CONC_IN_FLIGHT=0
for _ in $(seq 1 40); do
    if [ -f "$CONC_READY_FILE" ]; then
        CONC_IN_FLIGHT=1
        break
    fi
    sleep 0.05
done
check_local "$CONC_IN_FLIGHT" "1" "#55d first hook run is in flight holding the sole concurrency slot"

api_call POST "/api/hooks/$CONC_EDGE_HOOK_ID/execute" "$CONC_EDGE_KEY" '{}'
check "429" "#55d concurrent hook run exceeding max_concurrent_jobs=1 is rejected with 429"

wait "$CONC_BG_PID" 2>/dev/null || true
check_local "$(cat "$WORK_DIR/conc_edge_bg_status" 2>/dev/null)" "200" \
    "#55d first in-flight hook run completes with HTTP 200"

api_call POST "/api/hooks/$CONC_EDGE_HOOK_ID/execute" "$CONC_EDGE_KEY" '{}'
check "200" "#55d subsequent hook run succeeds after the in-flight job completes and releases its permit"
check_jq ".status" "SUCCESS" "#55d recovery execution succeeds cleanly"
check_stdout_contains "slot-released" "#55d recovery execution output matches expected stdout"

api_call DELETE "/api/keys/$CONC_EDGE_KEY_ID" "$MASTER_KEY"
check "204" "#55d clean up EdgeConcurrencyOneKey"
api_call DELETE "/api/hooks/$CONC_EDGE_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "#55d clean up conc_edge_budget_hook"

# ── 56. Storage, HMAC, Extractor & SSH Boundaries ──────────────────────────────

log_section "56. Storage, HMAC, Extractor & SSH Boundaries"

# Give the storage probes distinct endings and read them back through fresh database queries.
BOUNDARY_IPS=$(jq -nr '[range(1; 33) | "198.51.100.\(.)/32"] + ["203.0.113.254/32"] | join(", ")')
printf -v BOUNDARY_COMPONENT '%*s' 160 ''
BOUNDARY_COMPONENT=${BOUNDARY_COMPONENT// /x}
BOUNDARY_SCRIPT="$HOOK_DIR/$BOUNDARY_COMPONENT/${BOUNDARY_COMPONENT}y/run.sh"
mkdir -p "$(dirname "$BOUNDARY_SCRIPT")"
printf '#!/bin/sh\necho boundary-ok\n' > "$BOUNDARY_SCRIPT"
chmod 755 "$BOUNDARY_SCRIPT"
BOUNDARY_CANONICAL="$BOUNDARY_COMPONENT:${BOUNDARY_COMPONENT}y:{method}:{path}:{timestamp}:{body}"
BOUNDARY_ARGS="$BOUNDARY_COMPONENT ${BOUNDARY_COMPONENT}z"
BOUNDARY_HOOK_BODY=$(jq -nc --arg path "$BOUNDARY_SCRIPT" --arg canonical "$BOUNDARY_CANONICAL" \
    --arg args "$BOUNDARY_ARGS" \
    '{name:"section56_storage_hook",script_path:$path,canonical_template:$canonical,args_template:$args}')

api_call POST "/api/keys" "$MASTER_KEY" \
    "$(jq -nc --arg ips "$BOUNDARY_IPS" '{name:"Section 56 Storage Key",bound_ips:$ips,can_manage_hooks:true}')"
check "200" "#56 create key with a bound_ips list over 300 characters"
BOUNDARY_KEY_ID=$(jq -r '.id' <<< "$RESP_BODY")
BOUNDARY_KEY=$(jq -r '.plaintext_key' <<< "$RESP_BODY")
BOUNDARY_SECRET=$(jq -r '.signing_secret' <<< "$RESP_BODY")
api_call GET "/api/keys" "$MASTER_KEY"
check "200" "#56 read persisted key settings"
check_jq ".[] | select(.id == \"$BOUNDARY_KEY_ID\") | .bound_ips" "$BOUNDARY_IPS" \
    "#56 bound_ips round-trips verbatim"

# The admin route preserves specific HMAC errors. Sign the original body, send a modified
# body first, then prove the original still works and its differently cased digest is single-use.
boundary_signed_create() {
    local timestamp="$1" digest="$2" body="$3"
    RESP_STATUS=$(curl -s -o "$RESP_BODY_FILE" -w '%{http_code}' -X POST \
        -H "X-API-Key: $BOUNDARY_KEY" -H 'X-Forwarded-For: 203.0.113.254' \
        -H "X-Timestamp: $timestamp" -H "X-Signature-256: sha256=$digest" \
        -H 'Content-Type: application/json' --data-binary "$body" "$BASE_URL/api/hooks")
    RESP_BODY=$(cat "$RESP_BODY_FILE")
    log "POST /api/hooks (signed) returned $RESP_STATUS"
    print_response_body
}

if [ "$HAVE_OPENSSL" -eq 1 ]; then
    BOUNDARY_TS=$(date +%s)
    BOUNDARY_SIG=$(sign_canonical "$BOUNDARY_SECRET" POST /api/hooks "$BOUNDARY_TS" "$BOUNDARY_HOOK_BODY")
    BOUNDARY_TAMPERED_BODY=$(jq -c '.args_template += " tampered"' <<< "$BOUNDARY_HOOK_BODY")
    boundary_signed_create "$BOUNDARY_TS" "$BOUNDARY_SIG" "$BOUNDARY_TAMPERED_BODY"
    check "401" "#56 reject a modified body with the original signature"
    check_jq '.error' 'Invalid request signature' "#56 modified body fails signature verification"

    boundary_signed_create "$BOUNDARY_TS" "$BOUNDARY_SIG" "$BOUNDARY_HOOK_BODY"
    check "200" "#56 accept the original signed body"
    BOUNDARY_HOOK_ID=$(jq -r '.id' <<< "$RESP_BODY")

    BOUNDARY_SWAPPED_SIG=$(printf '%s' "$BOUNDARY_SIG" | tr 'a-fA-F' 'A-Fa-f')
    check_local "$(if [[ "$BOUNDARY_SIG" != "$BOUNDARY_SWAPPED_SIG" ]]; then echo changed; fi)" \
        "changed" "#56 hex case swap changes the digest spelling"
    boundary_signed_create "$BOUNDARY_TS" "$BOUNDARY_SWAPPED_SIG" "$BOUNDARY_HOOK_BODY"
    check "401" "#56 reject replay with the digest hex case swapped"
    check_true '.error | contains("signature has already been used")' "#56 changed hex case triggers replay detection"

    for BOUNDARY_OFFSET in -310 +310; do
        BOUNDARY_SKEW_TS=$(($(date +%s) + BOUNDARY_OFFSET))
        BOUNDARY_SKEW_SIG=$(sign_canonical "$BOUNDARY_SECRET" POST /api/hooks "$BOUNDARY_SKEW_TS" "$BOUNDARY_HOOK_BODY")
        boundary_signed_create "$BOUNDARY_SKEW_TS" "$BOUNDARY_SKEW_SIG" "$BOUNDARY_HOOK_BODY"
        check "401" "#56 reject a valid signature with ${BOUNDARY_OFFSET}s timestamp skew"
        check_true '.error | contains("outside the permitted 300s window")' "#56 timestamp window caused the refusal"
    done
else
    skip "§56 HMAC replay, skew and body checks: openssl not found on PATH"
    api_call POST "/api/hooks" "$MASTER_KEY" "$BOUNDARY_HOOK_BODY"
    check "200" "#56 create hook with long templates and script path"
    BOUNDARY_HOOK_ID=$(jq -r '.id' <<< "$RESP_BODY")
fi

api_call GET "/api/hooks/$BOUNDARY_HOOK_ID" "$MASTER_KEY"
check "200" "#56 read persisted hook settings"
check_jq '.canonical_template' "$BOUNDARY_CANONICAL" "#56 canonical_template over 300 characters round-trips verbatim"
check_jq '.args_template' "$BOUNDARY_ARGS" "#56 args_template over 300 characters round-trips verbatim"
check_jq '.script_path' "$BOUNDARY_SCRIPT" "#56 script_path over 300 characters round-trips verbatim"

envelope_call GET "/api/ssh-credentials/not-a-uuid" "$MASTER_KEY"
check_envelope "400" "#56 malformed SSH credential UUID returns a JSON error"
check_true '.error | type == "string" and length > 0' "#56 UUID error is a non-empty string"
envelope_call POST "/api/hooks" "$MASTER_KEY" "$(jq -c '.unexpected_field = true' <<< "$BOUNDARY_HOOK_BODY")"
check_envelope "422" "#56 unknown hook field returns a JSON error"
check_true '.error | type == "string" and contains("unknown field") and contains("unexpected_field")' \
    "#56 unknown field is named in the error"

# A valid JSON object, exactly one byte over 3 MiB, exercises the typed JSON extractor.
BOUNDARY_OVERSIZED="$WORK_DIR/section56_oversized.json"
BOUNDARY_OVERSIZED_BYTES=$((3 * 1024 * 1024 + 1))
jq -nj --argjson bytes "$BOUNDARY_OVERSIZED_BYTES" '"{}" + (" " * ($bytes - 2))' > "$BOUNDARY_OVERSIZED"
check_local "$(wc -c < "$BOUNDARY_OVERSIZED" | tr -d '[:space:]')" "$BOUNDARY_OVERSIZED_BYTES" \
    "#56 oversized JSON fixture is exactly one byte over the limit"
envelope_call POST "/api/hooks" "$MASTER_KEY" "@$BOUNDARY_OVERSIZED"
check_envelope "413" "#56 typed JSON body one byte over the limit returns a JSON error"
check_true '.error | type == "string" and length > 0' "#56 oversized-body error is a non-empty string"

BOUNDARY_CREDENTIAL_NAME="section56_ssh_credential"
BOUNDARY_TARGET_NAME="section56_ssh_target"
BOUNDARY_CREDENTIAL_BODY=$(jq -nc --arg name "$BOUNDARY_CREDENTIAL_NAME" \
    '{name:$name,auth_type:"PASSWORD",password:"section56-fixture"}')
api_call POST "/api/ssh-credentials" "$MASTER_KEY" "$(jq -c '.name = " "' <<< "$BOUNDARY_CREDENTIAL_BODY")"
check "400" "#56 reject blank SSH credential name on create"
check_true '.error | contains("name")' "#56 credential validation names the invalid field"
api_call POST "/api/ssh-credentials" "$MASTER_KEY" "$BOUNDARY_CREDENTIAL_BODY"
check "200" "#56 create SSH credential"
BOUNDARY_CREDENTIAL_ID=$(jq -r '.id' <<< "$RESP_BODY")
BOUNDARY_CREDENTIAL_PATH="/api/ssh-credentials/$BOUNDARY_CREDENTIAL_ID"
api_call PUT "$BOUNDARY_CREDENTIAL_PATH" "$MASTER_KEY" '{"name":""}'
check "400" "#56 reject empty SSH credential name on update"
api_call PUT "$BOUNDARY_CREDENTIAL_PATH" "$MASTER_KEY" '{"password":"section56-replacement"}'
check "200" "#56 update SSH credential"
api_call GET "$BOUNDARY_CREDENTIAL_PATH" "$MASTER_KEY"
check "200" "#56 read SSH credential after update"
check_true ".name == \"$BOUNDARY_CREDENTIAL_NAME\" and .has_password == true and (has(\"password\") | not)" \
    "#56 credential keeps its name and only exposes secret presence"

BOUNDARY_TARGET_BODY=$(jq -nc --arg name "$BOUNDARY_TARGET_NAME" --arg credential "$BOUNDARY_CREDENTIAL_ID" \
    '{name:$name,credential_id:$credential,host:"127.0.0.1",username:"section56"}')
for BOUNDARY_INVALID_TARGET in '{"name":" "}' '{"port":0}' '{"port":65536}' '{"host_key_fingerprint":"SHA256:invalid!"}'; do
    api_call POST "/api/ssh-targets" "$MASTER_KEY" \
        "$(jq -c --argjson invalid "$BOUNDARY_INVALID_TARGET" '. + $invalid' <<< "$BOUNDARY_TARGET_BODY")"
    check "400" "#56 reject SSH target create with $BOUNDARY_INVALID_TARGET"
done

api_call POST "/api/ssh-targets" "$MASTER_KEY" "$BOUNDARY_TARGET_BODY"
check "200" "#56 create an unpinned SSH target"
BOUNDARY_TARGET_ID=$(jq -r '.id' <<< "$RESP_BODY")
BOUNDARY_TARGET_PATH="/api/ssh-targets/$BOUNDARY_TARGET_ID"
for BOUNDARY_INVALID_TARGET in '{"name":""}' '{"port":0}' '{"port":65536}' '{"host_key_fingerprint":"SHA256:invalid!"}'; do
    api_call PUT "$BOUNDARY_TARGET_PATH" "$MASTER_KEY" "$BOUNDARY_INVALID_TARGET"
    check "400" "#56 reject SSH target update with $BOUNDARY_INVALID_TARGET"
done
api_call PUT "$BOUNDARY_TARGET_PATH" "$MASTER_KEY" '{"port":65535}'
check "200" "#56 update SSH target to the maximum valid port"
api_call GET "$BOUNDARY_TARGET_PATH" "$MASTER_KEY"
check "200" "#56 read SSH target after update"
check_true ".name == \"$BOUNDARY_TARGET_NAME\" and .port == 65535 and .host_key_fingerprint == null" \
    "#56 target retains its name, valid port and unpinned state"

api_call POST "$BOUNDARY_TARGET_PATH/test-connection" "$MASTER_KEY"
check "200" "#56 unpinned target returns a connectivity result"
check_true '.success == false and (.message | contains("no pinned host key fingerprint"))' \
    "#56 missing host key pin prevents an SSH connection"
api_call DELETE "$BOUNDARY_CREDENTIAL_PATH" "$MASTER_KEY"
check "409" "#56 reject deletion of an SSH credential referenced by a target"
check_true ".error | contains(\"$BOUNDARY_TARGET_NAME\")" "#56 conflict names the referencing target"

api_call DELETE "$BOUNDARY_TARGET_PATH" "$MASTER_KEY"
check "204" "#56 delete the SSH target"
api_call DELETE "$BOUNDARY_CREDENTIAL_PATH" "$MASTER_KEY"
check "204" "#56 delete the SSH credential after removing its target"
for BOUNDARY_RESOURCE in CREDENTIAL TARGET; do
    if [ "$BOUNDARY_RESOURCE" = CREDENTIAL ]; then
        BOUNDARY_AUDIT_NAME="$BOUNDARY_CREDENTIAL_NAME"
        BOUNDARY_AUDIT_ID="$BOUNDARY_CREDENTIAL_ID"
    else
        BOUNDARY_AUDIT_NAME="$BOUNDARY_TARGET_NAME"
        BOUNDARY_AUDIT_ID="$BOUNDARY_TARGET_ID"
    fi
    for BOUNDARY_OPERATION in CREATE UPDATE DELETE; do
        BOUNDARY_ACTION="SSH_${BOUNDARY_RESOURCE}_$BOUNDARY_OPERATION"
        api_call GET "/api/audit-logs?action=$BOUNDARY_ACTION&limit=20" "$MASTER_KEY"
        check "200" "#56 read $BOUNDARY_ACTION audit log"
        check_true "[.[] | select(.action == \"$BOUNDARY_ACTION\" and .target_resource == \"$BOUNDARY_AUDIT_NAME\"
            and (.details | contains(\"${BOUNDARY_AUDIT_ID:0:8}\")))] | length == 1" \
            "#56 exactly one $BOUNDARY_ACTION entry identifies the test resource"
    done
done

api_call DELETE "/api/hooks/$BOUNDARY_HOOK_ID?hard=true" "$MASTER_KEY"
check "204" "#56 clean up the long storage hook"
api_call DELETE "/api/keys/$BOUNDARY_KEY_ID" "$MASTER_KEY"
check "204" "#56 clean up the storage key"
rm -f "$BOUNDARY_OVERSIZED" "$BOUNDARY_SCRIPT"
rmdir "$(dirname "$BOUNDARY_SCRIPT")" "$HOOK_DIR/$BOUNDARY_COMPONENT"
check_local "$(if [[ ! -e "$BOUNDARY_OVERSIZED" && ! -e "$HOOK_DIR/$BOUNDARY_COMPONENT" ]]; then echo removed; fi)" \
    "removed" "#56 temporary payload and script tree are cleaned up"

# Scan both Rust trees for unsafe constructs, including declarations split across lines.
BOUNDARY_UNSAFE_PATTERN='\bunsafe[[:space:]]*(\{|\(|\b(fn|impl|trait|extern)\b)'
if command -v rg >/dev/null 2>&1; then
    rg -n -U --no-ignore -g '*.rs' "$BOUNDARY_UNSAFE_PATTERN" "$PROJECT_ROOT/src" "$PROJECT_ROOT/tests"
else
    grep -rPnz --include='*.rs' "$BOUNDARY_UNSAFE_PATTERN" "$PROJECT_ROOT/src" "$PROJECT_ROOT/tests"
fi
check_local "$?" "1" "#56 no unsafe Rust constructs in src/ or tests/"

# ── Summary ──────────────────────────────────────────────────────────────────

log_section "Summary"
echo -e "$(ts) ${GREEN}Passed: $PASS_COUNT${RESET}   ${RED}Failed: $FAIL_COUNT${RESET}   ${YELLOW}Skipped: $SKIP_COUNT${RESET}" >&2

if [ "$FAIL_COUNT" -gt 0 ]; then
    err "E2E suite FAILED ($FAIL_COUNT failing check(s))."
    exit 1
fi

# A skip is not a failure, but it is not coverage either. Saying so here is the whole point of
# counting them: a run that skipped two sections must not read as identical to one that ran them.
if [ "$SKIP_COUNT" -gt 0 ]; then
    warn "E2E suite PASSED with $SKIP_COUNT skipped section(s) — this run did not exercise everything."
    log "$PASS_COUNT checks succeeded."
    exit 0
fi

log "E2E suite PASSED — all $PASS_COUNT checks succeeded."
exit 0
