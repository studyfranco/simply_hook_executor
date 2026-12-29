#!/usr/bin/env bash
# Detect changed scopes for Forgejo CI path filtering.
# Fails SAFE (sets rust=true web=true doc_only=false) on workflow_dispatch, tags,
# zero/missing base SHA, shallow/unknown commits, empty diff, or transverse files.
set -euo pipefail

EVENT_NAME="${GITHUB_EVENT_NAME:-push}"
REF="${GITHUB_REF:-}"
BEFORE="${BEFORE_SHA:-}"
BASE="${BASE_SHA:-}"
HEAD="${HEAD_SHA:-${GITHUB_SHA:-HEAD}}"
ZERO_SHA="0000000000000000000000000000000000000000"

emit() {
  local rust="$1" web="$2" doc_only="$3" reason="$4"
  echo "ci-changes: rust=${rust} web=${web} doc_only=${doc_only} (${reason})" >&2
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "rust=${rust}"
      echo "web=${web}"
      echo "doc_only=${doc_only}"
    } >> "$GITHUB_OUTPUT"
  fi
}

# Always run full CI on manual dispatch or release tags.
if [[ "$EVENT_NAME" == "workflow_dispatch" || "$REF" == refs/tags/v* ]]; then
  emit true true false "event=${EVENT_NAME} ref=${REF}"
  exit 0
fi

# Validate HEAD ref.
if [[ "$HEAD" != "HEAD" && ! "$HEAD" =~ ^[0-9a-fA-F]{40}$ ]]; then
  emit true true false "invalid HEAD ref"
  exit 0
fi

DIFF_BASE=""
if [[ "$EVENT_NAME" == "pull_request" ]]; then
  if [[ ! "$BASE" =~ ^[0-9a-fA-F]{40}$ || "$BASE" == "$ZERO_SHA" ]]; then
    emit true true false "missing or invalid pull_request BASE_SHA"
    exit 0
  fi
  DIFF_BASE="$BASE"
else
  if [[ "$BEFORE" == "$ZERO_SHA" ]]; then
    emit true true false "zero BEFORE_SHA (new branch or force push)"
    exit 0
  elif [[ -n "$BEFORE" && "$BEFORE" =~ ^[0-9a-fA-F]{40}$ ]]; then
    DIFF_BASE="$BEFORE"
  elif [[ -z "$BEFORE" ]] && git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
    DIFF_BASE="$(git rev-parse HEAD~1)"
  fi
fi

if [[ -z "$DIFF_BASE" ]] || ! git cat-file -e "${DIFF_BASE}^{commit}" 2>/dev/null; then
  emit true true false "missing or unresolvable diff base"
  exit 0
fi

mapfile -t CHANGED < <(git -c core.quotepath=false diff --name-only "$DIFF_BASE" "$HEAD" -- 2>/dev/null || true)
if [[ "${#CHANGED[@]}" -eq 0 ]]; then
  emit true true false "empty diff output"
  exit 0
fi

rust=false
web=false
non_doc=false

for f in "${CHANGED[@]}"; do
  case "$f" in
    README.md|AGENT.MD|docs/*|*.md|*.MD|*.svg)
      ;;
    *)
      non_doc=true
      ;;
  esac

  case "$f" in
    src/*|tests/*|Cargo.*|.cargo/*|Dockerfile*|scripts/*|.forgejo/workflows/*|.github/workflows/*)
      rust=true
      ;;
  esac

  case "$f" in
    static/*|public/*|frontend/*|*.html|*.css|*.js|tests_blackbox/*|scripts/*|.forgejo/workflows/*|.github/workflows/*)
      web=true
      ;;
  esac
done

# If a non-doc file didn't match a known bucket, fail safe by running Rust CI.
if [[ "$non_doc" == "true" && "$rust" == "false" && "$web" == "false" ]]; then
  rust=true
fi

doc_only=true
if [[ "$non_doc" == "true" || "$rust" == "true" || "$web" == "true" ]]; then
  doc_only=false
fi

emit "$rust" "$web" "$doc_only" "${#CHANGED[@]} changed file(s)"
