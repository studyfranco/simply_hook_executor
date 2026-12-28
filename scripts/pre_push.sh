#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
rm -f Cargo.lock && cargo generate-lockfile --quiet
cargo clippy --all-targets -- -D warnings
cargo test | awk '
    { print }
    /^test result: / {
        summaries++
        if ($0 !~ /; 0 failed; 0 ignored;/) {
            invalid = 1
        }
    }
    END {
        if (!summaries || invalid) {
            print "Cargo tests must report zero failures and zero ignored tests in every suite." > "/dev/stderr"
            exit 1
        }
    }
'
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
for banned in chrono arrow; do
    tree_cmd=(cargo tree --target all -i "$banned")
    if tree_out="$(CARGO_TERM_COLOR=never "${tree_cmd[@]}" 2>&1)"; then
        if [[ "$tree_out" != *"warning: nothing to print."* ]] || grep -Eq "^${banned} v" <<< "$tree_out"; then
            echo "${banned} must not appear in compiled dependency graph:" >&2
            printf '%s\n' "$tree_out" >&2
            exit 1
        fi
    elif [[ "$tree_out" != *"did not match any packages"* ]]; then
        echo "Unexpected error from ${tree_cmd[*]}:" >&2
        printf '%s\n' "$tree_out" >&2
        exit 1
    fi
done
bash -n scripts/test_e2e.sh
bash -n scripts/verify_convergence.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
