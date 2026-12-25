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
cargo audit --deny warnings
if tree_out="$(cargo tree -i chrono 2>&1)"; then
    echo "chrono must not appear in dependency graph:" >&2
    printf '%s\n' "$tree_out" >&2
    exit 1
elif [[ "$tree_out" != *"did not match any packages"* ]]; then
    echo "Unexpected error from cargo tree -i chrono:" >&2
    printf '%s\n' "$tree_out" >&2
    exit 1
fi
bash -n scripts/test_e2e.sh
bash -n scripts/verify_convergence.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
