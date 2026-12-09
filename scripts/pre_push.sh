#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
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
[ -f Cargo.lock ] || cargo generate-lockfile --quiet
cargo audit --deny warnings
! cargo tree -i chrono >/dev/null 2>&1
bash -n scripts/test_e2e.sh
bash -n scripts/verify_convergence.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
