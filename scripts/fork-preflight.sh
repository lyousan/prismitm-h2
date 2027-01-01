#!/usr/bin/env bash
# Offline subset of .github/workflows/CI.yml. No public h2spec download.
set -euo pipefail
cd "$(dirname "$0")/.."

case "$*" in
  ""|--quick) ;;
  -h|--help) echo "Usage: $0 [--quick]"; exit 0 ;;
  *) echo "Usage: $0 [--quick]" >&2; exit 2 ;;
esac

export CARGO_NET_OFFLINE=true
git diff --check
git diff --cached --check
cargo fmt --all --check
cargo clippy --lib --all-features -- -D warnings
export RUSTFLAGS="${RUSTFLAGS:-} -Dwarnings"
if [[ "${1:-}" == --quick ]]; then
  cargo test -p h2-tests --test prismitm_dfm
else
  cargo build
  for feature in unstable tracing parking_lot; do
    cargo check --features "$feature"
  done
  cargo test
  cargo test -p h2-tests
fi
