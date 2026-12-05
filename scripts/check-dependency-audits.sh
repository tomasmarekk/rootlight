#!/usr/bin/env bash
# Uses identical live advisory inputs and lockfile coverage in CI and release validation.

set -euo pipefail

case "${1:-}" in
  acquire)
    python -B scripts/audit_registry_status.py acquire --output artifacts/registry-status
    bash scripts/download-rustsec-database.sh artifacts/rustsec-db
    bash scripts/download-osv-database.sh artifacts/osv-db
    ;;
  verify)
    locks=(
      Cargo.lock
      tests/native-grammars/Cargo.lock
      fuzz/Cargo.lock
      source-inputs/producer-security/lightningcss-1d680fa14e9a089c92dc0929f869d6757ae91c30/overlays/Cargo.lock
    )
    python -B scripts/test_cargo_deny_policy.py
    bash scripts/check-cargo-deny.sh
    python -B scripts/audit_registry_status.py verify --input artifacts/registry-status
    cargo tree --manifest-path fuzz/Cargo.toml --locked --offline --depth 1
    osv_inputs=()
    for lock in "${locks[@]}"; do
      # Registry withdrawal checks above replace cargo-audit's cache-only lookups.
      cargo audit --file "$lock" --db artifacts/rustsec-db --no-fetch --no-yanked -D warnings
      osv_inputs+=(--lockfile "$lock")
    done
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$PWD/artifacts/osv-db" \
      osv-scanner scan source --offline --format json "${osv_inputs[@]}" \
      > artifacts/osv-report.json
    ;;
  *)
    printf 'usage: %s <acquire|verify>\n' "$0" >&2
    exit 2
    ;;
esac
