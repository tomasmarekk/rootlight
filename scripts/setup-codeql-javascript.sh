#!/usr/bin/env bash
# Acquires the authenticated scanner prerequisite, including its published query packs.
# Product compilation never uses this tool archive as a dependency source.
set -euo pipefail

destination="${1:?usage: setup-codeql-javascript.sh DESTINATION}"
mkdir -p "$destination"
archive="$destination/codeql-javascript.tar.zst"
case "$(uname -m)" in
  x86_64)
    url='https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2/codeql-bundle-javascript-linux64.tar.zst'
    digest='c85010379fa10172b7a59c6689171cbfe692bcd1a2ab92cdc902e83c375deab5'
    ;;
  aarch64)
    url='https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2/codeql-bundle-linux-arm64.tar.zst'
    digest='05edcc33992b383aa8daeea1c45e7b3192a95ff4a63883563b41ead6386f7d89'
    ;;
  *)
    printf 'unsupported CodeQL architecture: %s\n' "$(uname -m)" >&2
    exit 1
    ;;
esac
curl --fail --location --retry 3 --proto '=https' --tlsv1.2 \
  "$url" --output "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict
tar --extract --file "$archive" --directory "$destination"
"$destination/codeql/codeql" version --format=json
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'CODEQL=%s/codeql/codeql\nCODEQL_BUNDLE=%s\n' "$destination" "$archive" >> "$GITHUB_ENV"
fi
