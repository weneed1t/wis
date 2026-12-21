#!/usr/bin/env bash
# Reject raw Arc/Rc tokens in production source.
#
# The only production file allowed to name standard pointer types is
# src/w1rcc.rs, where the public aliases are defined. Test sources are exempt.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

pattern='(^|[^[:alnum:]_])(Arc|Rc)([^[:alnum:]_]|$)'

if command -v rg >/dev/null 2>&1; then
    matches="$(rg -n \
        --glob '*.rs' \
        --glob '!src/w1rcc.rs' \
        --glob '!src/tests.rs' \
        --glob '!src/tests/**' \
        --glob '!src/tests_finall/**' \
        "$pattern" src || true)"
else
    mapfile -d '' files < <(
        find src -type f -name '*.rs' \
            ! -path 'src/w1rcc.rs' \
            ! -path 'src/tests.rs' \
            ! -path 'src/tests/*' \
            ! -path 'src/tests_finall/*' \
            -print0
    )
    matches=""
    if ((${#files[@]} > 0)); then
        matches="$(grep -nHE "$pattern" "${files[@]}" || true)"
    fi
fi

if [[ -n "$matches" ]]; then
    printf '%s\n' \
        'Raw Arc/Rc use is allowed only in src/w1rcc.rs and tests.' >&2
    printf '%s\n' "$matches" >&2
    exit 1
fi
