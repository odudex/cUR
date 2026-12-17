#!/bin/bash
# Format (or check with --check) all C/H files under src/, tests/, and python/,
# plus the uUR.c MicroPython wrapper at the repo root, using .clang-format.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

MODE="format"
if [ "${1:-}" = "--check" ]; then
    MODE="check"
    shift
fi
if [ "$#" -ne 0 ]; then
    echo "Usage: $0 [--check]" >&2
    exit 2
fi

if [ "$MODE" = "check" ]; then
    CF_ARGS=(--dry-run -Werror)
else
    CF_ARGS=(-i)
fi

find src tests python -type f \( -name '*.c' -o -name '*.h' \) \
    -not -path '*/build/*' -not -path '*/obj/*' \
    -exec clang-format "${CF_ARGS[@]}" {} +

if [ -f uUR.c ]; then
    clang-format "${CF_ARGS[@]}" uUR.c
fi
