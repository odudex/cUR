#!/bin/bash
#
# Coverage report script for cUR.
# Drives the root Makefile with COVERAGE=1 into an isolated build/cov/ tree
# (without touching the normal build), fails if any test fails, and writes
# coverage_html/index.html. Requires gcov and lcov.

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_ROOT"

for pair in "gcov:gcc" "lcov:lcov" "genhtml:lcov"; do
    tool="${pair%%:*}"
    pkg="${pair##*:}"
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: $tool is not installed (install package: $pkg)." >&2
        exit 1
    fi
done

COV_DIR="build/cov"
COV_INFO="$COV_DIR/coverage.info"
trap 'rm -rf "$COV_DIR"' EXIT

rm -rf "$COV_DIR" coverage_html

JOBS="$(command -v nproc >/dev/null 2>&1 && nproc || echo 1)"

echo "=== Building and running tests with coverage ==="
make -j"$JOBS" COVERAGE=1 \
    BUILDDIR="$COV_DIR" \
    OBJDIR="$COV_DIR/obj" \
    TARGET="$COV_DIR/libur.a" \
    TEST_BINDIR="$COV_DIR/bin" \
    test

echo "=== Capturing coverage data ==="
lcov --quiet --capture \
    --directory "$COV_DIR/obj" \
    --directory "$COV_DIR/cross-reduction/obj" \
    --directory "$COV_DIR/test" \
    --rc branch_coverage=1 \
    --ignore-errors inconsistent,inconsistent,mismatch,mismatch \
    --output-file "$COV_INFO"

lcov --quiet --remove "$COV_INFO" '/usr/*' '*/tests/*' \
    --rc branch_coverage=1 \
    --ignore-errors unused,unused,inconsistent,inconsistent \
    --output-file "$COV_INFO"

genhtml --quiet "$COV_INFO" \
    --rc branch_coverage=1 \
    --ignore-errors inconsistent,inconsistent \
    --output-directory coverage_html \
    --title "cUR Coverage Report"

echo ""
echo "=== Coverage Summary ==="
lcov --summary "$COV_INFO" --rc branch_coverage=1 \
    --ignore-errors inconsistent,inconsistent
echo "HTML report: ${PROJECT_ROOT}/coverage_html/index.html"
