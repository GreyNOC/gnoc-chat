#!/usr/bin/env bash
# ci/check.sh - the same checks CI runs (.github/workflows/ci.yml), on your machine.
#
#   ci/check.sh            lint, types, shell, dependency audit, then the test suite
#   ci/check.sh --fast     everything except the test suite
#
# Needs the tools in ci/requirements-dev.txt and the runtime packages in requirements.txt (the type check reads
# them). Each step prints its own name; the script exits non-zero if any step failed, after running all of them.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
FAST=0
[ "${1:-}" = "--fast" ] && FAST=1
rc=0
step() { printf '\n== %s ==\n' "$1"; shift; if "$@"; then echo "ok"; else echo "FAILED: $*"; rc=1; fi; }
lines() { grep -v '^[[:space:]]*#' "$1" | grep -v '^[[:space:]]*$'; }

# 1. Errors that are bugs in any file: syntax errors, undefined names, misused comparisons. Repo-wide.
step "ruff: hard errors, every file" ruff check --select E9,F63,F7,F82 .
# 2. The full rule set (ruff.toml) on every file that is clean today, so no clean file regresses. A file that
#    becomes clean can be added to ci/ruff-clean.txt; a file is never removed from it to make CI pass.
# shellcheck disable=SC2046
step "ruff: full rules on clean files" ruff check $(lines ci/ruff-clean.txt)
# 3. Types, the same ratchet (mypy.ini; imported modules are read for types but their own errors not reported).
# shellcheck disable=SC2046
step "mypy: clean files stay clean" mypy --config-file mypy.ini --follow-imports=silent $(lines ci/mypy-clean.txt)
# 4. Shell: error-level findings in every tracked shell script, the safety hooks included.
# shellcheck disable=SC2046
step "shellcheck: errors" shellcheck -S error $(git ls-files '*.sh') install.sh gnoc-launcher
# 5. Known vulnerabilities in the exact pinned set users install.
step "pip-audit: requirements.txt" pip-audit --progress-spinner off -r requirements.txt --require-hashes
if [ "$FAST" = 0 ]; then
  step "pytest" bash -c 'cd scripts && python3 -m pytest -q -p no:cacheprovider'
fi
printf '\n== %s ==\n' "$([ $rc -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED")"
exit $rc
