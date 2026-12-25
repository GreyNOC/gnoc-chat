#!/usr/bin/env bash
# scripts/suite.sh - the one command that says whether the harness is green.
#
# WHY THIS EXISTS (2026-10-27): nothing ran the test suite automatically. 23 tests sat red for days and
# the handoff recorded them as "pre-existing" noise; twelve of them traced to ONE stale fixture line.
# A red suite nobody reads is not a safety net. See Manual T-272.
#
#   scripts/suite.sh            full suite + qaqc, one summary line (what pre-commit runs)
#   scripts/suite.sh --fast     tests only, no qaqc
#   scripts/suite.sh --quiet    only print on failure (for hooks)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

# git runs a hook with GIT_DIR and GIT_INDEX_FILE set when the commit is made in a linked worktree. The tests' own
# `git init`, `git config` and `git commit` in temp folders then land in THIS repository: on 2026-12-22 that marked it
# bare, changed its identity and committed over a branch. The suite never needs them.
unset $(git rev-parse --local-env-vars)

FAST=0 QUIET=0
for a in "$@"; do
  case "$a" in
    --fast)  FAST=1 ;;
    --quiet) QUIET=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
  esac
done

OUT=$(mktemp); PLUG=$(mktemp -d); trap 'rm -rf "$OUT" "$PLUG"' EXIT
rc=0

# THE CODE UNDER TEST IS THIS CHECKOUT'S. Several scripts put the workspace's scripts/ first on sys.path when they are
# imported, and the workspace is the main checkout. In a linked worktree every module imported after one of them came
# from the MAIN checkout, so a commit was judged on code that was not in it (2026-12-24: "calc", new in the commit, was
# missing from the tools). An import that would come from the main checkout is taken from this one when it is here.
# In the main checkout itself nothing changes.
MAIN_CHECKOUT=$(git worktree list --porcelain 2>/dev/null | sed -n '1s/^worktree //p')
export SUITE_MAIN_SCRIPTS="${MAIN_CHECKOUT:+$MAIN_CHECKOUT/scripts}"
cat >"$PLUG/suite_own_code.py" <<'PY'
import os
import sys
from importlib.machinery import PathFinder

OWN = os.path.realpath(os.path.join(os.getcwd(), "scripts"))
MAIN = os.path.realpath(os.environ.pop("SUITE_MAIN_SCRIPTS", "") or OWN)


class OwnCode:
    @staticmethod
    def find_spec(name, path=None, target=None):
        spec = PathFinder.find_spec(name, path, target)
        origin = os.path.realpath(spec.origin) if spec and spec.origin and spec.has_location else ""
        if not origin.startswith(MAIN + os.sep):
            return None
        folder = os.path.dirname(origin)
        if os.path.basename(origin) == "__init__.py":
            folder = os.path.dirname(folder)
        return PathFinder.find_spec(name, [OWN + folder[len(MAIN):]], target)


if MAIN != OWN:
    sys.meta_path.insert(0, OwnCode)
PY

PYTHONPATH="$PLUG${PYTHONPATH:+:$PYTHONPATH}" timeout 2400 python3 -m pytest -p suite_own_code scripts/test_*.py -q --no-header -p no:cacheprovider >"$OUT" 2>&1 || rc=1
line=$(grep -E "^[0-9]+ (passed|failed)|passed|failed" "$OUT" | tail -1)
failed=$(grep -c "^FAILED" "$OUT" || true)

if [ "$FAST" -eq 0 ]; then
  qaqc=$(timeout 900 python3 scripts/gnoc-qaqc.py --quick 2>&1 | tail -1)
  case "$qaqc" in *PASS*) : ;; *) rc=1 ;; esac
else
  qaqc="(skipped)"
fi

if [ "$rc" -eq 0 ]; then
  [ "$QUIET" -eq 1 ] || echo "SUITE GREEN  ·  $line  ·  qaqc: $qaqc"
else
  echo "SUITE RED  ·  $line  ·  qaqc: $qaqc"
  echo "--- failures ---"
  grep "^FAILED" "$OUT" | head -25
  echo "(full output: re-run scripts/suite.sh without --quiet, or python3 -m pytest scripts/test_*.py -q)"
fi
exit $rc
