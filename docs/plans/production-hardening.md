# Production hardening

2026-11-29. Brief from GreyNOC: get the harness production ready for scientists, researchers, teachers, students,
engineers and coders, to industry practice, adding or removing no feature unless strictly necessary.

## Plan

- Measure first: the full suite, ruff, mypy, shellcheck and pip-audit on the untouched tree, every failure diagnosed.
- Fix real defects (crashes, a supported Python that cannot import a module, key files briefly world-readable,
  a root helper that fails open), each with a regression test that fails on the old code.
- Make the suite honest anywhere: no test depends on the author's machine or changes the host.
- Add CI that runs the same checks as `ci/check.sh`, with actions pinned by SHA and least-privilege tokens.
- Patch vulnerable pins, keep hash pinning, and document security reporting, contributing and changes.

## Baseline (untouched tree, Python 3.13, Ubuntu 24.04 container, root)

- pytest: collection stopped at `control-panel/test_server.py` (Flask not installed). With that file left out:
  3589 passed, 18 failed, 50 skipped, 3 deselected.
- ruff (repo config): 863 findings, two of them real bugs (a syntax error on 3.10/3.11, an undefined name).
- mypy: 117 of 155 core modules clean.
- shellcheck (errors only): 3, one of them a real bug.
- pip-audit: 3 advisories in 2 pinned packages.

## Outcome

See `CHANGELOG.md` ("Unreleased") for the user-facing list. Every item has a test in
`scripts/test_production_hardening_20261129.py`, `scripts/test_gnoc_defender.py` or `scripts/test_hq_search.py`.

The 18 baseline failures, by cause:

| Tests | Cause | Fix |
|---|---|---|
| 4 in `test_dashboard_traffic.py`, collection of `control-panel/test_server.py` | Flask is an optional extra | skip with the reason when it is absent |
| 4 in `test_hq_search.py` | the sqlite3 CLI is absent; the script crashed with a traceback | clear message and exit 127; the tests skip without the CLI; CI installs it |
| 3 in `test_gnoc_defender.py` | no `ip`/`ssh` on the machine | the helper's lookups are faked in tests; the helper now fails closed |
| 2 in `test_gnoc_drive_20261120.py` | passwordless sudo: the scripted `sudo sysctl -w` really ran | sudo always "needs a password" in those scripted turns |
| 2 in `test_gnoc_vulnwatch.py` | read the host's `/etc/debian_version` (Ubuntu: "trixie/sid") | the fakes pin Debian 13 |
| 1 in `test_gnoc_discord.py` | no `/usr/share/dict/words` | readability checked only with a word list; over-scrubbing checked without |
| 1 in `test_gnoc_phase9_termux.py` | the interpreter lives in `/usr/local` | the echoed interpreter path is masked before the path checks |
| 1 in `test_gnoc_agent.py` | yara-python is an optional extra | skip with the reason |

## Feature changes

None added or removed. One behaviour is stricter, on purpose: `gnoc-defender-helper` refuses `quarantine` and
`isolate` when it cannot read this host's own addresses, its IPv4 default gateway or the live admin sessions. It
used to treat a failed lookup as an empty keep-list and firewall anyway, which could cut the host or the admin's
session off. A host with IPv6 switched off is not affected (a failed `ip -6` lookup is still tolerated).

## Security impact

Tighter only. Key files are private from creation; a screenshot file cannot be raced; the root helper fails
closed; two vulnerable dependencies are patched; a slug cannot write outside `targets/`; tests can no longer run
privileged commands on a CI runner or developer machine. No approval, scope, redaction or signing path was
loosened; `ledger-write-guard.sh` changed only `$LEDGERS` to `${LEDGERS}` (same regex, shellcheck-clean).

## Known gaps (not done here)

- Python 3.10 to 3.11.4 install soupsieve 2.10, which has three denial-of-service advisories (CVE-2026-126190,
  -126191, -126193); the fixed release needs Python 3.11.5. Raising gnoc's minimum Python would close it, which is
  a support decision for the maintainer. CI's pip-audit runs on 3.12 and so does not flag it.
- Lint and types are a ratchet, not a clean slate: 143 older files still have ruff findings and 38 core modules
  mypy findings. CI keeps the clean ones clean; cleaning the rest means touching code nobody asked to change.
- The secret-scan job is advisory until its first full-history report has been reviewed.
- vulnwatch's Debian verdicts read `/etc/debian_version`, so on Ubuntu they come back "unknown" (Ubuntu has its
  own OSV ecosystem). That is a feature gap, left for a decision.
- The open items in `HERMES-PARITY-SUMMARY.md` are unchanged (live-account gateway tests, repo slash-command
  trust, archived compaction pruning, the Termux `curl_cffi` wheel).
- Tests still use the checkout as their workspace and leave git-ignored `targets/`, `reports/` and `.claude/`
  behind (AGENTS.md asks for a temp dir). Moving the suite to a temp workspace was tried: 27 tests assume the
  workspace is the real tree (paths compared after resolving symlinks, the scope gate's fixtures), so it was
  reverted rather than rewrite those tests. CI starts from a fresh checkout each run, so it is unaffected.
- `VERSION` is not bumped: the release builder stamps it when a release is cut.

## Rollback

Every change is in this branch's commits; `git revert` of any one of them is independent of the others, except
that the CI files read `ci/ruff-clean.txt` / `ci/mypy-clean.txt`. To undo only the dependency bump, restore the
two blocks in `requirements.txt` (the hashes are those of the previous release).
