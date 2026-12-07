# slop-gate fail-closed

2026-12-06. `slop-gate.py --selfcheck` printed `ACCEPTANCE: PASS` when the known-good fixture tripped hard checks,
and check 10 accepted an "N of N runs" claim backed only by N repetitions of the word "run" in one notes file.
Both are fail-open in a pre-send gate.

## Plan

- Make the known-good branch set `ok = False`, and make a missing draft/evidence/attachment fixture fail the run
  with `FIXTURE MISSING` instead of looking like a gate result.
- Count run artifacts (numbered run/leg/wire files or numbered headings) as the primary proof for "N of N runs";
  keep the word count as a second, weaker condition.
- Match only actual run claims, so a report's "128 of 128 slots" is not treated as a claim about 128 runs.
- Add `scripts/test_slop_gate.py` with negative cases for the known-good hard failure, a missing fixture, a
  known-bad fixture that misses its expected check, one notes file repeating "run", the old five-mention bypass,
  and positives for numbered files/directories/headings plus an unrelated repeated count.
- Run the targeted tests, the full `pytest` suite and `slop-gate --selfcheck`, then commit.

## Security impact

Tighter only. A gate that cannot prove its own acceptance can no longer claim PASS, and a report claim about
repeated runs needs distinct numbered evidence rather than a word count. No approval, scope, redaction, signing or
recipient rule is touched.

## Rollback

`git revert` this commit. The gate returns to the previous acceptance and run-claim behaviour; no data format or
saved state changes.
