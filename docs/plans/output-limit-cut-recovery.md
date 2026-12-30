# Work cut off at the output limit (2026-12-30)

Found on the 2026-12-30 research drive (a 35B lead on a 32k window, goal: a unified macro/micro equation): the
lead made ~20 `edit_file` calls in one turn. The code toolset is ~14k tokens of that 32k window and compaction
never folds the current turn, so the prompt grew to ~27k tokens and the reply hit the output limit while it was
still writing an `edit_file` call. The harness refused the cut call; the retry was cut too, and after three
"not run" refusals the refusal-streak breaker switched `edit_file` off for the rest of the turn (then
`write_file` the same way). The turn ended on "8 calls this turn were refused or found nothing" with the file
half-edited. In the same turn a re-run of `python verify_unification.py` and of `code_review` after an edit were
refused as "already made this exact call 3 times", so the fix could not be checked either.

## Change

- `gnoc_core/llm._ollama_chat`: the thinking budget (`think_budget`) is clamped to what the prompt leaves in the
  window: reasoning gets at most 40% of the room left, with at least 1024 tokens kept for the reply, and
  thinking is turned off when 1024 tokens or fewer remain.
- `gnoc_core/compact._compact`: a share of the window (`max(6000, 25% of ctx)` tokens, windows >= 8k) is held
  back for the reply instead of being handed to the history.
- `gnoc_core/agent.py`: after a reply is cut at the output limit, the next step folds the older steps of THIS
  turn into the notes (the newest six messages stay whole) so the retry has room; a cut message no longer counts
  toward the futile-turn threshold or the refused-now count.
- `gnoc_core/dispatch.py`: a call refused because its reply was cut is not counted in the refusal streak, so
  the edit tool is not switched off and the turn's refusal ceiling is not spent.
- `gnoc_core/rails.py`: `code_review`, `bash` and the read tools are keyed to a FILE-EDIT epoch that only
  `edit_file`/`write_file`/`apply_patch` advance, so a re-run after the file changed is a fresh call while a
  bash write still cannot reset its own repeat counter.

## Safety

No permission, scope, deny-list or gate changes. The compaction budget only folds sooner and leaves the same
notes; the new tests call no model and open no network beyond a loopback HTTP server. Rollback: revert the five
hunks (llm.py, compact.py, agent.py, dispatch.py, rails.py) and the facade import.

## Test

`scripts/test_gnoc_harness_tuning_20261230.py` (12 tests): 7 fail on the old code, covering the clamped budget,
the reply reserve, three output-limit cuts leaving `edit_file` on, the bash/code_review re-run after an edit,
and the turn folding its own older steps after a cut.
