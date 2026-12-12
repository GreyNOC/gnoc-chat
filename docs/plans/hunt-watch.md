# Refactor: the hunt loop's turn watchers into one module (2026-12-12)

QA of `Agent.hunt` after the stuck-NEXT fix found that its five per-turn detectors (thin turn, stuck NEXT, no
progress, no answer, READY without a draft) live inline, share loose `self.s` keys, and are mostly pinned by
source-text tests. Defects: nudges overwrite each other (`gnoc_hunt.nudge` keeps one string, so two detectors in one
turn lose the first); the counters are not in `PER_CHAT`, so every new chat inherits them as settings (with the new
pause, a stale count can stop a fresh `/hunt` early); the no-progress message reports one turn too many.

- New `scripts/gnoc_hunt_watch.py` (stdlib, pure, explicit inputs): `fresh()` state dict, `Turn`, `Outcome`,
  `after_turn(state, turn, noprove)`; `stuck_next` and `NEXT_REPEAT_STOP` move here from `gnoc_hunt`.
- `Agent.hunt` keeps one `self.s["_hunt_watch"]` dict, reset at every `/hunt` and listed in `PER_CHAT` with the old
  keys (popped from saved settings on load); it writes all of a turn's nudges in ONE `gnoc_hunt.nudge` call.
- Same thresholds and texts as before; the no-progress count is reported as counted.
- Tests: every detector on its own with negative cases (NEEDS/READY turns, phases it ignores, a reset by a normal
  turn), the combined nudge, the state reset; the two source-pin tests become behaviour tests.
- Security impact: none, no gate is touched. Rollback: revert the commit; the old keys are only ever dropped.
