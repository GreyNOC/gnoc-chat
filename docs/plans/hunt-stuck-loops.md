# Hunt loop: stop spinning on a NEXT line nobody does (2026-12-12)

Receipt: a `/goal` hunt on a fresh program ran 25 turns writing "NEXT: Call hypothesize" with one ~50-token model call
each; the nudge fired every turn and nothing escalated. Every tournament dropped all its proposals, and the directive
still said PHASE HYPOTHESIZE / "Call hypothesize".

- `gnoc_hunt.stuck_next()` (pure): a NEXT line counts as repeated only when the turn did not call the tool it names;
  the nudge names that tool ("make the call, a NEXT line is not one") instead of always saying http_request.
- Hunt loop pauses (hands control back, goal stays open) after `NEXT_REPEAT_STOP` identical undone NEXT lines, and
  counts a "(gnoc: the model repeated itself ...)" turn as a turn with no answer.
- `tournament()` records dry runs (nothing added) on the ledger with the known-route count; a dry result says what to
  do instead of calling hypothesize again.
- `_directive()`: after `DRY_TOURNAMENTS` dry runs with no new routes, HYPOTHESIZE stops saying "call hypothesize":
  with live hypotheses it goes to PROBE, without them it asks for mining or one hand-written add on a known route.
- Security impact: none; no gate changes, the loop only stops sooner. Rollback: revert the commit.
