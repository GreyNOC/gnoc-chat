# Saving a turn as it runs

Found on the gnoc code long-horizon drive (2026-12-12, L3): gnoc code was restarted six minutes into an 8-part job.
The worker had 3 seconds to stop, the turn was inside a model call, and the conversation is saved only at the end
of a turn, so nothing was on disk: the new worker started a fresh chat and "continue" had no job to continue.

## Change

- `Agent.save(history=None)`: saves the given history in place of the live one (settings as before).
- `Agent._checkpoint(msgs)`: saves `_close_dangling(list(msgs[1:]))`, the turn as it stands, with any call still
  waiting on its result closed as interrupted. It never raises and leaves `self.s["history"]` alone, so the
  end-of-turn save (refusal filter, compaction) is unchanged.
- Called once the request is added to the turn, and after each `run_tools`.

## Safety

The checkpoint goes through `save()`, so the transcript is redacted on the way to disk exactly as before. Nothing
new is written anywhere else.

## Test

`test_a_turn_cut_off_by_a_restart_keeps_its_request_and_steps` kills the turn with a BaseException after one tool
step and resumes "last" in a new Agent: the request, the call and its result are there. It fails without the change.
