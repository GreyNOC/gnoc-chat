# Windows defend run that looped (2026-12-10)

- `gnoc_secrets.shell_reads_secret`: the home folder goes into `re.sub` through a function, never as a
  replacement string (Windows `C:\Users` is a bad escape). Same for `doc-rotate-ptr.py`.
- `gnoc_bg`: a name that was never started says so, and lists what was started when something was.
- `gnoc_core/agent.py`: every user-role message after the turn's own message is marked `[notice from gnoc ...]`
  before each model call (`_mark_notices`); `session.INJECTED` knows the tag. The tools-off guard is third person.
- `gnoc_core/llm.py` flags a reply cut for repetition (`_degenerate`); the agent drops it, asks once more with
  tools and thinking off, and ends the turn on a plain line if it loops again.
- Security impact: none weakened; the notice changes wording only, and the loop retry turns tools off.
  Rollback: revert the branch.
