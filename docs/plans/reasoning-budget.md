# A reasoning budget per step (2026-12-12)

- `gnoc_core/llmwire`: `THINK_BUDGET_CHARS` (12,000 characters, about 3k tokens; a first cut at 24,000 still cost 8 minutes) and `_think_budget()`
  (`GNOC_THINK_BUDGET`, never under 4,000). In a gnoc code long-horizon drive, qwen3:8b (partly on the CPU of an
  8 GB card) reasoned ~12,000 tokens three times in one build, 5 to 7 minutes each, until the 32k context was full
  and the reply was cut: varied reasoning, so `_think_loop` (one sentence on repeat) never fired.
- `gnoc_core/llm._ollama_chat`: past the budget with nothing said and nothing called, the stream is broken off
  and the reply is marked `_think_loop` (the existing way out: asked again at once, thinking less for the rest of
  the turn) and `_think_long` (why).
- `gnoc_core/agent.py`: pops `_think_long` and says "its reasoning ran on with nothing said or called".
- Tests: a local server streams reasoning past the budget, under it, and with the budget raised.
- Security impact: none; it only stops reading a model reply sooner. Rollback: revert the three hunks.
