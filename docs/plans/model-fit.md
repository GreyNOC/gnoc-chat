# Plan: a model too big for the computer, and the false "partly on the CPU" note (2026-12-12)

- Engine: `too_big()` compares a model with this computer's GPU memory plus RAM in all (read once). More than both
  together can never load, so the load refuses with "too big for this computer" (507) before the free-memory check,
  and /api/tags marks the row (details.too_big) plus a real-GPU fit word (details.gpu_fit) for the picker.
- Chat: that phrase is a permanent failure. The next turn answers from the worker and the mark does not expire
  (the hardware does not grow). The picker shows WON'T FIT and /model refuses such a model with the reason.
- Chat: `lead_gpu_note` trusts gnoc's engine's own gpu_note. The 90% size share flagged every Qwen3.5 model with all
  layers on the GPU, because llama.cpp keeps the token-embedding table (~0.5 GB for a 248k vocabulary) in RAM.
- gnoc code: a turn refused as too big says so and that /model picks a smaller one, not "send it again".
- Security: none of the gates moves; reading memory totals is local. Rollback: revert the branch; an old engine
  never sends the phrase, and the chat behaves as before.
