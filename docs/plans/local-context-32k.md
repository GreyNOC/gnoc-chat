# Local context: 32k by default, one knob (2026-12-10)

GreyNOC, during the long-horizon drive: "make it adjustable but default 32k". The 35B lead ran with a 16k window, of
which tools and the system prompt took ~10k, and spent most of each /work round re-reading files the window had cut.

- One knob, the one that exists: `gnoc engine context N` (or `GNOC_ENGINE_CTX`). gnoc chat reads it through
  `llm_endpoints.local_ctx()`; with nothing set (or `auto`) the default is 32768. No new command.
- gnoc chat asks the local engine for at least that window (`num_ctx`) until the engine reports one as big; the
  engine already loads `max(model num_ctx, request)` and serves smaller requests from a bigger runner, so no reload
  churn. `llm_endpoints.CTX["local"]` and `CTX_MAX["local"]` follow the knob, so compaction and the overflow trim
  budget for the real window.
- The engine's own defaults move to 32k: `DEFAULT_CTX` (CPU and old llama.cpp) and `AUTO_MIN` (auto never fits below
  it), and the `-oc` wrappers gnoc_hf creates pin 32768 instead of 16384.
- Security impact: none. No gate, approval or outbound path changes; the window is local memory only.
- Rollback: `gnoc engine context 16k` restores the old window without a code change; reverting this commit restores
  the 16384 defaults.
