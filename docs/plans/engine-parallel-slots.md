# Parallel slots: several agents on one loaded model (2026-12-30)

The harness runs several agents at once (delegate / swarm: 3 by default, up to 8), each its own request to the
local engine. llama-server was started with one slot (`-np 1`), so those requests queued one after another: the
second agent's first token waited for the first agent's whole answer.

Measured on this laptop (RX 7700S 8 GB, 32k window, qwen3:8b that fits the GPU, and a 35B A3B MoE partly in RAM):

| config | 1 request alone | 3 concurrent | 4 concurrent |
|---|---|---|---|
| `-np 1` (before) | 22.5 tok/s | 18.1 tok/s (35B) / 25.2 (8B) | — |
| `-np 4 -kvu` | 22.4 tok/s (8B) / 21.4 (35B) | 21.1 (35B) | 50.8 tok/s (8B) / 25.3 (35B) |

## Change

- `gnoc_engine.Runner._slots(exe)` picks the slot count: 1 for an embedding runner and on a llama.cpp build that
  has no `--kv-unified` (plain `-np N` gives each slot `ctx/N` tokens and would shrink the window), else
  `parallel_choice()`. `_command` passes `-np N`, and `-kvu` when N > 1.
- `parallel_choice()`: `GNOC_ENGINE_PARALLEL` (a number 1..16, `auto`, `0`/`off`) else the value saved by
  `gnoc engine parallel [auto | N]` (`parallel.json` in the engine folder) else 4 (`DEFAULT_PARALLEL`).
- With `-kvu` the slots share the one KV pool (`n_ctx_seq` stays the window: 32768 in the log), llama.cpp pauses the
  newest request when the pool overflows (`--kv-unified-preempt`, default on), and idle slots are kept in the
  prompt cache between tasks (default on with unified KV) so an agent's returning prompt is restored, not re-read.
  Single-request speed is unchanged: a lone request still uses the whole window.
- `/api/ps` now carries `parallel`, and `gnoc engine status` / `ps` print the slot count.
- `VERSION` 1.8.0.

## Safety

No permission, scope or network change. The window is not enlarged; the window is shared. Rollback: set
`GNOC_ENGINE_PARALLEL=1` (or `gnoc engine parallel 1`) and unload the model, or revert the hunks.

## Test

`scripts/test_gnoc_engine_parallel_20261230.py`: parse/choice precedence, the command line (4 slots + `-kvu`,
embedding and no-`-kvu` builds stay at 1), environment override, CLI save/show, and the `/api/ps` row.
`test_gnoc_engine.py` (252 tests) still passes. End-to-end: the engine on a spare port started llama-server with
`-c 0 --fit-ctx 32768 -np 4 -kvu`, `/api/ps` showed `parallel: 4`, and 4 concurrent `/api/chat` requests all
completed.
