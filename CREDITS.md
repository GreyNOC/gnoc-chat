# Credits

Development: GreyNOC (Brad), with Claude (Anthropic) as a development contributor.

Claude's contributions are AI-assisted development work reviewed and shipped by GreyNOC. This file records who
worked on what; it is not an endorsement of gnoc chat by Anthropic.

## Phases Claude worked on

- Phase −1: synced the tree to the signed, verified 2026.11.26 release; fixed the package's VERSION file;
  added the /file typed-only regression tests.
- Phase 0: gap audit against Hermes Agent, baseline diagnosis, the provenance workspace-root fix, and the
  public build's references to files it does not ship.
- Phase 1 (`phase-1/providers`): provider adapter seam, native Anthropic Messages and Gemini wires with streaming, thinking and prompt caching, and real token usage billed to the economy (fixing a chars/4 billing bug).
- Phase 2 (`phase-2/compaction`): archive-first compaction lineage, a validated model-written summary stage, and session search that reaches archived originals.
- Phase 3 (`phase-3/skills`): skills (procedural memory) with progressive disclosure, repo trust, and user-approved proposals.
- Phase 4 (`phase-4/subagents`): concurrent delegated children through one bounded pool, with per-child budgets, structured summaries and escalation refusals.
- Phase 5 (`phase-5/gateway`): messaging gateway core with Telegram, Slack, Signal and email adapters, in-chat owner-only approvals, and Discord on the shared core.
- Phase 6 (`phase-6/scheduler`): user-typed scheduled tasks on systemd timers, cron or Termux crond, with held actions reported and never run.
- Phase 7 (`phase-7/sandbox`): local, docker and ssh execution backends behind the same gates.
- Phase 8 (`phase-8/plugins`): in-process Python plugins with lifecycle events that can tighten but never loosen approvals.
- Phase 9 (`phase-9/termux`): native Termux install, doctor, setup and a reduced defender.
- Phase 10 (`phase-10/export`): redacted trajectory export (ShareGPT and OpenAI formats) and a headless batch runner.
- Phase 11 (`repo-quality`): public repo intake for `/repo` and `--repo` (shallow cached clone, credential
  URL refusal, origin-checked reuse), and a repo map that cannot read through a symlink out of the repo,
  cannot be taken down by one generated file, and no longer calls a timed-out search "not found".
- Production hardening (`claude/project-thread-lo3o99`, 2026-11-29): CI, patched dependencies, private key-file
  writes, a fail-closed defender helper, config validation in `gnoc doctor`, tests that pass on any machine,
  and SECURITY/CONTRIBUTING/CHANGELOG. See `docs/plans/production-hardening.md`.
- Desktop window security pass (`claude/project-thread-27pcqi`, 2026-12-01): approval cards that show exactly what
  runs, a nonce CSP, stricter local-server checks, and safer console/launcher process starts. See
  `docs/plans/gui-security.md`.
- Window functional QA (`claude/project-thread-ea1qr7`, 2026-12-01): end-to-end QA of `gnoc gui` and fixes for the
  stuck first launch, Stop, truncated command output, conversation switching and the setup panel. See
  `docs/plans/gui-functional-qa.md`.
- Desktop window redesign (`claude/project-thread-vbxvww`, 2026-12-01): sidebar with saved conversations and model,
  markdown with copyable code, approval cards with coloured diffs, settings, shortcuts. See `docs/plans/gui-redesign.md`.
- gnoc code 0.9.2 support (`claude/huihui-starting-model`, 2026-12-10): the big starting model where it fits, and a
  `team` arrangement in settings.json. See `docs/plans/gnoc-code-092-support.md`.
- Faster pictures (`claude/image-speed`, 2026-12-10): speed-up LoRAs, the CUDA build on Windows NVIDIA, and the
  chat model kept loaded when the card has room. See `docs/plans/image-speed.md`.
- Vulnerability watch and local-only (`claude/vulnwatch-local-only`, 2026-12-10): local-only stops the watch's
  feed downloads and OSV lookups. See `docs/plans/vulnwatch-local-only.md`.
- Helper agents and long tasks QA (`claude/subagent-longtask-fixes`, 2026-12-10): `team` members under the child
  rules, helpers that keep what they found on a timeout, a task cap per `delegate`, one run for a call repeated in
  a step, and an empty web search that says why.
- Web search loops (`claude/web-tool-loops`, 2026-12-11): one run per identical web call in a turn, no more
  searching after a refused search, and Wikipedia and SearXNG fallbacks. See `docs/plans/web-tool-loops.md`.

- Compute nodes (`compute-nodes`, 2026-12-08): private-LAN discovery, validated node registry, one-paste
  engine/GPU bootstrap, model-role offload and fan-out slots. See `docs/plans/compute-nodes.md` and
  `docs/GNOC-NODES.md`.
- Dev-IdP scope leg (`devidp-scope-leg`, 2026-12-09): an operator-authored exact-host/method/expiry
  `LEG-ALLOW.tsv` read only by an explicit `leg=` argument, redirects off by default so an in-scope 303
  is captured instead of followed off programme, and a browser leg that blocks every other off-scope
  request and never forwards a program identity. See `docs/plans/devidp-scope-leg.md`.
- Release gate (`main`, 2026-12-09): exact public xAI and X endpoint exemptions in the release builder's
  leak gate, and generic host fixtures moved to `example.com`, so the 2026.12.09 public tree packages
  without weakening the engagement-host check.
- Drive QA (`main`, 2026-12-10): drove gnoc chat through 600 turns (slash commands, `/effort`, chat, SWE and a
  loopback lab hunt) and fixed the 48 defects it found, each with a test that fails on the old code. See
  `docs/plans/drive-20261210.md`.
- Long-horizon drive (`drive-lh-20261210`, 2026-12-10): drove one spec-to-CLI task to completion with `/work` on
  the local 9B and 35B models, fixed the 22 defects it found (each with a test that fails on the old code) and
  made the local window 32k by default. See `docs/plans/drive-lh-20261210.md` and
  `docs/plans/local-context-32k.md`.
- OSINT tuning (`osint-tuning`, 2026-12-10): passive domain lookups and reports, hunt recon sources and remap,
  threat-intel intake hardening, and the fixes from two OSINT drives; plan in `docs/plans/osint-tuning.md`.
- Computer use and filesystem (`feat/computer-fs-20261211`, 2026-12-11): `make_dir`, desktop availability in
  code-repo turns and on Windows/WSL, look-before-act screen control, safer probe/PNG errors, and private
  computer-action logs. See `docs/plans/computer-fs-20261211.md`.
- File operations and desktop launch (`feat/fs-ops-20261211`, 2026-12-11): `file_op` copy/move, desktop
  `action=open`, and a fresh-screenshot re-check before clicking. See `docs/plans/fs-ops-20261211.md`.
- Model repair (`feat/model-repair`, 2026-12-12): the engine names a model whose files were deleted or damaged
  and repairs it (`gnoc engine check|repair`), and gnoc chat offers that repair at start, after `/model` and
  after a failed turn, or on `/model repair`. See `docs/plans/model-repair.md`.
- Model fit (`fix/model-fit`, 2026-12-12): a model too big for the computer is named and refused instead of
  failing every message, and the false "partly on the CPU" note for a model wholly on the GPU is gone. See
  `docs/plans/model-fit.md`.
- Hunt stuck loops (`main`, 2026-12-12): the hunt pauses on a NEXT line it keeps not doing, and a dry
  `hypothesize` tournament no longer leaves the phase asking for another. See `docs/plans/hunt-stuck-loops.md`.
- Hunt watch refactor (`main`, 2026-12-12): the hunt loop's per-turn checks moved into `gnoc_hunt_watch`,
  fixing overwritten nudges and counts that leaked into later chats. See `docs/plans/hunt-watch.md`.
- First reply (`perf/first-reply`, 2026-12-29): the lead is loaded by the engine at start and stays loaded, its GPU
  split is remembered, and a greeting shows from its first word. See `docs/plans/first-reply.md`.
- Warm turns (`fix/turn-reload`, 2026-12-30): a follow-up reads only what is new, worker jobs no longer push the lead
  out of memory, `/perf` shows the times, and `defend` can watch, scan and update on native Windows. See
  `docs/plans/warm-turns.md`.
- Output-limit cut recovery (`main`, 2026-12-30): from the 2026-12-30 research drive. The thinking budget is
  clamped to the room the prompt leaves, compaction reserves reply room, a reply cut at the output limit folds
  the turn's older steps so the retry has room and is no longer counted as a refusal, and a re-test or
  `code_review` after an edit is not a repeat. See `docs/plans/output-limit-cut-recovery.md`.
- Engine parallel slots (`main`, 2026-12-30): one loaded model answers four requests at once on a unified KV cache
  (`gnoc engine parallel`, `GNOC_ENGINE_PARALLEL`; 4 concurrent requests went from 25 to 51 tokens/s on an 8B and
  from 18 to 25 on a 35B, a single request unchanged). See `docs/plans/engine-parallel-slots.md`.
- Research and vulnerability intelligence (`main`, 2026-12-31): written in a deepcode session. Engine 1.9.0 adds
  reranker models and `/v1/rerank`; research adds Europe PMC, identifier lookup, open-access full-text passages and
  local reranking; a new `vuln` tool, `/vuln` and `gnoc vuln` look up CVEs, packages and advisories from NVD, OSV,
  FIRST EPSS and CISA KEV. See `docs/plans/research-intel-20261231.md`.
- Long-horizon drive fixes (`main`, 2026-12-12): found driving an 8-part build through gnoc code. A build request is no
  longer read as a question, runaway reasoning is cut short, test results nobody ran are sent back, a duplicate
  definition is refused, no "fix it" once the tools are off, "let me know when ready" no longer ends the work, a
  turn is saved as it runs so a restart keeps it, and a trimmed test run keeps what failed.
- Identity exposure audit (`main`, 2026-12-11): written in a deepcode session; Claude reviewed it, added the
  missing `/privacy` hold on its three lookups, and ported it.
- LAN device inventory (`main`, 2026-12-10): written in a deepcode session; Claude reviewed it against the safety
  invariants, committed it and ported it into this tree.

Design ideas for the Hermes-parity work were taken from the documentation and source of Nous Research's Hermes
Agent (MIT). No Hermes code was copied.
