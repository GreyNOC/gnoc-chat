# Compute nodes: LAN discovery, inference offload, and fan-out slots

- Add `gnoc nodes` over a validated `.claude/state/orch/nodes.json` registry; only private IPv4 addresses and
  lowercase node names are accepted, keys stay in the owner-only `host-keys.json`.
- `gnoc nodes discover` is an explicit, bounded TCP probe of the default route's private subnet (at most 1024
  addresses, per-connect timeouts); it never scans public space and never authenticates or changes a host.
- `gnoc nodes bootstrap` prints one paste-once, no-sudo command that installs the release engine package
  (SHA-256 checked against its manifest), installs the correct llama.cpp build for the detected GPU, starts a
  keyed share, and prints a `GNOC-NODE` line.
- Configured nodes join `llm_endpoints.HOSTS`, so `model@node` roles, `gnoc models --on node`, and model routing
  work unchanged; fan-out adds each answering node as one worker slot (inference there, tools stay local).
- Security impact: new active LAN scan and node bootstrap surfaces are user-typed only, always approval-gated from
  chat, restricted to private ranges, timeout-bounded, and never grant remote shell/file access. Rollback: remove
  `gnoc_mesh.py`, `gnoc_nodes.py`, the `nodes` dispatch entry, and the three small wiring hunks.
