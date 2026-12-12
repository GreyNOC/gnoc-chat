# Repair a model whose files were deleted or damaged (2026-12-12)

- `gnoc_engine`: `health(manifest)` names what is wrong (a file missing, a split part missing, a size that differs
  from the one recorded at download, not a GGUF); `/api/tags` carries it as `details.broken`, a load refuses with
  "model files are missing or damaged" (410) before the memory check, and `repair(name)` erases only the store's
  own bad files, then downloads the manifest's recorded source again under the same name and parameters.
  `GET /api/gnoc/check`, `POST /api/gnoc/repair`, `gnoc engine check [--deep]`, `gnoc engine repair <model>|--all`.
- `gnoc_repair` (new): the chat's side, with its dependencies passed in. It finds broken or never-downloaded role
  models on a gnoc engine and offers "erase and download again [Y/n]". It offers this at start, after `/model`
  picks one, and after a turn fails on one. `/model repair [name|all]` is typed-only.
- `gnoc_core/llm.py`: the picker shows "files missing" / "damaged" rows; the phrase is a permanent failure, and the
  "lead is NOT on" line names the repair. `gnoc_core/agent.py` and `cli.py` queue and ask the offer.
- Security impact: nothing outside the store's blobs folder is ever deleted (realpath check). A download needs the
  user's own Y or a typed command, and local-only mode never prompts: it prints the command instead. The model has
  no tool that reaches repair. Rollback: revert the branch. An engine left on the old code just answers 404 on the
  new endpoints, and the chat then says to restart it.
