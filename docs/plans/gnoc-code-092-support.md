# gnoc code 0.9.2 support: a big starting model, and a team arrangement

- `gnoc_setup.recommend()` offers Huihui-Qwen3.6-35B-A3B (Q4_K, 21.7 GB) first, only where it fits: a 24 GB GPU,
  a 12 GB GPU with 32 GB of memory, or a Mac with 48 GB. Everything else keeps the recommendation it had.
- `gnoc_subagents.team_presets()` reads a `team` block from `$GNOC_HOME/settings.json`: for each kind of brief
  (design, security, test, other) the specialists `team()` calls up, in order, when the lead names none.
- Unknown roles and repeats are dropped; an empty or unreadable list is the default roster. A repo's own
  `.gnoc/settings.json` is never read, and the /reasoning width still caps how many run.
- gnoc code 0.9.2's Settings > Agents writes that block (and the `delegate` block); nothing else writes it.
- Tests: `test_gnoc_setup.py` (who gets the big model, negative cases), `test_gnoc_phase4_subagents.py`
  (TeamArrangement), and `SeniorDevTeam` now runs under a temporary GNOC_HOME.
