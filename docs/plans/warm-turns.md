# Warm turns: a follow-up reads only what is new, and the lead model stays loaded

1. Measure: the engine reports how much of each prompt its cache served (`prompt_cached_count`); the chat writes one line
   per local model call to `turn-times.jsonl` (numbers only) and `/perf` shows them.
2. One model in memory: where gnoc's engine keeps one model, worker jobs (the reflection after an answer, summaries,
   delegated work) run on the lead when both are on the same computer. `GNOC_ENGINE_MAX_LOADED=2` keeps two.
3. A fixed head: the mode rules, the goal, the repo's history and the "part of the tools" note stay as the chat first sent
   them; a change goes with the message (`prompts.head_news`).
4. The same tool list on every message, small talk included. What may run is still decided per turn (`_turn_allowed`), and
   a quoted order or a covert-surveillance request still gets no tools at all. The list grows only for a tool that is needed.
5. Native Windows: `defend` can watch, scan and update; a second identical read in a turn says to answer.
6. The engine (1.8.3) keeps a model that was loaded for good (`keep_alive` below 0, as gnoc loads the lead) whoever else
   asks for something: another model loads beside it when the computer can hold both, and an ordinary request puts no time
   on it. A new lead, `/bot off` and `keep_alive: 0` still free it. `engine.log` gives the reason of every load and unload.

Security: no gate is loosened. A tool shown but not allowed is refused by the same check as before; starting a scan or an
update asks first; a page the model has read cannot switch the watch off.

Rollback: every installed release stays in `~/.local/share/gnoc-chat/releases/`: run `install.sh` (Windows:
`install-windows.ps1`) in the older folder, and `gnoc update --auto off` so it is not updated again. Or revert the commit.
No file format changed.
`GNOC_ENGINE_MAX_LOADED=2` alone brings back a separate worker model.
`GNOC_ENGINE_MAX_LOADED=1`, set for the engine, allows one model and no second one beside it, as before 1.8.3.
