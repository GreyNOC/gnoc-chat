# GUI redesign (desktop window, `gnoc gui`)

- Move the page out of `gnoc_gui.py` into `scripts/gnoc_gui.html` (one script block, nonce placeholder, no external
  resources) and rebuild it: sidebar (new chat, Chat/Code, open folder, saved conversations, model, settings),
  a working card with elapsed time and live steps, approval cards with coloured diffs and Y/N keys, real markdown
  with copyable code blocks, copy/retry/edit actions, slash-command menu, settings (theme, text size, send key),
  shortcuts dialog, reconnect banner, toasts.
- Backend, read-only and token-gated: `GET /api/info` (models, folder, saved conversations) and a `transcript`
  event after `/new`, `/resume`, `/fork` so the page redraws the conversation it now holds.
- Fix: the first agent load left the page "busy" forever (Send did nothing until a turn ran).
- Tests: info, transcript filtering, the busy fix, page shape (one script, no inline handlers), token on /api/info.
- Security impact: no new write paths; titles and history reach the page only through textContent or escaped HTML.
  Rollback: revert the commit; the old page was self-contained in `gnoc_gui.py`.
