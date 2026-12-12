# Computer use and filesystem phase (2026-12-11)

- Add `make_dir`, an approval-gated directory tool inside the active repo, workspace or `~/Downloads`; point an
  out-of-scope request at `change_dir` rather than widening the file-tool fence.
- Offer `desktop` in code-repo turns and on Windows/WSL, where the PowerShell and X11/Wayland backends already
  exist, and pin it when the user's own words are about this computer's screen, mouse or keyboard.
- Make screen control look-before-act: a fresh `look` is required, a sensitive screen refuses input, and every
  action clears the look so the next step must see the result.
- Fix the desktop QA defects found on the way: the probe had no timeout and could hang, a short PNG raised
  `struct.error`, and computer-action logs were world-readable and could escape their folder through `sid`.
- Tests for the refusals (out-of-scope, protected path, no look, sensitive screen, bad probe/PNG) as well as the
  happy paths; security impact is stricter only, and the rollback is this branch.
