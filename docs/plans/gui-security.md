# Desktop window security pass

2026-12-01. Brief from GreyNOC: QA the `gnoc gui` window and its features. This phase is the security review of the
window and its local backend (source review plus local tests only; nothing sent to third-party systems), fixes
with regression tests, on top of PR #9 (native Windows).

## Plan

- Read the window's server, page, approval path, setup/key handling, side-window launches, launcher, portable .exe,
  installer and release workflow; demonstrate each suspected issue with a test or a run before calling it real.
- Approval card: show the request exactly as it will run (control, bidi and invisible characters as markers),
  never cut it silently (here or in `_remote_answer`, which the messenger gateway shares).
- Page and server: nonce CSP, security headers, Origin / Sec-Fetch-Site refusal, strict body length and shape.
- Process starts: validated folders for `gnoc code`, Windows Terminal and AppleScript escaping, System32 `cmd.exe`
  in the portable .exe, `_winapi.CreateJunction` in the launcher.
- Security impact: tightens only. Rollback: revert the commit; no data or settings format changed.

## Findings

| # | Severity | CWE | Where (before the fix) | What | Shown by |
|---|---|---|---|---|---|
| 1 | High | CWE-451 | `scripts/gnoc_gui.py:162` (`_clean` in `approver`) | A `\r` in a command collapsed the approval card to the text after it: `Remove-Item -Recurse -Force $HOME\rGet-ChildItem` showed as `Get-ChildItem`. A prompt-injected model could get a destructive command approved as a harmless one. | `ApprovalShowsWhatRuns.test_a_carriage_return_cannot_hide_the_command` |
| 2 | High | CWE-451 | `scripts/gnoc_core/approval.py:595` (`_remote_answer`), `scripts/gnoc_gui.py:162` | Approval text was cut to 1500 characters (then 4000 in the window) with no marker: `echo <1600 chars> ; rm -rf ~` reached the card without `; rm -rf ~`. Edit/write previews were cut to 12 rows silently. | `test_the_real_approval_engine_passes_the_whole_command`, `test_a_long_command_reaches_the_window_whole`, `test_a_cut_question_says_so` |
| 3 | Medium | CWE-1007 | `scripts/gnoc_gui.py:162`, page `.appr pre` | Bidi overrides (U+202E), zero-width and tag characters passed into the card and were rendered, so the card could read differently from what runs (Trojan Source). | `test_escape_codes_and_bidi_overrides_are_shown_not_applied` |
| 4 | Low | CWE-88 | `scripts/gnoc_gui.py:374` (`open_console`), `:536` (`/api/open`) | The OpenCode folder went unvalidated into a Windows Terminal command line, where `;` starts another command (`C:\src\a ; new-tab calc.exe`), and a value starting with `-` became an option of `gnoc code`. Needs a folder name containing ` ; `. | `SideWindows.test_wt_semicolons_are_escaped`, `test_code_folder_is_an_existing_absolute_directory`, `ServerHardening.test_opencode_needs_an_existing_folder` |
| 5 | Low | CWE-78 | `scripts/gnoc_gui.py:379` (macOS `osascript`) | A `"` in the folder ended the AppleScript string literal; the rest of the name ran as AppleScript. macOS only; needs such a folder name. | `test_applescript_quotes_cannot_end_the_string` |
| 6 | Low | CWE-427 | `windows/portable.c` `unpack()` | `cmd.exe` started by bare name with no application name, so Windows looked in the .exe's own folder first: a `cmd.exe` next to the portable .exe in Downloads would run. By inspection (no Windows here); CI builds and runs the portable .exe. | code review; CI build |
| 7 | Low | CWE-78 | `gnoc-launcher.py:101` (`cmd /c mklink /J`) | cmd re-parsed the workspace paths; a profile path with `&` and no space (`C:\Users\a&b`) would run the rest as a command. By inspection. | `LauncherJunction` tests |
| 8 | Low (defence in depth) | CWE-1021 / CWE-79 | `scripts/gnoc_gui.py:490` (CSP) | `script-src 'unsafe-inline'` meant any markup that ever slipped past `esc()` could run. No XSS was found: `md()` escapes first (node test with 8 payloads). | `test_the_page_runs_only_its_own_nonced_script`, `PageRendering` |
| 9 | Low | CWE-400 | `scripts/gnoc_gui.py:518` | `Content-Length: -1` reached `rfile.read(-1)`, which waits for the client to hang up. Token required. | `test_a_bad_length_is_refused_at_once` |
| 10 | Low | CWE-755 | `scripts/gnoc_gui.py:484,497,515` | `compare_digest` on a non-ASCII token raised `TypeError` (unhandled exception, no 403); a JSON array body raised `AttributeError`. Token required for the second. | `test_a_bad_token_is_a_403_not_a_crash`, `test_json_that_is_not_an_object_is_a_400` |

Checked and found sound: 127.0.0.1-only bind with a random port; per-run 192-bit token compared in constant time;
exact Host check (DNS rebinding); the custom `X-Gnoc-Token` header forces a CORS preflight the server never
answers, so another tab cannot POST; `frame-ancestors 'none'`; only an exact `true` approves; Stop and turn end
deny open approvals; the window never marks a line as typed at the keyboard, so `/file` and the other typed-only
commands stay with the terminal; the API key is written owner-only, never logged or echoed in an event; the
release workflow pins actions by SHA, keeps `contents: write` to the publish job, and installs hash-pinned packages.

## Not changed here (follow-ups)

- The terminal approval prompt (`approval.py`, `say(... str(detail)[:300])`) prints a command raw, so a `\r` or
  escape code can redraw it there too, and it shows only 300 characters. Same fix as the window's, outside this
  phase's GUI scope.
- The portable .exe's unpacked copy in `%LOCALAPPDATA%\gnoc-chat\portable\<version>` is not re-verified on later
  runs; the signature covers the first run only. Same-user write access is needed to tamper, so it is not a
  privilege boundary.
- The token is on the Edge command line and in the printed URL (same-user visible only).
