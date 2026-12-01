# Changelog

What changed in each release, newest first. Dates are UTC. The version in `VERSION` is stamped by the release
builder when a release is cut, so "Unreleased" collects the work in between.

## Unreleased

### Native Windows (no WSL)

- `install-windows.cmd` now installs gnoc natively on Windows 10/11: it finds Python 3.10+ (or offers to install it
  with winget, per user), copies the release to `%LOCALAPPDATA%\gnoc-chat\app\<version>`, builds the private
  environment, adds the `gnoc` command and a Start menu folder (window, terminal, gnoc code). No administrator
  rights. `-Uninstall` removes it; `-Wsl` runs the previous WSL installer (now `install-windows-wsl.ps1`).
- `gnoc gui`: gnoc in a desktop window (Edge/Chrome app mode over a token-protected 127.0.0.1 server) with Chat
  and Code tabs. Code opens a project folder (native folder dialog, recent folders, or a GitHub owner/repo) and
  the agent edits and tests it there, with Changes / Review / Undo buttons; `gnoc gui --code [folder]` and the
  Start menu's "gnoc code" open it in Code mode. Allow/Deny approval buttons, Stop, New chat, and buttons that open
  the terminal chat or OpenCode. Works on Linux and macOS too.
- `gnoc-launcher.py`: the Windows launcher the updater already expected (venv, workspace junctions, update check).
- `gnoc_compat` now also stands in for `termios`/`tty` (console modes, VT input), `select` on the console and on
  pipes, and `readline`, so the terminal chat, type-ahead, Esc-to-interrupt and the pickers work in a Windows
  console. Bash-scripted features run under Git for Windows' bash, never WSL's `bash.exe`.
- `gnoc code` finds OpenCode's `.cmd` shim on Windows and says how to install it when it is missing; `/agents`
  prints its table where curses is missing.
- Windows release build (`scripts/tools/build_windows_release.ps1`, `.github/workflows/release-windows.yml`):
  `gnoc-chat-<version>-setup.exe` (Inno Setup, per user, no admin, Start menu, `gnoc` on PATH, uninstaller, opens
  gnoc at the end) and `gnoc-chat-<version>-portable.exe` (one file, unpacks itself once, installs nothing), both
  with their own Python and packages inside, launched by small native `gnoc.exe` / `gnoc-chat.exe` programs
  (`windows/`). Authenticode signing through Azure Trusted Signing or a .pfx (`scripts/tools/sign_windows.ps1`);
  signing switches on when a certificate is configured (unsigned until then), and the repository variable
  REQUIRE_SIGNED=true makes a tag build refuse to ship unsigned. A tag `v*` attaches the files to a draft GitHub release.
- First run in the window: a setup panel (free local model sized to the PC, or a cloud provider + API key checked
  with one live call), then straight into the chat. `/setup` in the window reopens it.
- Window fixes from an end-to-end QA pass: it no longer opens stuck on "starting gnoc" with Send hidden (and the
  page now follows the server's busy flag on every poll); Stop is safe at any moment and stops claude workers like
  Ctrl-C; `/help` and other long command output is shown whole (it was cut to its last 12,000 characters); New chat,
  `/resume` and `/fork` show the conversation they switch to; a cloud key that fails its check no longer replaces
  the key that worked; setup, folder and New chat clicks during a turn say why they wait instead of doing nothing;
  `--port` errors are a message, not a traceback.
- No terminal windows flashing up: the gnoc engine on Windows runs under python.exe with a hidden console (it used
  to run detached or under pythonw, so every nvidia-smi / llama-server it started opened a window of its own), the
  gnoc window starts its programs hidden too, and the engine's logon task runs without a window. Both uninstallers
  now run `windows/cleanup.ps1`, which stops the engine and the window and removes the `gnoc-engine` logon task;
  it leaves the desktop-link setups alone. An engine left running after an uninstall kept flashing a terminal.
- CI: a blocking Windows job installs the package from the zip, runs `gnoc help` and the window's server end to
  end, and keeps the zip as a build artifact; the full suite runs on Windows as advisory, like macOS.
  `scripts/tools/build_windows_zip.py` builds the package.

### Security (desktop window, 2026-12-01)

- An approval in the window shows exactly what will run. A carriage return, escape code, bidi override or
  zero-width character in a command used to be applied (`Remove-Item -Recurse $HOME<CR>Get-ChildItem` showed as
  `Get-ChildItem`); it is now shown as a visible `<CR>` / `<U+202E>` marker under a warning. A long command reached
  the window cut to 1500 characters with no marker; the window now gets up to 20,000 characters and the whole edit
  diff, and any cut question (window or messenger) says it was cut.
- The page runs only its own script (CSP nonce instead of `'unsafe-inline'`, `default-src 'none'`), and every
  response carries nosniff, no-referrer and same-origin resource/opener policies.
- The local server refuses another site's request even before the token (Origin and Sec-Fetch-Site), a negative
  or oversized Content-Length, a JSON body that is not an object, and a non-ASCII token without an exception.
- OpenCode / terminal buttons: the folder must be an existing directory (made absolute, so never an option);
  `;` is escaped for Windows Terminal and `"` / `\` for AppleScript on macOS.
- Portable .exe: `cmd.exe` is run from System32 by full path (one next to the .exe in Downloads ran instead), and
  DLLs load from System32 only. The launcher makes workspace junctions with `_winapi.CreateJunction`, not
  `cmd /c mklink`. See `docs/plans/gui-security.md`.

## 2026.11.28.1 (v0.0.4)

Production hardening (2026-11-29). No feature was added or removed; one safety check became stricter (below).
Details, security impact and rollback: `docs/plans/production-hardening.md`.

### Fixed in the release build

- `registry-mine.py --program` read `targets/{prog}/SCOPE.txt` literally and crashed on `fos.path.join`: the
  release builder rewrote the workspace path inside an f-string and left the `f` behind. The builder now keeps the
  f-string intact, and the source reads `GNOC_WORKSPACE` itself.
- The CI suite now skips, with a reason, the tests that need tools a stock runner lacks (ffmpeg, Pillow and
  numpy, a second loopback address on macOS) instead of failing on them.
- The macOS test row is advisory (it runs and reports, it cannot block): the suite still assumes Linux in places
  and hung there on its first full run. Linux on Python 3.10, 3.12 and 3.13 is the gate.

### Security

- `requests` 2.32.3 → 2.33.1 and `Pygments` 2.18.0 → 2.20.0: both had published advisories (requests: a `.netrc`
  credential leak, CVE-2024-47081, and a predictable temp file, CVE-2026-25645; Pygments: a regular-expression
  denial of service, CVE-2026-4539). Still hash-pinned; `pip-audit` reports none left.
- API keys are written owner-only from the first byte. `/<provider> api` and `/cloud` used to create
  `secrets.env.tmp` / `cloud-providers.json.tmp` with the default mode (0644) and chmod it afterwards, so for a
  moment every local user could read the keys.
- Screenshots for computer use go to a private temp file created atomically (was `tempfile.mktemp`, which another
  local user can race to read what was on screen).
- `gnoc-defender-helper` (runs as root) now refuses a quarantine or isolation when it cannot read this host's own
  addresses, its default gateway or the live admin sessions. Before, a failed lookup read as "nothing to protect"
  and the firewall change went ahead, and a missing `ip`/`ss` crashed it with a traceback.
- `immunefi-scope.sh` refuses a program slug containing `/`, `..` or other path characters.

### Fixed

- Installing on Python 3.10 failed: three pinned packages (Markdown, pycparser, soupsieve) had dropped 3.10. Each
  now has a second, older pin chosen by an environment marker. On Python below 3.11.5, soupsieve stays at 2.10,
  which carries three denial-of-service advisories with no fix that supports those Pythons (see requirements.txt).
- `orch_brain.py` did not even import on Python 3.10 or 3.11 (an f-string only 3.12 accepts); gnoc supports 3.10+.
- `registry-mine.py --program` crashed on every run (`fos.path`, and a path missing its f-string prefix).
- `immunefi-scope.sh` never used the program data it fetched: the JSON was piped into a `python3 -` that reads its
  script from the same stdin, so SCOPE.txt and PROGRAM.md always fell back to the empty skeleton.
- `hq search` without the sqlite3 command-line tool now says what to install instead of a traceback, and the
  renderer has a timeout.

### Added (checks, not features)

- `gnoc doctor` names what is wrong in `cloud-providers.json` (bad JSON, a bad entry) instead of the provider
  silently vanishing, and warns if that file, which can hold keys, is readable by other users.
- CI on every push and pull request: tests on Python 3.10, 3.12 and 3.13 (Linux) and 3.12 (macOS), lint, type
  check, shellcheck, dependency audit and a secret scan (blocking; reviewed false positives are listed in `.gitleaksignore`). `ci/check.sh` runs the same steps locally.
- Dependabot proposals for the pinned packages and the CI actions.
- `SECURITY.md`, `CONTRIBUTING.md` and this changelog.

### Tests

- 18 tests that passed only on the author's machine now pass, or skip with the reason, anywhere: they needed
  Flask, yara, the sqlite3 CLI, `ip`, `ssh`, a Debian `/etc/debian_version` or a word list, or read the interpreter's
  path. Two of them ran a real `sudo sysctl -w` on any machine with passwordless sudo; they no longer can.

## 2026.11.28 (v0.0.3)

One edition, the full hunt harness, every frontier lab's API with Claude first.
