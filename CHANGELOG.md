# Changelog

What changed in each release, newest first. Dates are UTC. The version in `VERSION` is stamped by the release
builder when a release is cut, so "Unreleased" collects the work in between.

## Unreleased

Nothing yet.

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
