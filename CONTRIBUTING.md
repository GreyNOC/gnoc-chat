# Contributing to gnoc chat

The rules every change follows, human or AI, are in [AGENTS.md](AGENTS.md). This page is the practical part:
how to set up, what to run, and what a pull request needs.

## Set up

gnoc needs Python 3.10 or newer. Work in a virtual environment so nothing lands in your system Python:

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt   # the exact runtime set users get
python -m pip install -r ci/requirements-dev.txt             # pytest, ruff, mypy, shellcheck, pip-audit
```

## Check your change

```sh
ci/check.sh --fast   # lint, types, shell scripts, dependency audit (about a minute)
ci/check.sh          # all of the above, then the full test suite (several minutes)
```

These are the same steps CI runs on every pull request (`.github/workflows/ci.yml`). Some tests need a system
tool (jq, the sqlite3 command-line tool, an English word list at `/usr/share/dict/words`); without it they skip
and say why, so a skip in your run is not a failure, but CI installs them and runs everything.

A test run uses the checkout as its workspace and leaves `targets/`, `reports/` and `.claude/` there (all
git-ignored).

### Lint and type checks are a ratchet

Older files predate the lint rules. `ci/ruff-clean.txt` and `ci/mypy-clean.txt` list the files that are clean
today, and CI keeps them clean. Every file is checked for real bugs (syntax errors, undefined names) whatever
the lists say. When you clean up a file, add it to the list in the same pull request. Never remove a file from a
list to make CI pass.

## Dependencies

Standard library first. A new runtime dependency needs a stated reason in the commit and in `requirements.txt`,
gnoc must still start without it, and it must be pinned with hashes:

```sh
python3 scripts/tools/gnoc_reqhash.py requirements.txt   # rewrites the --hash lines from PyPI
pip-audit -r requirements.txt --require-hashes            # no known vulnerabilities
```

## Pull requests

- One topic per pull request, conventional commit messages (`fix:`, `feat:`, `test:`, `ci:`, `docs:`).
- New behaviour comes with tests, including the refusal, the timeout and the malformed input.
- Say what the change does to security and how to roll it back.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".

Security problems go through [SECURITY.md](SECURITY.md), not public issues.
