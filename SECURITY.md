# Security policy

gnoc chat runs commands and edits files on your machine for a language model, so its safety checks are part of
the product, not an add-on. This page says how to report a problem and what is in scope.

## Reporting a vulnerability

Please report privately, not in a public issue:

- Use GitHub's private reporting: the repository's **Security** tab, then **Report a vulnerability**.
- Include the gnoc version (the `VERSION` file), your platform, and the smallest steps that show the
  problem. A transcript with your keys removed helps; gnoc's own redaction already strips keys it knows about.

You should get a first answer within 7 days. A confirmed issue is fixed in a signed release, and you are credited
in the release notes unless you ask not to be.

## Supported versions

Only the latest release gets fixes. `gnoc update` installs it and checks its signature first.

## What counts

Anything that gets around one of the safety invariants in [AGENTS.md](AGENTS.md):

- approval gating (an action that changes something runs without the user's yes, outside auto mode)
- scope enforcement (a testing tool reaches a host outside the scope the user set)
- secret redaction (a key from `~/.config/gnoc/secrets.env` reaches a model, a transcript, a log or a message)
- injection and invisible-character scanning of text gnoc loads
- "only the user sets a schedule", "the model never chooses a message recipient",
  "a repo cannot grant itself permissions", typed-only `/file`, and signed updates

Also in scope: a local privilege problem in `gnoc-defender-helper` (it runs as root), a key or token file that is
readable by other local users, and any crash that turns a refusal into an action.

Out of scope: what a model says (wrong answers are a quality problem, not a vulnerability), findings that need an
attacker who already controls your user account, and the security of the model providers themselves.

## Where secrets live

API keys and bot tokens go in `~/.config/gnoc/secrets.env` (or inline in `cloud-providers.json` for a custom
provider). gnoc creates both owner-only (mode 600) and `gnoc doctor` warns if either becomes readable by others.
Never commit them: `.gitignore` excludes them and CI runs a secret scan on every push.
