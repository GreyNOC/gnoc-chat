# Privacy audit follow-ups (2026-12-08)

- Standalone `gnoc-engine` auto-update reads the same `/privacy` file even when `gnoc_privacy.py` is not bundled.
- Onboarding and `/privacy` text state exactly what the update check sends (IP + `gnoc-chat-updater`, no identifier).
- `local-only` stops Telegram schedule delivery, gateway sends/approval prompts, and the vulnwatch network pass.
- The public `/healthz` check uses `gnoc-chat-healthcheck/1` so the site's own analytics can exclude it.
- Each gate gets a negative test (privacy file says no, nothing is sent), then the affected suites and lint run.
