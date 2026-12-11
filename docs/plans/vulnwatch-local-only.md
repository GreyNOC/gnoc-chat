# Vulnerability watch obeys local-only

2026-12-10. gnoc code is adding Privacy and Defense settings that drive gnoc chat's own switches. With local-only
on, the privacy report says nothing leaves this computer, but the defender's hourly vulnerability watch still
downloaded the CISA KEV and NVD feeds and sent lockfile package names to OSV.

## Plan

- Refuse every vulnwatch request in `http_json`, its one network door, while `gnoc_privacy.local_only()` is true.
- Keep the local half of a pass (installed packages, pending security updates, cached announcements) running.
- Say so in the pass's notes, and list the watch in `/privacy`.
- Tests: refused before urlopen (file switch and `GNOC_OFFLINE`), still fetches when off, a full pass in
  local-only mode makes no request and still reports pending security updates.

Security impact: narrows what leaves the computer; no gate loosened. Rollback: revert the commit.
