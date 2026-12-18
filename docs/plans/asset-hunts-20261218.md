# Asset hunts (2026-12-18)

- Add `gnoc_assets.py`: parse/normalize buckets (S3/GCS/Azure), container images, source repos, app ids,
  public IPs/CIDRs and named assets; derive typed scope rows, safe `=host` rows, probe URLs and exact-asset
  matchers (one bucket row never opens another bucket, one image repo never opens a sibling repo).
- Extend `bbtools/lib_scope.py` with `parse_scope_assets` / `asset_in_scope` / `url_in_scope`; let
  `program_allows` and the URL-aware `in_scope` (used by `bh.req`, `lib_egress`, `burp_ext`) accept an
  explicitly scoped asset before the third-party floor, with NOSCOPE and internal-IP checks still first.
- Extend `gnoc_endpoint` to mint/promote assets (typed SCOPE row + safe host rows, one stable handle per
  asset, refresh across spellings), and wire the same targets through `/endpoint`, `/hunt`, `/redteam`,
  `/mission`, `gnoc endpoint add` and typed hunt orders; render an ASSET HUNT prompt block.
- Add `gnoc_tools/assets.py`: `bucket_probe` (read-only exposure sweep/list/get, put asks first) and
  `container_probe` (registry Bearer flow, tags/manifest/config, env hidden by default, capped in-memory
  layer scan, no off-host redirects), both through the existing gate/capture/rate path and tool sets.
- QAQC: 32 new tests in `scripts/test_gnoc_assets_20261218.py`, the existing scope/endpoint/agent suites,
  the hook parsers skip typed rows, then `gnoc_release.py all` + leak scan + signed package.
