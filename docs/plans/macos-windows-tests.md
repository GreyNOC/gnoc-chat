# macOS and Windows test runs

2026-12-12. The advisory macOS and Windows full-suite jobs had never passed. A verbose macOS run listed 172
failures; the Windows run stopped at collection (scripts/gnoc re-ran pytest under UTF-8 mode and exited it) and,
once past that, hung on single tests. Most failures were the suite's own Linux assumptions, but several were real
bugs that only show on those systems, some in safety checks.

## Plan

- Paths: compare a realpath against resolved roots too (macOS's temp folder and a linked repo are links), and
  take a root off a grep line only at its start, longest first.
- Safety checks that read tool output: grep asks for `--null` (BSD grep reads `-Z` as decompress, so a key body
  leaked in context lines), apply_patch reads BSD patch's "Patching file" lines and refuses a dry run that names
  no file (a prefixed header patched a hook), the scope gate drops address domains without `grep -P`.
- Platform gaps: `gnoc_compat.pid_alive` (job health had read /proc only), pure-Python dpkg version compare
  (vulnwatch compared nothing without dpkg), macOS system dirs for launch, filtered node runs as TAP, a walk up
  that ends at a Windows drive root, the defend runner's timeout no longer closes a pipe a thread reads, and the
  servers gnoc owns listen without a reverse-DNS lookup of 127.0.0.1 (~30 s on the macOS runner).
- Tests that assumed Linux take the platform's answer (bash_profile, BSD sed, the desktop tool, pty draining)
  rather than being skipped wholesale; each change says why in place.
- Rollback: revert the branch. Linux behaviour is unchanged except grep's flag spelling and the filtered node
  reporter, both covered by tests.
