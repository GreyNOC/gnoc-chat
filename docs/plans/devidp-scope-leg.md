# devidp scope leg

- Restore `targets/<program>/hunts/<lane>/RUNBOOK-BY-HAND.md` from the clean `.save`
  and replace the wrong `/multipass/automatic-login` step with the collector endpoints the captures prove.
- Add `LEG-ALLOW.tsv`, an operator-owned exact-host, method, expiry and purpose list under
  `targets/<program>/`; the model cannot write it, and the normal scope gate never reads it.
- Make `http_request`/`_send` refuse to follow redirects by default so an in-scope URL cannot silently
  reach an off-scope host; return the 3xx and its `Location` for the runbook to inspect.
- Let `browser` accept an explicit `leg=<id>` and permit only exact hosts from that unexpired row, recording
  every leg use in the capture; the general `program_allows` gate stays closed.
- Tests cover expired rows, wrong hosts, subdomains, wrong methods, missing files, model writes, and the
  redirect stop, plus the full suite. Rollback is the release commit before this change.
