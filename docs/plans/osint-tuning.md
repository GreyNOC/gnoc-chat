# OSINT tuning (2026-12-10)

- **Chat research.** A new read-only `osint` tool (new module `scripts/gnoc_osint.py`, stdlib only) answers
  passive questions about a domain: DNS records over DNS-over-HTTPS, registration over RDAP, names from
  certificate-transparency logs (crt.sh, then Cert Spotter), and the Wayback Machine's first and last capture.
  Every lookup goes to a public third-party service, never to the domain's own hosts. The tool is offered on world
  turns, and a question that names a domain ("who runs example.com") counts as world instead of as local work.
  Then gnoc chat is driven with OSINT questions on the local model, and what goes wrong is fixed.
- **Hunt passive recon.** `auto-target.py --remap` and the hunt `recon` tool share the module's
  certificate-transparency client. Sources are combined, not first-hit. The orchestrator's OSINT stamp is set
  only when a remap succeeds. A remap flags hosts that are new since the previous map. Liveness checks run in
  parallel under one overall deadline, and AAAA-only hosts are kept.
- **Threat-intel intake.** Zero-width and tag characters join the invisible-character scan (`CTRL`, and
  `INJECTION` matching after they are stripped). `fetch` and the outside-model `extract` backend obey
  `/privacy` and local-only. Cards relevant to a target's technology are recalled for the report.
- **Report export.** `osint(action=report, domain=...)`, `/osint report <domain>` and `gnoc osint report <domain>`
  write `reports/osint/<domain>/<date>/report.md` plus `report.json`, from fresh lookups. A hunt program's host
  map, new hosts and matching intel cards are added when they exist. Every fact names its source and time. The
  report goes through secret redaction and is offered to `/download`.
- **Security impact.** New outbound lookups go through `NETWORK_TOOLS`, so `/privacy web off` and local-only hold
  them. The tool refuses IP literals, internal names and NOSCOPE hosts, and it never contacts the domain itself.
  The covert-surveillance guard is unchanged, and the tool does no person lookups. The invisible-character scan
  gets wider. **Rollback:** revert the branch's commits. `gnoc_osint.py` is new, and every other change is a
  call site.
