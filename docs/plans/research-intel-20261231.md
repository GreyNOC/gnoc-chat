# Research and vulnerability intelligence (2026-12-31)

- Engine 1.9.0 recognizes reranker GGUFs (rank pooling / rerank name, no template), starts them with `--reranking`
  (or `--embedding --pooling rank` on older llama.cpp), serves `/v1/rerank` and `/api/rerank` (Jina/Cohere and TEI
  request shapes), exposes `details.capabilities` in `/api/tags`, and refuses rerankers on chat/embed endpoints.
- Chat `gnoc_rerank.py` discovers a stored reranker (preferred) or embedding model through the local engine,
  scores research candidates locally, and falls back to the lexical order on any error or missing model.
- `research` gains Europe PMC, direct DOI/arXiv/PMID/PMCID lookup, open-access full-text passages, PMID/PMCID
  fields, and optional candidate reranking; existing web/page/paper behaviour and tests stay intact.
- New `vuln` tool, `/vuln` slash command and `gnoc vuln` CLI: CVE enrichment from NVD, OSV, FIRST EPSS and the
  cached CISA KEV catalogue; exact OSV package queries with fixed versions and CVE alias enrichment; NVD keyword
  search with KEV matches. Web flow gating, secret refusal, untrusted fencing and QAQC cases included.
- Security impact: new outbound calls go only to public keyless feeds with timeouts and body caps; no new permission
  or scope bypass. Rollback: revert `gnoc_engine.py` (marker 1.9.0), `gnoc_rerank.py`, `gnoc_vuln.py`,
  `gnoc_tools/vuln.py` and the tool-registry/prompt/doc changes; cached KEV lives only under `~/.cache/gnoc/vuln`.
