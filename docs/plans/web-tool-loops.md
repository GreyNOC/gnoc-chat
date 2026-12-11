# Web search and fetch loops

2026-12-11. A chat on a local model asked for a place to eat in a small town. One turn sent the same web_search
five times and the same web_fetch (a review site that turns automated readers away) four times, then wrote "I've hit
the search rate limit" over and over until its reply was cut. The exact-repeat breaker only stops a call the 4th
time, and DuckDuckGo refuses automated searches from some networks, so nothing useful came back at all.

## Plan

- The second identical web_search or web_fetch in a turn is answered from the first ("already ran this turn");
  the third switches that tool off for the rest of the turn. Query case and spacing do not count.
- A search that every source refused or could not reach, or a second empty search, switches web_search off for
  the turn and tells the model to answer and say once that the search could not be done.
- A fetched page that answered 401/403/429/451/503 says the site refused an automated reader.
- Search falls back to Wikipedia's search API when DuckDuckGo refuses or finds nothing
  (`GNOC_SEARCH_WIKI_LANG`, default `en`, `off` to disable), and asks the user's own SearXNG first when
  `GNOC_SEARXNG_URL` is set (https, or http on this machine only).
- Tests: repeats, rewording, new turn, refusal, network failure, 403 note, both fallbacks, bad settings.

Security impact: two new outbound hosts for searches only (`<lang>.wikipedia.org`, and the SearXNG URL the user
sets). Both go through the same privacy switches as web_search, since the fallback runs inside it. The language
code is checked before it is put in a host name. Rollback: revert the commit.
