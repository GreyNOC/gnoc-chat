"""gnoc_research.py - one question, looked up properly: the `research` tool.

A small model given web_search alone answered from the snippets, opened one page or none, and cited links it had never
seen (2026-12-28). research() does the legwork in code: it searches the web and the paper indexes at the same time,
opens the best pages, and returns the passages that bear on the question under numbered sources, with each paper's
year, citations and whether it was RETRACTED. What could not be read is listed too.

Papers come from OpenAlex and arXiv, or Crossref when OpenAlex refuses; all keyless. Their limits are kept: arXiv one
request every 3 seconds, Crossref one a second. Nothing identifying the user is sent. unseen_links() names links in an
answer that nothing this turn had shown.
"""
import html
import math
import re
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed

import gnoc_web

PAGES = 5           # web pages opened for one question
PAPERS = 5
PASSAGE = 480
MAX_OUT = 9000
SECONDS = 55        # for the whole lookup; what has arrived by then is what is used

_STOP = set("""a about across after all also am an and any are as at be because been being between both but by can could
did do does doing done during each effect effects else ever every find for from get give had has have having he her here
him his how i if in into is it its just know like look many may me might more most much my need no not now of off on one
only or other our out over please research say says she should show so some study studies such tell than that the their
them then there these they thing this those through to too under up us use used using very was we were what when where
which while who why will with would you your paper papers source sources evidence latest recent""".split())


def terms(text):
    """The words of a question that carry it, in order, each once."""
    words = re.findall(r"[^\W_][\w.+#'-]*[^\W_]|[^\W\d_]|\d+", str(text or "").lower())
    kept = [w.strip("'").removesuffix("'s") for w in words]
    kept = list(dict.fromkeys(w for w in kept if w and w not in _STOP))
    return kept or list(dict.fromkeys(words))


def _stem(w):
    return w if len(w) < 6 else w[:max(5, len(w) - 3)]


def _hits(text, stems):
    low = text.lower()
    return {s for s in stems if re.search(r"(?<![^\W_])" + re.escape(s), low)}


def passages(text, question, most=2, size=PASSAGE):
    """The parts of a page that bear on the question, in page order: rare words of the question count for more."""
    stems = {_stem(w) for w in terms(question)}
    blocks, cur = [], ""
    for line in str(text or "").splitlines():
        for part in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", line.strip()):
            if len(cur) + len(part) > size and cur:
                blocks.append(cur)
                cur = ""
            cur = (cur + " " + part).strip()[:size * 2]
    blocks = (blocks + [cur] if cur else blocks)[:4000]
    if not blocks or not stems:
        return []
    found = [_hits(b, stems) for b in blocks]
    weight = {s: math.log(1 + len(blocks) / (1 + sum(s in f for f in found))) for s in stems}
    ranked = sorted(range(len(blocks)), key=lambda i: (-sum(weight[s] for s in found[i]), i))
    # a menu or a list of links has the words but says nothing
    good = [i for i in ranked if found[i] and len(blocks[i]) > 60 and re.search(r"[a-z]{2,}\s+[a-z]{2,}\s+[a-z]{2,}",
                                                                             blocks[i])]
    if good:
        floor = 0.4 * sum(weight[s] for s in found[good[0]])
        good = [i for i in good if sum(weight[s] for s in found[i]) >= floor]
    return [blocks[i][:size + 80] for i in sorted(good[:most])]


# ---------------------------------------------------------------- papers
_gate = threading.Lock()
_last = {}


def _wait(name, gap):
    """Keeps a public index's own request rate. One caller at a time, `gap` seconds apart."""
    with _gate:
        left = _last.get(name, -1e9) + gap - time.monotonic()
        if left > 0:
            time.sleep(left)
        _last[name] = time.monotonic()


def _clean(s, cap=300):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", str(s or ""))).split())[:cap]


def _abstract(index):
    """OpenAlex gives an abstract as {word: [positions]}."""
    if not isinstance(index, dict):
        return ""
    spots = sorted((p, w) for w, ps in index.items() if isinstance(ps, list) for p in ps if isinstance(p, int))
    return " ".join(w for _, w in spots)[:6000]


def _openalex(query, n):
    r = gnoc_web._api_get("https://api.openalex.org/works", {"search": query, "per-page": str(n)})
    if r.status_code != 200:
        return None, f"OpenAlex answered HTTP {r.status_code}"
    out = []
    for w in (r.json() or {}).get("results") or []:
        where = w.get("primary_location") or {}
        out.append({
            "title": _clean(w.get("title") or w.get("display_name")), "year": w.get("publication_year"),
            "authors": [_clean((a.get("author") or {}).get("display_name"), 60) for a in w.get("authorships") or []],
            "venue": _clean((where.get("source") or {}).get("display_name"), 80),
            "url": w.get("doi") or where.get("landing_page_url") or w.get("id") or "",
            "open": (w.get("open_access") or {}).get("oa_url") or "", "cited": w.get("cited_by_count"),
            "retracted": w.get("is_retracted") is True, "type": _clean(w.get("type"), 30),
            "abstract": _abstract(w.get("abstract_inverted_index"))})
    return out, ""


def _crossref(query, n):
    _wait("crossref", 1.0)
    r = gnoc_web._api_get("https://api.crossref.org/works", {"query": query, "rows": str(n)})
    if r.status_code != 200:
        return None, f"Crossref answered HTTP {r.status_code}"
    out = []
    for w in ((r.json() or {}).get("message") or {}).get("items") or []:
        parts = ((w.get("issued") or {}).get("date-parts") or [[None]])[0] or [None]
        changed = [str(u.get("type") or "").lower() for u in w.get("updated-by") or [] if isinstance(u, dict)]
        out.append({
            "title": _clean((w.get("title") or [""])[0]), "year": parts[0],
            "authors": [_clean(f"{a.get('given', '')} {a.get('family') or a.get('name') or ''}", 60)
                        for a in w.get("author") or []],
            "venue": _clean((w.get("container-title") or [""])[0], 80),
            "url": "https://doi.org/" + str(w["DOI"]) if w.get("DOI") else str(w.get("URL") or ""), "open": "",
            "cited": w.get("is-referenced-by-count"), "retracted": "retraction" in changed,
            "type": _clean(w.get("type"), 30), "abstract": _clean(w.get("abstract"), 6000)})
    return out, ""


_ATOM = "{http://www.w3.org/2005/Atom}"


def _arxiv(query, n):
    words = [re.sub(r"[^\w.-]", "", w) for w in terms(query)][:6]
    _wait("arxiv", 3.1)
    r = gnoc_web._api_get("https://export.arxiv.org/api/query", {
        "search_query": " AND ".join(f"all:{w}" for w in words if w), "max_results": str(n), "sortBy": "relevance"})
    if r.status_code != 200:
        return None, f"arXiv answered HTTP {r.status_code}"
    if "<!DOCTYPE" in r.text[:2000] or "<!ENTITY" in r.text:
        return None, "arXiv sent something that is not its feed"
    try:
        feed = ET.fromstring(r.text.encode("utf-8"))
    except ET.ParseError:
        return None, "arXiv sent something that is not its feed"
    out = []
    for e in feed.iter(_ATOM + "entry"):
        def text(tag, cap=300, e=e):
            return _clean(e.findtext(_ATOM + tag), cap)
        url = text("id").replace("http://", "https://", 1)
        if "/abs/" not in url:
            continue
        out.append({"title": text("title"), "year": int(text("published")[:4] or 0) or None,
                    "authors": [_clean(a.findtext(_ATOM + "name"), 60) for a in e.iter(_ATOM + "author")],
                    "venue": "arXiv preprint", "url": url, "open": url.replace("/abs/", "/pdf/"), "cited": None,
                    "retracted": False, "type": "preprint", "abstract": text("summary", 6000)})
    return out, ""


def papers(question, n=PAPERS):
    """([paper], [what went wrong]). Papers about something else are dropped, and one listed twice is given once."""
    words = terms(question)
    query = " ".join(words[:12])
    notes, rows = [], []

    def ask(fn):
        try:
            return fn(query, max(n * 2, 8))
        except Exception as e:  # noqa: BLE001 - one index being down leaves the others
            return None, f"{fn.__name__.strip('_')} failed: {type(e).__name__}"

    def indexed():
        got, why = ask(_openalex)
        if got is None:
            notes.append(why)
            got, why = ask(_crossref)
        return got, why
    with ThreadPoolExecutor(2) as pool:
        for job in [pool.submit(indexed), pool.submit(ask, _arxiv)]:
            got, why = job.result()
            if got is None:
                notes.append(why)
            rows.append(got or [])
    stems = {_stem(w) for w in words}
    seen, out = set(), []
    for order, group in enumerate(rows):
        for at, p in enumerate(group):
            key = re.sub(r"\W+", "", p["title"].lower())
            share = len(_hits(p["title"] + " " + p["abstract"], stems)) / max(1, len(stems))
            if not key or not p["url"].startswith("http") or key in seen or share < 0.5:
                continue
            seen.add(key)
            # the index's own order, moved up by how much of the question the paper covers
            out.append((at + order * 0.5 - 6 * share, p))
    return [p for _, p in sorted(out, key=lambda t: t[0])[:n]], notes


# ---------------------------------------------------------------- the lookup
def _who(names):
    names = [a for a in names if a]
    return ", ".join(names[:3]) + (" et al." if len(names) > 3 else "")


def _paper_lines(i, p, question):
    head = f"[{i}] " + ("RETRACTED: " if p["retracted"] else "") + p["title"]
    facts = [_who(p["authors"]), str(p["year"] or ""), p["venue"],
             p["type"] if p["type"] and p["type"] not in ("article", "journal-article", "preprint") else "",
             f"cited {p['cited']} times" if isinstance(p["cited"], int) else ""]
    out = [head, "    " + "; ".join(f for f in facts if f), f"    {p['url']}"]
    if p["open"] and p["open"] != p["url"]:
        out.append(f"    free full text: {p['open']}")
    got = passages(p["abstract"], question, 2, 420)
    out += [f"    abstract: {t}" for t in got or ([p["abstract"][:420]] if p["abstract"] else [])]
    return "\n".join(out + ([] if p["abstract"] else ["    (no abstract in the index: open it before saying what it found)"]))


def _host(url):
    return (urllib.parse.urlparse(url).hostname or "").removeprefix("www.")


def pick(rows, n):
    """The results to open: best first, at most two from one site."""
    out, count = [], {}
    for title, url, snippet in rows or []:
        h = _host(url)
        if not h or count.get(h, 0) >= 2 or any(u.rstrip("/") == url.rstrip("/") for _, u, _ in out):
            continue
        count[h] = count.get(h, 0) + 1
        out.append((title, url, snippet))
    return out[:n]


def research(question, kind="both", in_scope=None, barred=None, seconds=SECONDS):
    """(text, [urls read]) for a question. in_scope / barred(host) name hosts this must not open."""
    end = time.monotonic() + seconds
    pool = ThreadPoolExecutor(8)
    notes, blocks, read, unread = [], [], [], []
    try:
        web = pool.submit(gnoc_web.search, question, 10) if kind != "papers" else None
        paper = pool.submit(papers, question) if kind != "web" else None
        rows = []
        if web:
            try:
                rows, note = web.result(timeout=max(1, end - time.monotonic() - 10))
                notes += [note] if note else []
            except Exception as e:  # noqa: BLE001
                notes.append(f"the web search failed: {type(e).__name__}")
        chosen = []
        for row in pick(rows, PAGES + 3):
            h = _host(row[1])
            if (in_scope and in_scope(h)) or (barred and barred(h)):
                unread.append(f"{row[1]} (a host of the active program: not opened here)")
            else:
                chosen.append(row)
        jobs = {pool.submit(gnoc_web.fetch, u, in_scope, barred): (t, u, s) for t, u, s in chosen[:PAGES]}
        pages = {}
        try:
            for job in as_completed(jobs, timeout=max(1, end - time.monotonic())):
                pages[jobs[job][1]] = job
        except TimeoutError:
            pass
        for title, url, snippet in chosen[:PAGES]:
            try:
                ok, text = pages[url].result() if url in pages else (False, "too slow")
            except Exception as e:  # noqa: BLE001
                ok, text = False, type(e).__name__
            status, _, body = text.partition("\n\n")
            got = passages(body, question) if ok and status.startswith("200") else []
            if got:
                read.append(url)
                blocks.append((f"{title}\n    {url}", got))
            else:
                why = status[:70] if not (ok and status.startswith("200")) else "nothing on the question in its text"
                unread.append(f"{url} ({why})")
                if snippet:
                    blocks.append((f"{title}\n    {url}\n    NOT READ, search snippet only", [snippet[:300]]))
        found = []
        if paper:
            try:
                found, why = paper.result(timeout=max(1, end - time.monotonic()))
                notes += why
            except Exception as e:  # noqa: BLE001
                notes.append(f"the paper search failed: {type(e).__name__}")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    if not blocks and not found:
        return "", []
    out = [f"RESEARCH on: {question[:300]}  (looked up {time.strftime('%Y-%m-%d')}; {len(read)} page(s) read, "
           f"{len(found)} paper(s) found)"]
    i = 0
    for head, texts in sorted(blocks, key=lambda b: "NOT READ" in b[0]):
        i += 1
        out.append(f"[{i}] {head}\n" + "\n".join(f"    > {t}" for t in texts))
    if found:
        out.append("PAPERS")
    for p in found:
        i += 1
        out.append(_paper_lines(i, p, question))
        read.append(p["url"])
    text = "\n".join(out)
    if len(text) > MAX_OUT:
        text = text[:MAX_OUT].rsplit("\n", 1)[0] + "\n(cut here; ask a narrower question for the rest)"
    tail = []
    if unread:
        tail.append("Not read: " + "; ".join(unread[:6]))
    if notes:
        tail.append("Notes: " + "; ".join(dict.fromkeys(notes)))
    return text + "".join("\n" + t[:900] for t in tail), read


HOW = ("Answer from these sources: put [n] after each claim and list the links you used. Say what they do not settle, and "
       "say so when they disagree. A retracted paper supports nothing. An abstract or a snippet is not the full text: "
       "web_fetch a source before resting an important claim on it.")


# ---------------------------------------------------------------- links in an answer
_LINK = re.compile(r"https?://[^\s<>\"'`\]|]+")


def _bare(url):
    url = url.rstrip(".,;:!?*_")
    while url.endswith(")") and url.count("(") < url.count(")"):
        url = url[:-1].rstrip(".,;:!?*_")
    url = re.sub(r"^https?://(?:www\.)?", "", url.split("#")[0], flags=re.I)
    return urllib.parse.unquote(url).rstrip("/").lower()


def unseen_links(answer, seen, most=5):
    """Links in an answer that appear in none of the texts in `seen` (what the user wrote and the tools returned).
    A site's front page is let through when any page of that site was seen."""
    links = _LINK.findall(re.sub(r"```.*?(?:```|\Z)", "", str(answer or ""), flags=re.S))
    if not links:
        return []
    known = {_bare(u) for t in seen for u in _LINK.findall(str(t or ""))}
    hosts = {k.split("/")[0] for k in known}
    out = []
    for u in links:
        b = _bare(u)
        if b and b not in known and not ("/" not in b and b in hosts) and b not in map(_bare, out):
            out.append(u.rstrip(".,;:!?*_)"))
    return out[:most]
