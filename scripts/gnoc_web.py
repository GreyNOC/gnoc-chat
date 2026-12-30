"""gnoc_web.py - reading the public web (vendor docs, advisories, prior art) and checking Burp's Proxy history.

fetch(url)          GET a public page and return readable text. Refuses private, loopback and link-local
                    addresses; a URL on the ACTIVE program's scope is not fetched here (the agent must use
                    http_request so it is captured, rate-limited and identified as research traffic).
search(query)       DuckDuckGo's HTML endpoint, no API key: [(title, url, snippet)]. A SearXNG instance the
                    user set (GNOC_SEARXNG_URL) is asked first; Wikipedia's search is the fallback when the
                    engines refuse or return nothing (GNOC_SEARCH_WIKI_LANG, "off" to turn it off).
burp_history(method, url)  is this exchange in Burp's Proxy history? (raw Burp panels for a filing come from
                    Proxy history; Repeater normalises paths and fakes negatives on path-shape claims).
"""
import html
import ipaddress
import os
import re
import socket
import threading
import time
import urllib.parse

WS = (os.environ.get("GNOC_WORKSPACE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


_here = threading.local()   # for the fetch this thread is doing: the addresses checked, and one cookie jar


def public_host(host):
    """True only when every address the host resolves to is public. What was checked is kept, and _get connects to
    exactly that: a name looked up again for the request could answer with a private address the second time."""
    try:
        infos = socket.getaddrinfo(host, None)
        ips = list(dict.fromkeys(i[4][0] for i in infos))
        ok = bool(ips) and all("%" not in ip and _public(ipaddress.ip_address(ip)) for ip in ips)
    except (OSError, ValueError):     # UnicodeError, for a name like a..example, is a ValueError
        return False
    if ok:
        _here.__dict__.setdefault("ips", {})[host] = ips
    return ok


def _public(ip):
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in ipaddress.ip_network("64:ff9b::/96"):    # NAT64 carries an IPv4 address
            inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return public_ip4(inner)
        if ip.is_site_local:
            return False
    return public_ip4(ip)


def public_ip4(ip):
    # 100.64/10 is carrier NAT: not "private" to ipaddress, not public either
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")))


_CUT = {t: re.compile(rf"(?i)</{t}\s*>") for t in ("script", "style", "noscript", "svg", "nav", "footer")}
_CUT["!--"] = re.compile("-->")


def _without(body):
    """The page without scripts, styles, menus and comments. One pass: a closing tag that is missing is looked for
    once, where a pattern for the pair started over at every opening one and could hold the whole app for minutes."""
    out, at, gone = [], 0, set()
    for m in re.finditer(r"(?i)<(?:(script|style|noscript|svg|nav|footer)\b|!--)", body):
        tag = (m.group(1) or "!--").lower()
        if m.start() < at or tag in gone:
            continue
        end = _CUT[tag].search(body, m.end())
        if not end:
            gone.add(tag)
            continue
        out.append(body[at:m.start()])
        at = end.end()
    return " ".join(out + [body[at:]])


_TAG = re.compile(r"</?[a-zA-Z!?][^<>]*>")       # a "<" that opens no tag stays: p < 0.05


def to_text(body, ctype=""):
    if "html" not in (ctype or "").lower() and not re.search(r"(?i)<html|<body|<div", body[:2000]):
        return body
    body = _without(body)
    body = re.sub(r"(?i)<(?:br|/p|/div|/li|/h\d|/tr|/pre)\b[^<>]*>", "\n", body)
    body = re.sub(r"(?i)<li\b[^<>]*>", "\n- ", body)
    body = html.unescape(_TAG.sub(" ", body))
    lines = [" ".join(ln.split()) for ln in body.splitlines()]
    return "\n".join(ln for ln in lines if ln)


MAX_PAGE, MAX_PDF = 5_000_000, 40_000_000        # bytes read of one page; the rest is not asked for


class _Page:
    """What came back, read up to the limit."""

    def __init__(self, r, data):
        self.status_code, self.headers, self.url, self.content = r.status_code, r.headers, r.url, data

    @property
    def text(self):
        data, ctype = self.content, str(self.headers.get("content-type") or "")
        m = re.search(r"(?i)charset=[\"']?([\w.:-]+)", ctype) or re.search(
            r"(?i)<meta[^<>]{0,300}?charset=[\"']?([\w.:-]+)", data[:4096].decode("latin-1"))
        for name in ([m.group(1)] if m else []) + ["utf-8-sig", "cp1252"]:
            try:
                return data.decode(name, "replace" if m and name == m.group(1) else "strict")
            except (LookupError, UnicodeDecodeError):
                continue
        return data.decode("utf-8", "replace")


def _session():
    from curl_cffi import requests as creq
    return creq.Session()


def _get(url, timeout=25):
    from curl_cffi import CurlOpt
    # redirects are NOT followed here: the destination of a hop would only be checked after it had been fetched.
    # fetch() follows them one at a time, each destination checked like a first URL before it is asked for.
    u = urllib.parse.urlsplit(url)
    kept = getattr(_here, "session", None)
    s = kept or _session()
    ips = getattr(_here, "ips", {}).get(u.hostname)
    s.curl_options = {}
    if ips and u.hostname not in ips:
        to = ",".join(f"[{ip}]" if ":" in ip else ip for ip in ips)
        s.curl_options = {CurlOpt.RESOLVE: [f"{u.hostname}:{u.port or (443 if u.scheme == 'https' else 80)}:{to}"]}
    end = time.monotonic() + timeout
    try:
        r = s.get(url, impersonate="chrome124", timeout=timeout, allow_redirects=False, stream=True,
                  headers={"User-Agent": UA})
        try:
            most = MAX_PDF if "application/pdf" in str(r.headers.get("content-type") or "").lower() else MAX_PAGE
            data = bytearray()
            for chunk in r.iter_content():
                data += chunk
                if len(data) > most:
                    break
                if time.monotonic() > end:
                    raise TimeoutError(f"still arriving after {timeout} seconds")
            return _Page(r, bytes(data[:most]))
        finally:
            r.close()
    finally:
        if not kept:
            s.close()


MAX_HOPS = 5


def fetch(url, in_scope=None, barred=None):
    """(ok, text), after up to MAX_HOPS redirects. in_scope(host) says the host belongs to the active program,
    barred(host) that the program put it out of bounds; neither is opened, at the start or at the end of a redirect."""
    first = url
    _here.ips, _here.session = {}, None
    try:
        for _ in range(MAX_HOPS + 1):
            ok, got = _fetch_one(url, in_scope, barred)
            if ok != "redirect":
                return (ok, got) if ok or url == first else (False, f"{first} redirects to {url[:300]}: {got}")
            if _here.session is None:       # a site may set a cookie on the way and send you round again without it
                _here.session = _session()
            url = got
        return False, f"{first} redirects more than {MAX_HOPS} times; not read"
    finally:
        if _here.session is not None:
            _here.session.close()
        _here.ips, _here.session = {}, None


def _plain(url):
    """The URL with its host spelled the one way every parser reads alike, or None: the host that is checked has to
    be the host that is connected to."""
    url = str(url or "").strip()
    if re.search(r"[\\\x00-\x20\x7f]", url.split("?")[0].split("#")[0]):
        head, sep, rest = url.partition("://")
        host, slash, path = rest.partition("/")
        if re.search(r"[\\\x00-\x20\x7f]", host):
            return None
        url = head + sep + host + slash + urllib.parse.quote(path, safe="/%:?#[]@!$&'()*+,;=~\\|{}^`\"<>")
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
        host = u.hostname or ""
        if u.scheme not in ("http", "https") or not host:
            return None
        clean = host if ":" in host else host.rstrip(".").encode("idna").decode("ascii")
    except ValueError:
        return None
    if clean == host and "@" not in u.netloc:
        return url
    clean = f"[{clean}]" if ":" in clean else clean
    return urllib.parse.urlunsplit((u.scheme, clean + (f":{port}" if port else ""), u.path, u.query, u.fragment))


def pdf_text(data):
    """(text or None, why not). pypdf when it is installed, else the pdftotext program."""
    try:
        import io

        import pypdf
        pages = pypdf.PdfReader(io.BytesIO(data)).pages
        text = "\n".join((pages[i].extract_text() or "") for i in range(min(len(pages), 60)))
        if len(pages) > 60 and text.strip():
            text += f"\n(60 of the {len(pages)} pages were read)"
        return (text, "") if text.strip() else (None, "the PDF has no text in it (scanned pages?)")
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001 - a broken PDF is an answer, not a crash
        return None, f"the PDF could not be read ({type(e).__name__})"
    import shutil
    import subprocess
    exe = shutil.which("pdftotext")
    if not exe:
        return None, ("this is a PDF, and no PDF reader is installed here (`pip install pypdf`, or the poppler-utils "
                      "package); look for an HTML version")
    import os
    import tempfile
    src, tmp = "-", ""
    try:
        if os.name == "nt":   # the pdftotext that comes with Git for Windows reads files, not stdin
            fd, tmp = tempfile.mkstemp(suffix=".pdf")
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            src = tmp
        r = subprocess.run([exe, "-q", "-l", "60", "-enc", "UTF-8", src, "-"], input=b"" if tmp else data,
                           capture_output=True, timeout=25)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"the PDF could not be read ({type(e).__name__})"
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
    text = r.stdout.decode("utf-8", "replace").replace("\f", "\n")
    return (text, "") if text.strip() else (None, "the PDF has no text that can be read (scanned pages?)")


def _fetch_one(url, in_scope, barred):
    """(ok, text), or ("redirect", the next URL)."""
    url = _plain(url)
    if not url:
        return False, "only http(s) URLs"
    u = urllib.parse.urlparse(url)
    if in_scope and in_scope(u.hostname):
        return False, (f"{u.hostname} is in the active program's scope: use http_request (captured, rate-limited, "
                       "identified) instead of web_fetch")
    if barred and barred(u.hostname):
        return False, f"refused: {u.hostname} is listed out of scope for the active program"
    if not public_host(u.hostname):
        return False, f"refused: {u.hostname} does not resolve to public addresses only"
    try:
        r = _get(url)
        if r.status_code in (429, 503):
            # one polite retry: Wikimedia answered a single fetch with 429 and the model gave the source up
            # (2026-10-24); a minute later the same request was a 200
            ra = str(r.headers.get("retry-after") or "")
            time.sleep(min(8.0, float(ra)) if ra.replace(".", "", 1).isdigit() else 3.0)
            r = _get(url)
    except Exception as e:
        return False, f"fetch failed: {type(e).__name__}: {e}"
    if 300 <= r.status_code < 400:
        loc = r.headers.get("location", "")
        if not loc:
            return True, f"{r.status_code} {url} (a redirect to nowhere)"
        return "redirect", urllib.parse.urljoin(url, loc)
    ctype = r.headers.get("content-type", "") or ""
    data = getattr(r, "content", None)
    if isinstance(data, bytes) and (data[:5] == b"%PDF-" or "application/pdf" in ctype.lower()):
        text, why = pdf_text(data)
        if text is None:
            return False, f"{url}: {why}"
        return True, f"{r.status_code} {r.url}\n\n{text}"
    text = to_text(r.text or "", ctype)
    if isinstance(data, bytes) and len(data) >= MAX_PAGE:
        text += f"\n(the page is longer: only its first {MAX_PAGE // 1_000_000} MB were read)"
    return True, f"{r.status_code} {r.url}\n\n{text}"


SEARCH_URL = "https://html.duckduckgo.com/html/"
# DuckDuckGo answers an automated client it does not trust with a 202 "anomaly" page (a challenge, no results)
# instead of an error. Read as a results page it gave "no results", and the model then said it did not know what a
# well-known town was, with nothing telling it the search had been refused.
_CHALLENGE = re.compile(r"(?i)anomaly-modal|anomaly\.js|challenge-form|unfortunately,? bots use duckduckgo")


def _post(url, data, timeout=25):
    from curl_cffi import requests as creq
    return creq.post(url, data=data, impersonate="chrome124", timeout=timeout, allow_redirects=False,
                     headers={"User-Agent": UA, "Referer": SEARCH_URL})


def _strip(fragment):
    return " ".join(html.unescape(_TAG.sub("", fragment)).split())


def _results(text, n):
    out = []
    for m in re.finditer(r'(?s)<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>.*?'
                         r'class="result__snippet"[^>]*>(.*?)</a>', text or ""):
        href = html.unescape(m.group(1))
        q = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        url = q.get("uddg", [href])[0]
        out.append((_strip(m.group(2)), url, _strip(m.group(3))))
        if len(out) >= n:
            break
    return out


def _why_empty(r):
    status = getattr(r, "status_code", None)
    if _CHALLENGE.search(getattr(r, "text", "") or ""):
        return f"the search engine refused this automated search (HTTP {status}, a bot challenge page)"
    if status != 200:
        return f"the search engine answered HTTP {status}"
    return "the results page had no results (or changed shape)"


# The fallbacks are JSON APIs, so they are asked as what they are, not through a browser fingerprint. Wikimedia's
# API policy asks every client for a User-Agent that names it and gives a way to reach its maintainers.
API_UA = "gnoc-chat (+https://github.com/GreyNOC/gnoc-chat)"
_WIKI_LANG = re.compile(r"^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$")


def _api_get(url, params, timeout=20):
    from curl_cffi import requests as creq
    return creq.get(url, params=params, timeout=timeout, allow_redirects=False,
                    headers={"User-Agent": API_UA, "Accept": "application/json"})


def _searxng_url():
    """The user's own SearXNG instance (GNOC_SEARXNG_URL), or None. https anywhere; plain http only on this
    machine, where a self-hosted instance usually listens. Its JSON output has to be enabled in its settings."""
    raw = (os.environ.get("GNOC_SEARXNG_URL") or "").strip()
    if not raw:
        return None
    u = urllib.parse.urlparse(raw)
    if u.scheme == "https" and u.hostname:
        return raw.rstrip("/")
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"):
        return raw.rstrip("/")
    return None


def _searxng(base, query, n):
    r = _api_get(base + "/search", {"q": query, "format": "json"})
    if r.status_code != 200:
        return [], f"SearXNG answered HTTP {r.status_code}"
    out = []
    for row in (r.json() or {}).get("results") or []:
        url = str(row.get("url") or "")
        if url.startswith(("http://", "https://")):
            out.append((_strip(str(row.get("title") or url)), url, _strip(str(row.get("content") or ""))))
        if len(out) >= n:
            break
    return out, ("" if out else "SearXNG had no results")


def _wiki_lang():
    lang = (os.environ.get("GNOC_SEARCH_WIKI_LANG") or "en").strip().lower()
    if lang in ("off", "no", "none", "0", "false"):   # "off" is also three letters, the shape of a language code
        return None
    return lang if _WIKI_LANG.match(lang) else None


def _wikipedia(lang, query, n):
    base = f"https://{lang}.wikipedia.org"
    r = _api_get(base + "/w/api.php", {"action": "query", "list": "search", "srsearch": query,
                                       "srlimit": str(max(1, min(n, 20))), "format": "json", "utf8": "1"})
    if r.status_code != 200:
        return [], f"Wikipedia answered HTTP {r.status_code}"
    out = []
    for row in ((r.json() or {}).get("query") or {}).get("search") or []:
        title = str(row.get("title") or "").strip()
        if title:
            out.append((title, f"{base}/wiki/" + urllib.parse.quote(title.replace(" ", "_")),
                        _strip(str(row.get("snippet") or ""))))
    return out, ("" if out else "Wikipedia had no matching article")


def refused(note):
    """True when a search note says the engines turned the search away or could not be reached, rather than
    finding nothing: searching again this turn only asks the same refusing server again."""
    return bool(re.search(r"(?i)bot challenge|answered HTTP (?:4\d\d|5\d\d|202)|search failed", note or ""))


def search(query, n=8):
    """([(title, url, snippet)], note). The user's SearXNG first when one is set; then DuckDuckGo's GET page and the
    same search as the form POST the page itself sends, which DuckDuckGo serves when it challenges the GET; then
    Wikipedia's search API. Rows from a fallback come with a note that names the source and why it was used, and an
    empty list comes with a note that says why.

    DuckDuckGo refuses automated searches from some networks outright (a 202 challenge page for every query). With
    no other source the model was left with nothing, guessed, and placed a Michigan town in the wrong part of the
    state; an encyclopedia article is a far better footing than no result at all (2026-12-11)."""
    why = []
    base = _searxng_url()
    if base:
        try:
            out, note = _searxng(base, query, n)
        except Exception as e:  # noqa: BLE001 - a dead or misconfigured instance falls through to the others
            out, note = [], f"search failed: SearXNG: {type(e).__name__}: {e}"
        if out:
            return out, ""
        why.append(note)
    for attempt in ("get", "post"):
        try:
            if attempt == "get":
                r = _get(SEARCH_URL + "?q=" + urllib.parse.quote(query))
            else:
                r = _post(SEARCH_URL, {"q": query})
        except Exception as e:
            why.append(f"search failed: {type(e).__name__}: {e}")
            continue
        out = _results(getattr(r, "text", "") or "", n) if getattr(r, "status_code", None) == 200 else []
        if out:
            return out, ""
        why.append(_why_empty(r))
    lang = _wiki_lang()
    if lang:
        try:
            out, note = _wikipedia(lang, query, n)
        except Exception as e:  # noqa: BLE001
            out, note = [], f"search failed: Wikipedia: {type(e).__name__}: {e}"
        if out:
            return out, ("results from Wikipedia only, because the web search did not work: "
                         + "; then ".join(dict.fromkeys(why)))
        why.append(note)
    if all(w.startswith("search failed") for w in why):
        return None, why[-1]
    return [], "no results: " + "; then ".join(dict.fromkeys(why))


# Burp's MCP extension serves the legacy SSE transport at its root; BURP_MCP overrides the address.
BURP_MCP = os.environ.get("BURP_MCP", "http://127.0.0.1:9876").rstrip("/")


def _burp_call(tool, arguments, timeout=15.0):
    """One tool call on Burp's MCP server, returning the tools/call result. It used to load
    scripts/burp-mcp-cli.py, which only the operator's workspace has, so on any other install the import failed
    and the caller reported it as "Burp MCP unreachable", sending the user to check a Burp that was fine. The SSE
    client now lives in gnoc_mcp; a session per lookup, because a cached one held a reader thread and a server
    session open for the life of the chat and died silently on the stream's idle timeout."""
    import gnoc_mcp
    # handshake + call stay inside the 30 s deadline the tool layer puts around this lookup
    t = gnoc_mcp._session({"transport": "sse", "url": BURP_MCP}, timeout=min(timeout, 8.0))
    try:
        return t.request("tools/call", {"name": tool, "arguments": arguments}, timeout=timeout)
    finally:
        t.close()


def burp_history(method, url):
    """(found, detail). Looks up 'METHOD /path' (exact bytes) in Burp's Proxy history over its MCP server."""
    u = urllib.parse.urlsplit(url)
    target = (u.path or "/") + (("?" + u.query) if u.query else "")
    rx = re.escape(f"{method.upper()} {target} HTTP") + r"[\s\S]*?" + re.escape(f"Host: {u.netloc}")
    try:
        res = _burp_call("get_proxy_http_history_regex", {"regex": rx, "count": 3, "offset": 0})
    except Exception as e:  # noqa: BLE001 - the panel check reports, it never takes the turn down
        return None, (f"Burp MCP unreachable at {BURP_MCP} ({type(e).__name__}: {str(e)[:160]}); is Burp running "
                      "with the MCP Server extension enabled? (BURP_MCP=<url> if it listens elsewhere)")
    text = " ".join(str(c.get("text", "")) for c in (res.get("content") or []) if isinstance(c, dict))
    found = bool(text.strip()) and "no " not in text.strip().lower()[:12] and target in text
    return found, ("in Proxy history" if found else "NOT in Proxy history")
