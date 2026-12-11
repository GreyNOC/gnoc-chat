"""gnoc_exposure.py - check YOUR OWN exposure without becoming a people-search tool.

Four things live here, all defensive:

  password  a k-anonymity check against the Pwned Passwords range API: the password stays on this
            machine, and only the first five characters of its SHA-1 hash are sent. A match says
            how many times the password appeared in a breach corpus, never the password itself.
  email     the Have I Been Pwned breached-account API, when an API key is configured. Without a key
            the report gives the manual web URL and the key page; it never scrapes a third-party
            breach-search page.
  username  public profile existence on a small, fixed set of developer/community sites (the same
            idea as whatsmyname/sherlock). It takes a handle only, never a real name, email, phone
            or address, and it reads no posts or private data.
  brokers   opt-out/removal instructions for people-search and data-broker sites, including the ones
            in the request (FastPeopleSearch, IDCrawl) and the Reddit-archive issue (rosint.dev).

Deliberately not included: people-search lookups by name/phone/address, scraping a profile's posts
or relatives, password cracking, credential stuffing, or checking an account the operator does not
own. Those turn a defensive assistant into a doxxing tool; the honest value is finding your own
exposure and removing it.
"""
from concurrent.futures import ThreadPoolExecutor
import getpass
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "gnoc-chat-exposure/1 (+https://your-site.example)"
HIBP_PASSWORDS = "https://api.pwnedpasswords.com/range/"
HIBP_BREACHES = "https://haveibeenpwned.com/api/v3/breachedaccount/"
HIBP_ACCOUNT = "https://haveibeenpwned.com/account/"
HIBP_KEY_PAGE = "https://haveibeenpwned.com/API/Key"
MAX_BODY = 65536
MAX_BREACHES = 25
MAX_FOUND = 30

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
                      r"(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9 .()\-]{6,}$")
BOT_TITLES = ("client challenge", "just a moment", "attention required", "enable javascript and cookies",
              "checking your browser", "access denied")
BOT_BODY = ("cf-chl", "challenge-platform")


# ---------------------------------------------------------------- privacy

def _held():
    """Why /privacy stops these lookups now, or ''. Each one sends something of the user's own off the machine (a
    password hash prefix, an email address, a handle), so the web switch and local-only hold them like web search;
    the audit was written without this gate and would have sent all three in local-only mode (2026-12-11)."""
    try:
        import gnoc_privacy
    except ImportError:          # a stripped install without the privacy module still holds: nothing is sent
        return "the privacy settings could not be read, so nothing is sent"
    return gnoc_privacy.why_not("web")


def _held_line(what):
    why = _held()
    return f"{what}: held, not run: {why}. Nothing was sent." if why else ""


# ---------------------------------------------------------------- HTTP

def _fetch(url, headers=None, timeout=8, max_bytes=MAX_BODY, opener=None):
    """(status, lower-case headers, body bytes). status None means no answer; never raises."""
    if _held():
        # the last gate: every request of this module comes through here, whatever called it
        return None, {}, b"held by /privacy"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        resp = opener.open(req, timeout=timeout) if opener is not None else \
            urllib.request.urlopen(req, timeout=timeout)
        with resp:
            status = int(getattr(resp, "status", 0) or getattr(resp, "getcode", lambda: 0)() or 0)
            got = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return status, got, resp.read(max_bytes)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:  # noqa: BLE001 - an error body is optional
            body = b""
        got = {}
        try:
            got = {str(k).lower(): str(v) for k, v in (e.headers or {}).items()}
        except Exception:  # noqa: BLE001
            pass
        return int(e.code), got, body
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return None, {}, str(e).encode("utf-8", "replace")


def _reason(status):
    if status is None:
        return "no connection" if not _held() else "held by /privacy, nothing was sent"
    if status == 401:
        return "unauthorized (HTTP 401)"
    if status == 403:
        return "forbidden (HTTP 403)"
    if status == 429:
        return "rate limited (HTTP 429)"
    return f"HTTP {status}"


def _clean(value, limit=200):
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(value or ""))
    return re.sub(r"\s+", " ", s).strip()[:limit]


# ---------------------------------------------------------------- password (k-anonymity)

def password_digest(password):
    """The upper-case SHA-1 of a password. Only its first five characters are ever sent."""
    return hashlib.sha1(str(password).encode("utf-8")).hexdigest().upper()


def pwned_password_count(password, timeout=8):
    """(count, error) from the Pwned Passwords range API. The password never leaves the machine."""
    if not isinstance(password, str) or not password:
        return 0, ""
    digest = password_digest(password)
    prefix, suffix = digest[:5], digest[5:]
    status, _headers, body = _fetch(HIBP_PASSWORDS + prefix, headers={"Add-Padding": "true"},
                                    timeout=timeout)
    if status != 200:
        return None, _reason(status)
    for line in body.decode("ascii", "replace").splitlines():
        part, sep, count = line.partition(":")
        if sep and part.strip().upper() == suffix:
            try:
                return max(0, int(count.strip())), ""
            except ValueError:
                return None, "the API returned an unreadable count"
    return 0, ""


def password_report(password, timeout=8):
    """What the user sees for a password check. The password is never echoed, logged or stored."""
    if not isinstance(password, str) or not password:
        return "PASSWORD CHECK: nothing was entered, so nothing was checked."
    held = _held_line("PASSWORD CHECK")
    if held:
        return held
    count, err = pwned_password_count(password, timeout=timeout)
    if err:
        return ("PASSWORD BREACH CHECK FAILED: " + err + ".\n"
                "The password itself was never sent: only the first five characters of its SHA-1 hash "
                "leave this machine, which is not enough to recover it.")
    if count:
        return (f"PASSWORD BREACHED: this password appears {count:,} time(s) in the Pwned Passwords "
                "corpus.\n"
                "Change it on every account where it is used, starting with email, banking and any "
                "account that can reset the others. Do not just add a digit: use a password manager "
                "to generate a different long password per site, and turn on two-factor authentication.")
    return ("PASSWORD NOT FOUND in the Pwned Passwords corpus (checked with k-anonymity: only the first "
            "five SHA-1 characters were sent).\n"
            "That is not a guarantee it has never leaked, and it does not fix reuse: a unique password "
            "per site in a password manager, plus two-factor authentication, is still the safe setup.")


def ask_password_and_check(timeout=8):
    """Hidden terminal prompt for /defender identity password. Returns the report."""
    held = _held_line("PASSWORD CHECK")
    if held:
        return held              # before the prompt: do not ask for a password that will not be checked
    if not sys.stdin.isatty():
        return ("PASSWORD CHECK: run this from a real terminal, not from a pipe or a model call: "
                "`/defender identity password`. The prompt hides what you type, and the password is "
                "never stored in the chat.")
    try:
        password = getpass.getpass("password (hidden; only the first 5 chars of its SHA-1 hash are sent): ")
    except (EOFError, KeyboardInterrupt):
        return "PASSWORD CHECK: cancelled; nothing was checked."
    if not password:
        return "PASSWORD CHECK: nothing was entered, so nothing was checked."
    try:
        return password_report(password, timeout=timeout)
    finally:
        password = None  # noqa: F841 - drop the last reference as soon as the check ends


# ---------------------------------------------------------------- email (HIBP)

def valid_email(email):
    return bool(EMAIL_RE.match(str(email or "").strip()))


def _hibp_key(key=None):
    return str(key or os.environ.get("HIBP_API_KEY") or os.environ.get("GNOC_HIBP_KEY") or "").strip()


def breaches_for_email(email, key=None, timeout=10):
    """(breaches, error) from the HIBP breached-account API. 404 is 'none', not a failure."""
    email = str(email or "").strip().lower()
    if not valid_email(email):
        return None, "invalid"
    key = _hibp_key(key)
    if not key:
        return None, "missing-key"
    url = HIBP_BREACHES + urllib.parse.quote(email, safe="@") + "?truncateResponse=false"
    status, _headers, body = _fetch(url, headers={"hibp-api-key": key, "Accept": "application/json"},
                                    timeout=timeout)
    if status == 404:
        return [], ""
    if status != 200:
        return None, _reason(status)
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None, "the API returned unreadable JSON"
    if not isinstance(data, list):
        return None, "the API returned an unexpected shape"
    return [b for b in data if isinstance(b, dict)], ""


def _breach_line(b):
    name = _clean(b.get("Name") or b.get("Title") or "unnamed breach", 80)
    title = _clean(b.get("Title") or "", 90)
    domain = _clean(b.get("Domain") or "", 60)
    date = _clean(b.get("BreachDate") or "", 20)
    pwn = b.get("PwnCount")
    try:
        pwn_s = f"{int(pwn):,} accounts"
    except (TypeError, ValueError):
        pwn_s = "account count unknown"
    classes = b.get("DataClasses") if isinstance(b.get("DataClasses"), list) else []
    classes_s = ", ".join(_clean(x, 30) for x in classes[:8]) or "data classes not listed"
    flags = []
    if b.get("IsVerified") is False:
        flags.append("unverified")
    if b.get("IsSensitive"):
        flags.append("sensitive")
    bits = [f"  - {name}"]
    if title and title.lower() != name.lower():
        bits[0] += f" ({title})"
    bits.append(f"      {date or 'date unknown'} · {pwn_s}"
                + (f" · {domain}" if domain else "")
                + (f" · {', '.join(flags)}" if flags else ""))
    bits.append(f"      data: {classes_s}")
    return "\n".join(bits)


def email_report(email, key=None, timeout=10):
    email = str(email or "").strip()
    if not email:
        return ("EMAIL BREACH CHECK: give your address, e.g. `/defender identity email you@example.com` "
                "or `defend(action=identity, op=email, target=you@example.com)`.")
    if not valid_email(email):
        return f"EMAIL BREACH CHECK: {email!r} is not a valid email address."
    held = _held_line("EMAIL BREACH CHECK")
    if held:
        return held
    breaches, err = breaches_for_email(email, key=key, timeout=timeout)
    if err == "missing-key":
        return ("EMAIL BREACH CHECK needs a Have I Been Pwned API key; without one this tool will not "
                "scrape a third-party breach-search site.\n"
                f"  get a key:    {HIBP_KEY_PAGE}\n"
                f"  then set it:  export HIBP_API_KEY='...'\n"
                f"  manual check: {HIBP_ACCOUNT}{urllib.parse.quote(email, safe='@')}\n"
                "The manual page shows the same breach names; no key is needed to read it in a browser.")
    if err:
        return (f"EMAIL BREACH CHECK FAILED for {email}: {err}. Nothing was changed. If the API is rate "
                "limited, wait and try again; if the key is rejected, check it at " + HIBP_KEY_PAGE + ".")
    if not breaches:
        return (f"EMAIL BREACHES for {email}: none found in Have I Been Pwned's breach corpus.\n"
                "That is not a guarantee: a breach that has not been published, or an address used only "
                "under another spelling, will not appear. Keep 2FA on, use a password manager, and check "
                "again after major breaches.\n"
                f"  manual page: {HIBP_ACCOUNT}{urllib.parse.quote(email, safe='@')}")
    breaches = sorted(breaches, key=lambda b: str(b.get("BreachDate") or ""), reverse=True)
    lines = [f"EMAIL BREACHES for {email}: {len(breaches)} found in Have I Been Pwned.",
             "Worst/newest first:"]
    lines += [_breach_line(b) for b in breaches[:MAX_BREACHES]]
    if len(breaches) > MAX_BREACHES:
        lines.append(f"  ... {len(breaches) - MAX_BREACHES} more (see the manual page)")
    lines += [
        "",
        "WHAT TO DO:",
        "  1. Change the password on every listed service where you still use it, and anywhere you reused it.",
        "  2. Turn on two-factor authentication for email, banking, social accounts and the password manager.",
        "  3. If a breach included passwords, try them against no other site: reuse is how one breach becomes many.",
        "  4. If it included government IDs, financial data or answers to security questions, freeze your credit "
        "with Equifax, Experian and TransUnion and watch for phishing that quotes the leaked details.",
        "  5. A breach notice is not a scam by itself, but never enter credentials from a link in an email: go to "
        "the service's own site.",
        f"  manual page: {HIBP_ACCOUNT}{urllib.parse.quote(email, safe='@')}",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- username footprint

# Only sites whose public profile page gives a reliable found/not-found answer without logging in.
# Each entry: (display name, URL template, HTTP status for 'not found', body marker for 'not found').
SITE_CHECKS = (
    ("GitHub", "https://github.com/{u}", 404, ""),
    ("GitLab", "https://gitlab.com/{u}", 404, ""),
    ("Codeberg", "https://codeberg.org/{u}", 404, ""),
    ("PyPI", "https://pypi.org/user/{u}/", 404, ""),
    ("npm", "https://www.npmjs.com/~{u}", 404, ""),
    ("Hugging Face", "https://huggingface.co/{u}", 404, ""),
    ("Keybase", "https://keybase.io/{u}", 404, ""),
    ("Dev.to", "https://dev.to/{u}", 404, ""),
    ("Bitbucket", "https://bitbucket.org/{u}/", 404, ""),
    ("Mastodon.social", "https://mastodon.social/@{u}", 404, ""),
    ("Pastebin", "https://pastebin.com/u/{u}", 404, ""),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", 200, "No such user."),
)


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when the host does not change; a profile page cannot bounce off-site."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            old = urllib.parse.urlsplit(req.full_url)
            new = urllib.parse.urlsplit(newurl)
        except ValueError:
            return None
        if not new.hostname or new.hostname.lower() != old.hostname.lower():
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = None


def _opener():
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(_SameHostRedirect())
    return _OPENER


def normalize_handle(username):
    """('handle', '') or ('', why-not). Refuses emails, phone numbers and names with spaces."""
    raw = str(username or "").strip()
    if raw.startswith("@"):
        raw = raw[1:].strip()
    if not raw:
        return "", "give a handle, e.g. `/defender identity username yourhandle`"
    if "@" in raw:
        return "", "that looks like an email address; this check takes a username handle only"
    if " " in raw or "," in raw:
        return "", "that looks like a name, not a handle; this check never searches by real name"
    if PHONE_RE.match(raw):
        return "", "that looks like a phone number; this check never searches by phone number"
    if not HANDLE_RE.match(raw):
        return "", ("a handle is 1-39 characters: letters, digits, dot, underscore or hyphen, starting "
                    "with a letter or digit")
    return raw, ""


def _check_site(site, username, timeout=6):
    name, template, missing_status, missing_marker = site
    url = template.format(u=urllib.parse.quote(username, safe=""))
    status, _headers, body = _fetch(url, headers={"Accept": "text/html"}, timeout=timeout,
                                    opener=_opener())
    if status is None:
        return {"site": name, "url": url, "state": "unknown", "detail": "no connection"}
    if status == 200:
        text = body.decode("utf-8", "replace")
        if missing_marker and missing_marker.lower() in text.lower():
            return {"site": name, "url": url, "state": "not_found",
                    "detail": f"HTTP 200 with {missing_marker!r}"}
        low = text.lower()
        title = re.search(r"<title[^>]*>(.*?)</title>", text[:8192], re.I | re.S)
        title_l = title.group(1).lower() if title else ""
        if any(wall in title_l for wall in BOT_TITLES) or any(wall in low for wall in BOT_BODY):
            return {"site": name, "url": url, "state": "blocked", "detail": "bot challenge, not a profile"}
        return {"site": name, "url": url, "state": "found", "detail": "HTTP 200"}
    if status == missing_status:
        return {"site": name, "url": url, "state": "not_found", "detail": f"HTTP {status}"}
    if status in (401, 403, 429):
        return {"site": name, "url": url, "state": "blocked", "detail": _reason(status)}
    if 300 <= status < 400:
        return {"site": name, "url": url, "state": "unknown",
                "detail": f"HTTP {status} (redirect not followed off-host)"}
    if status >= 500:
        return {"site": name, "url": url, "state": "unknown", "detail": _reason(status)}
    if status == 404:
        return {"site": name, "url": url, "state": "not_found", "detail": "HTTP 404"}
    return {"site": name, "url": url, "state": "unknown", "detail": f"HTTP {status}"}


def check_username(username, sites=None, timeout=6, workers=6):
    """(results, error) for a handle's public profile pages. Never takes an email or phone."""
    handle, why = normalize_handle(username)
    if why:
        return [], why
    sites = tuple(sites or SITE_CHECKS)
    if not sites:
        return [], "no sites to check"
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(sites)))) as ex:
        results = list(ex.map(lambda site: _check_site(site, handle, timeout=timeout), sites))
    return results, ""


def username_report(username, timeout=6):
    handle, why = normalize_handle(username)
    if why:
        return "USERNAME CHECK: " + why
    held = _held_line("USERNAME CHECK")
    if held:
        return held
    results, err = check_username(handle, timeout=timeout)
    if err:
        return "USERNAME CHECK: " + err
    found = [r for r in results if r["state"] == "found"]
    blocked = [r for r in results if r["state"] == "blocked"]
    unknown = [r for r in results if r["state"] == "unknown"]
    lines = [f"USERNAME FOOTPRINT for @{handle} (public profile existence only): "
             f"{len(found)} found of {len(results)} sites checked"]
    for r in found[:MAX_FOUND]:
        lines.append(f"  FOUND   {r['site']:<16} {r['url']}")
    if len(found) > MAX_FOUND:
        lines.append(f"  ... {len(found) - MAX_FOUND} more found")
    for r in (blocked + unknown)[:10]:
        lines.append(f"  ?       {r['site']:<16} {r['url']}  ({r['detail']})")
    if not found:
        lines.append("  No public profile found in this small set. That does not prove the handle is unused.")
    lines += [
        "",
        "WHAT THIS DOES NOT DO: no real-name, email, phone, address or relative search; no scraping of "
        "posts or followers; no login or password attempt. It only asks whether a public profile page "
        "exists for the exact handle.",
        "IF THIS IS YOUR HANDLE: one handle links these accounts together. Use a unique handle (and email "
        "alias) for banking, email and other sensitive accounts; delete accounts you no longer use; turn "
        "on two-factor authentication; review each profile's privacy settings.",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- removal (the defensive answer)

BROKER_OPTOUT = (
    ("FastPeopleSearch", "https://www.fastpeoplesearch.com/removal"),
    ("IDCrawl", "https://www.idcrawl.com/contact"),
    ("Whitepages", "https://www.whitepages.com/suppression-requests"),
    ("Spokeo", "https://www.spokeo.com/optout"),
    ("BeenVerified", "https://www.beenverified.com/app/optout/search"),
    ("TruePeopleSearch", "https://www.truepeoplesearch.com/removal"),
    ("PeopleConnect (Intelius/TruthFinder/Instant Checkmate)", "https://suppression.peopleconnect.us/"),
    ("MyLife", "https://www.mylife.com/ccpa/index.pubview"),
    ("PeopleFinders", "https://www.peoplefinders.com/opt-out"),
    ("Radaris", "https://radaris.com/control/privacy"),
    ("Nuwber", "https://nuwber.com/removal"),
    ("Acxiom", "https://isapps.acxiom.com/optout/optout.aspx"),
    ("Oracle Data Cloud", "https://datacloudoptout.oracle.com/"),
    ("PeekYou", "https://www.peekyou.com/about/contact/optout/"),
    ("ThatsThem", "https://thatsthem.com/optout"),
    ("USPhoneBook", "https://www.usphonebook.com/opt-out"),
    ("SearchPeopleFree", "https://www.searchpeoplefree.com/opt-out"),
    ("InfoTracer", "https://infotracer.com/optout/"),
    ("CheckPeople", "https://checkpeople.com/opt-out"),
    ("ClustrMaps", "https://clustrmaps.com/bl/opt-out"),
)


def broker_removal_checklist():
    """How to remove YOUR OWN listing. Deliberately not a people-search query tool."""
    lines = [
        "YOUR OWN DATA: people-search and data-broker removal",
        "Use this for your own name, address and phone. It does not look anyone up.",
        "",
        "OPT-OUT PAGES:",
    ]
    lines += [f"  - {name}: {url}" for name, url in BROKER_OPTOUT]
    lines += [
        "",
        "HOW TO DO IT:",
        "  1. Search the site for your own name and city, open your profile and copy its URL.",
        "  2. Submit that URL (or the record) on the site's opt-out form above; confirm the email it sends.",
        "  3. Keep a note of the date and the confirmation. Recheck every three months: brokers re-list from "
        "public records.",
        "  4. Do not give a broker more data than it already has; use an email alias for the confirmation.",
        "",
        "ALSO:",
        "  - Google 'Results about you': https://myactivity.google.com/results-about-you can remove pages that "
        "expose your phone, address or email from Search.",
        "  - Reddit: deleting a post does not remove it from third-party archives (Arctic Shift, PullPush) or "
        "viewers built on them (for example rosint.dev). Edit out identifying details before deleting, and use "
        "a separate account for sensitive topics. Ask the archive operator to remove content you own.",
        "  - If a site publishes your address or phone and refuses removal, use its state privacy request "
        "(CCPA/CPRA in California, GDPR in the EU/UK) and keep the receipt.",
        "  - Freeze your credit with Equifax, Experian and TransUnion (free, and it stops new accounts).",
        "",
        "WHY THERE IS NO PEOPLE-SEARCH BUTTON: idcrawl, FastPeopleSearch and rosint answer 'who is this "
        "person' by name, phone or deleted posts. That is a doxxing tool, not defence, and gnoc will not "
        "build or scrape one. The defensive move is removing your own listing and knowing what is public.",
    ]
    return "\n".join(lines)


def status_text():
    return "\n".join([
        "IDENTITY EXPOSURE AUDIT (defensive, for your own accounts):",
        "  password  k-anonymity check against Pwned Passwords. Type `/defender identity password`: the "
        "prompt hides it, it is never stored in the chat, and only the first five characters of its SHA-1 "
        "hash leave this machine.",
        "  email     Have I Been Pwned breached-account check. Needs HIBP_API_KEY (free key at "
        f"{HIBP_KEY_PAGE}); without one the report gives the manual web page instead.",
        "  username  public profile existence for one handle on 12 developer/community sites. It takes a "
        "handle only, never a real name, email, phone or address.",
        "  brokers   opt-out/removal instructions for people-search and data-broker sites, plus the Reddit "
        "archive issue.",
        "",
        "password, email and username send something off this machine, so /privacy web off and local-only "
        "hold them; brokers is local text.",
        "",
        "NOT INCLUDED: people-search lookups by name/phone/address, deleted-post viewers, scraping private "
        "data, password cracking, credential stuffing, or checking an account you do not own.",
        "Usage: /defender identity [status|email <address>|username <handle>|brokers|password]",
    ])
