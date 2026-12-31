"""Fitting the tool schemas to the model's context: the pinned core sets, the per-turn budget and the ranking."""
import re
from .runtime import bind


# Always loaded, whatever the budget: without these a turn cannot read, look, run or answer.
TOOL_CORE = ("read_file", "list_dir", "grep", "bash", "edit_file", "write_file", "gnoc", "hunt_brief",
             "site_status", "tasks", "plan")  # plan is core: planning must never depend on the turn's fit


# How much of the context the tool schemas may take. The rest is the system prompt, the history and the
# reply, and the history is what gets folded away when this is too greedy.
# On a HUNT turn these join the core and are never trimmed. Each is load-bearing for a gate, not a
# convenience: race is the burst control the floor requires, liveness feeds the T-241 re-fire, pay_check
# is the filing gate, oast is the blind-class oracle. Measured 2026-10-25: fitting a hunt to the 16k
# fallback silently dropped race, liveness and pay_check, which a hunt must never be asked to re-request.
HUNT_CORE = ("http_request", "graphql", "probe_matrix", "oast", "race", "dedup", "liveness", "pay_check",
             "hunt_brief", "hunt_model", "hunt_hypothesis", "hunt_phase",
             "graph_overview", "asset", "node")


# The same pinning for a CODING turn, and for the same measured reason. gnoc_modes' swe directive requires
# repo_map / find_symbol at step 1, run_tests at step 4 and code_review at step 5 - but nothing pinned them, so
# on the 16 GB fallback (16k context, 18.3k of schema) a coding turn could lose exactly the tools that make the
# difference between a change and a claim, and the model would then "verify" by reading the file again. A hunt
# that cannot burst and a refactor that cannot run its tests are the same bug (2026-10-26).
SWE_CORE = ("repo_map", "find_symbol", "find_file", "apply_patch", "run_tests", "lint", "typecheck", "code_review",
            "git")


# A WEB APP turn adds the three that see the running thing. A change to a route, a template or a component that
# was verified only by reading the source is unverified: the page is the test.
WEB_CORE = SWE_CORE + ("browser", "http_request", "site_status", "bg")   # bg: the dev server the page is served by


def tool_budget(host, model=None):
    """Tokens the schemas may take on this host: the context MINUS what the prompt, the history and the
    reply need (desktop 32k -> ~18k, the 16k fallback -> a list that leaves room to actually work).

    It was originally sized so the whole registry "just fit" a big host. It no longer does and should not
    be re-tuned to: the registry grows, the context does not, so per-turn selection is load-bearing on
    every host. What must hold is that TOOL_CORE and HUNT_CORE always survive, which fit_tools pins."""
    (
        ctx_for,
    ) = bind(
        "ctx_for",
    )
    ctx = ctx_for(host, model)
    reserve = max(9000, int(ctx * 0.45))
    from . import cpumode
    return cpumode.tool_budget(host, model, max(2500, ctx - reserve), ctx)


_TOOL_WORD = re.compile(r"[a-z_]{3,}")


def _tool_text(t):
    f = t.get("function") or {}
    return (f.get("name", "") + " " + (f.get("description") or "")).lower()


# A picture request pins the image tool (and write_file, for an SVG): generate_image's long schema lost to the 16k
# budget on "make an image of a red apple ...", and the lead said "I'll call generate_image" four times with no
# such tool in the request (image drive, 2026-11-23).
_PICTURE = re.compile(r"\b(?:generat\w*|make|create|draw|render|produce|paint|design)\b[^.?!]{0,60}\b(?:image|photo|picture|"
                      r"pic|png|jpe?g|drawing|illustration|logo|icon|wallpaper|artwork|poster|banner|sticker|svg)s?\b|"
                      r"\b(?:image|photo|picture|logo|illustration|wallpaper)\s+of\b|"
                      r"^\s*(?:can\s+you\s+|please\s+)?draw\s+(?:me\s+)?(?:a|an|the|some)\b|"
                      # a bare request: "a watercolour painting of a fishing village at dawn, square, no text"
                      r"^\s*(?:a|an)\s+(?:[\w-]+\s+){0,3}(?:painting|illustration|drawing|photo(?:graph)?|picture|image|"
                      r"render(?:ing)?|poster|portrait|sketch|wallpaper|logo|icon|banner|sticker)s?\s+(?:of|for)\b", re.I)
_PICTURE_CORE = ("generate_image", "write_file")


# HIS OWN SITE, TESTED: "red team my site, just the headers and cookies" never called site_redteam; the 9B tried
# http_request (refused: no program), the browser and `gnoc headers` for 7 minutes (defense batch 25).
_OWN_SITE = re.compile(r"\b(?:my|our|the|his)\s+(?:own\s+)?(?:site|website|web\s*site|web\s*app|server|dashboard)(?:'s)?\b|"
                       r"\bchat\.your-site\.example\b|\bsite_redteam\b", re.I)
_SITE_TEST = re.compile(r"\b(?:red[- ]?team\w*|pen[- ]?test\w*|security\s+test\w*|attack\s+(?:my|our|the)|actually\s+secure|"
                        r"prove\s+it|headers?|cookies?|hsts|csp|cors|content[- ]security[- ]policy|untested|not\s+test\w*|"
                        r"findings?)\b", re.I)


# THIS COMPUTER IS NOT THE SITE: "check the cyber of this machine" ran site_status and site_redteam five times
# against a website that was not running (2026-12-10). A message about the computer gnoc runs on, that does not
# also name the site, never gets the website tools.
_THIS_MACHINE = re.compile(r"\b(?:this|my|our|the\s+local)\s+(?:own\s+)?(?:machine|computer|pc|laptop|desktop|box|"
                           r"workstation|host|device|system)\b|\blocal\s*host\b|\bthis\s+windows\b", re.I)
_SITE_WORDS = re.compile(r"\b(?:site|website|web\s*site|web\s*app|dashboard|prod(?:uction)?)\b|\bsite_\w+", re.I)
SITE_TOOLS = ("site_status", "site_redteam")

# A GUI request is answered by the desktop tool, but a code-repo turn only offers CODE_TOOLS and the schema
# budget can trim what is not pinned. These words say the user wants the screen, not another file read.
_DESKTOP_INTENT = re.compile(r"\b(?:screenshot|screen|mouse|keyboard|click|double[- ]click|right[- ]click|"
                             r"window|gui|app\s+launcher|open\s+(?:the\s+)?(?:browser|firefox|chrome|app|application))\b",
                             re.I)


# a question that wants sources: research must survive a tight schema budget
_RESEARCH = re.compile(r"\b(?:research(?!er|\s+(?:target|program|account))|look\s+into|literature|peer[- ]review\w*|"
                       r"(?:papers?|stud(?:y|ies)|evidence|sources?|citations?)\s+(?:on|about|for|that|show\w*|say\w*)|"
                       r"meta[- ]analys[ei]s|cite|state\s+of\s+the\s+art)\b", re.I)


def about_this_machine(text):
    """True when the message is about the computer gnoc runs on and does not name the website."""
    t = str(text or "")
    return bool(_THIS_MACHINE.search(t)) and not _SITE_WORDS.search(t)


def redteam_checks(text):
    """The site_redteam checks his words name, '' for the whole drill, or None when this is not about testing
    his own site."""
    t = str(text or "")
    if not (_OWN_SITE.search(t) and _SITE_TEST.search(t)) or re.search(r"\b(?:program|bounty|scope|target)\b", t, re.I):
        return None
    if re.match(r"(?i)\W*what(?:'s|\s+is|\s+are|\s+does)\s+(?:a|an|the\s+difference)\b", t) or re.search(
            r"(?i)\b(?:fix|add|implement|refactor|rename|style|build|edit|write|code|change|remove|deploy)\b", t):
        return None   # "what is a red team" is a question, "fix the header on my website" is a code change
    want = []
    for rx, name in ((r"\bheaders?\b|\bcsp\b|content[- ]security", "headers"), (r"\bcookies?\b", "cookies"),
                     (r"\bcors\b", "cors"), (r"\bhsts\b|\bedge\b|cloudflare", "edge"),
                     (r"\buntested\b|\bnot\s+test\w*|\bdid\s*n[o']t\s+(?:test|cover|check)|\bsurface\b", "surface"),
                     (r"\bauth\w*\b|\badmin\b", "authz")):
        if re.search(rx, t, re.I):
            want.append(name)
    return " ".join(dict.fromkeys(want))


# A PAGE HE NAMED: on a 16k window web_fetch was trimmed off the turn that asked about one, so it could not be opened
# (Windows drive, 2026-12-30). A bare domain needs a well-known ending: "service.py" and "README.md" are files.
_NAMED_PAGE = re.compile(r"(?<![\w@/.-])(?:https?://[^\s<>\"')\]]+|(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|ai|app|co|gov|edu|"
                         r"info|me|uk|de|fr|es|eu|us|ca|jp|cloud|tech|xyz|site|online)(?![\w-]|\.\w)(?:/[^\s<>\"')\]]*)?)", re.I)
_READ_VERB = re.compile(r"\b(?:analy[sz]e|look\s+(?:at|over|through)|read|review|check(?:\s+out)?|explain|summari[sz]e|"
                        r"describe|understand|walk\s+(?:me\s+)?through|what\s+(?:is|does)|how\s+does)\b", re.I)


def named_page(text):
    """The first web address in the message ("" when there is none)."""
    m = _NAMED_PAGE.search(str(text or ""))
    return m.group(0).rstrip(".,;:!?") if m else ""


def page_to_read(text):
    """The address of a page this message asks to have read, or "". A bare domain is not a page ("what is
    example.com's IP" is a lookup). Not when it asks for a change (the address is then what to write), a security
    test, or something about this computer."""
    t = str(text or "")
    page = named_page(t)
    if "/" not in page or re.match(r"(?i)(?:https?://)?(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.)", page):
        return ""
    rest = t.replace(page, " ")
    # "set up" and "write-up" are nouns here; _SWE_VERB is the list the tool choice already uses for a code change
    if not _READ_VERB.search(rest) or _SWE_VERB.search(rest) or _ATTACKY.search(rest) or about_this_machine(rest) \
            or redteam_checks(t) is not None:
        return ""
    return page


def _turn_core(user_text, hunting=False, in_code=False):
    base = _turn_core_base(user_text, hunting, in_code)
    if not hunting and named_page(user_text):
        base = tuple(dict.fromkeys(tuple(base or ()) + ("web_fetch",)))
    if not hunting and (about_this_machine(user_text) or _DESKTOP_INTENT.search(str(user_text or ""))):
        # the screen/mouse/keyboard tool must survive a tight code-repo budget when that is what was asked for
        base = tuple(dict.fromkeys(tuple(base or ()) + ("desktop",)))
    if not hunting and __import__("gnoc_newproject").wants_new(user_text):
        # the hint names new_project, so it must be in the list the lead is given
        base = tuple(dict.fromkeys(tuple(base or ()) + ("new_project",)))
    if not hunting and __import__("gnoc_modes").detect(str(user_text or "")) == "game":
        base = tuple(dict.fromkeys(tuple(base or ()) + ("game", "write_file", "edit_file")))
    _exact = ""
    with __import__("contextlib").suppress(Exception):
        _exact = (__import__("gnoc_draw").plan(user_text or "")   # a chart or an exact shape ("plot my coffee ...")
                  or __import__("gnoc_draw").edit_plan(user_text or ""))   # or an edit of an existing picture
    if not hunting and (_PICTURE.search(user_text or "") or _exact):
        return tuple(dict.fromkeys(tuple(base or ()) + _PICTURE_CORE))
    if not hunting and redteam_checks(user_text) is not None:
        return tuple(dict.fromkeys(tuple(base or ()) + ("site_redteam",)))
    if not hunting and _RESEARCH.search(str(user_text or "")):
        base = tuple(dict.fromkeys(tuple(base or ()) + ("research", "web_fetch")))
    if not hunting and _VULN.search(str(user_text or "")):
        base = tuple(dict.fromkeys(tuple(base or ()) + ("vuln",)))
    with __import__("contextlib").suppress(Exception):
        if __import__("gnoc_recall").PAST_CHAT.search(user_text or ""):
            return tuple(dict.fromkeys(tuple(base or ()) + ("recall",)))   # "what did we decide last week"
    return base


def _turn_core_base(user_text, hunting=False, in_code=False):
    """Which tool set this turn may never lose. A hunt keeps HUNT_CORE; a coding or review turn keeps SWE_CORE,
    and a web-app one keeps WEB_CORE on top. Detection is gnoc_modes', so the pinned tools and the directive the
    model is reading always come from the same decision."""
    (
        HUNT_CORE, SWE_CORE, WEB_CORE, _ATTACKY, _SWE_VERB, _WEBAPP, gnoc_modes,
    ) = bind(
        "HUNT_CORE", "SWE_CORE", "WEB_CORE", "_ATTACKY", "_SWE_VERB", "_WEBAPP", "gnoc_modes",
    )
    if hunting:
        return HUNT_CORE
    try:
        mode = gnoc_modes.detect(user_text or "")
    except Exception:   # noqa: BLE001 - tool fitting must never fail a turn
        mode = None
    web = bool(_WEBAPP.search(user_text or ""))
    # "fix the layout on the settings page" is a coding turn that gnoc_modes.detect does not match: its swe
    # vocabulary is backend-shaped (refactor, migrate, traceback). Rather than widen that regex, where a web
    # noun would start stealing hunt turns ("probe the login PAGE for XSS"), treat an unclassified turn as
    # coding when it is in a repo or speaks web. detect() having returned "hunt" or "prod" still wins.
    # a plain build verb outranks the attack guard: "fix the RACE CONDITION in the worker pool" is a refactor,
    # and a turn that detect() already read as "hunt" never reaches here anyway.
    attacky = _ATTACKY.search(user_text or "") and not _SWE_VERB.search(user_text or "")
    # "design" is the coding sibling added for website work: its loop needs the same tools that prove a change,
    # and on a web turn the ones that see the page (2026-10-29: detect() started matching design phrasing, but
    # this branch did not, so a design turn pinned NOTHING and the 16k fallback could drop browser/run_tests).
    if mode in ("swe", "review", "design", "game") or (mode is None and (in_code or web or _SWE_VERB.search(user_text or "")) and not attacky):
        return WEB_CORE if web else SWE_CORE
    return ()


# An unclassified turn that speaks attack is not a coding turn, whatever web nouns it carries: gnoc_modes'
# hunt regex misses "test the checkout endpoint for a RACE", and pinning browser tools there would be wrong.
_SWE_VERB = re.compile(r"\b(fix|add|implement|refactor|rename|migrate|write|debug|port|upgrade|wire|style)\b", re.I)


_ATTACKY = re.compile(r"\b(race|toctou|burst|exploit|payload|vulnerab|unauth|bypass|privesc|escalat|"
                      r"cross-tenant|cross-user|leak|exfil|poison|smuggl|injection|traversal|takeover)\b", re.I)


# Words that mean "the thing under change is served to a browser", so reading the source is not verification.
_WEBAPP = re.compile(r"\b(web ?app|frontend|front-end|browser|page|route|endpoint|url|html|css|dom|react|vue|"
                     r"svelte|next\.?js|nuxt|astro|django|rails|flask|express|fastapi|template|component|"
                     r"localhost:\d+|127\.0\.0\.1:\d+|render|responsive|layout|form|button|click)\b", re.I)


def fit_tools(tools, budget_tokens, user_text="", sticky=(), core=()):
    """The subset of `tools` that fits `budget_tokens`, chosen for THIS turn.

    77 schemas are 18.3k tokens; the laptop model's whole context is 16.4k, so when the desktop drops and
    the chat falls back, every request overflowed before a single history message was added (measured
    2026-10-25: "request (19919 tokens) exceeds the ..."). Trimming descriptions does not fix an order-of-
    magnitude gap - the LIST has to be shorter, per turn.

    Order: the core tools, then the ones already used in this conversation (a task keeps its tools across
    turns), then the ones whose name or description match what he just said, then the rest in registry
    order until the budget is spent. Returns (subset, dropped_names).
    """
    (
        TOOL_CORE, _TOOL_WORD, _name_hits, _tool_text, _tool_tokens,
    ) = bind(
        "TOOL_CORE", "_TOOL_WORD", "_name_hits", "_tool_text", "_tool_tokens",
    )
    tools = list(tools or [])
    # A tool entry with no usable function.name cannot be called or ranked: `_name_hits(None, ...)`
    # raised AttributeError at the top of a turn, before any request, when the budget was tight. Drop
    # malformed entries up front (MCP caches and plugins are outside gnoc's own registry) and fit the rest.
    clean = []
    for t in tools:
        fn = t.get("function") if isinstance(t, dict) else None
        name = fn.get("name") if isinstance(fn, dict) else None
        if isinstance(name, str) and name:
            clean.append(t)
    tools = clean
    if not tools or budget_tokens <= 0 or _tool_tokens(tools) <= budget_tokens:
        return tools, []
    by_name = {t["function"]["name"]: t for t in tools}
    words = set(_TOOL_WORD.findall((user_text or "").lower()))
    keep_core = set(TOOL_CORE) | set(core or ())
    # A tool he NAMED in this message is pinned like core. It only ranked 2 before, behind up to 24 sticky
    # tools that are never dropped for budget, so "call host_sweep" could arrive with host_sweep trimmed
    # away - and the 9B lead then grepped the workspace for a file called host_sweep (2026-12-01).
    keep_core |= {n for n in by_name if "_" in n and n.lower() in words}
    scored = []
    for name, t in by_name.items():
        if name in keep_core:
            rank = 0
        elif name in set(sticky or ()):
            rank = 1
        else:
            text = _tool_text(t)
            hits = sum(1 for w in words if len(w) > 3 and w in text)
            rank = 2 if hits else 3
        scored.append((rank, -_name_hits(name, words), name))
    scored.sort()
    out, used = [], 0
    for rank, _, name in scored:
        t = by_name[name]
        cost = _tool_tokens([t])
        if used + cost > budget_tokens and rank > 1:   # core and sticky are never dropped for budget
            continue
        out.append(t)
        used += cost
    kept = {(t.get("function") or {}).get("name") for t in out}
    return out, sorted(n for n in by_name if n not in kept)


def needed_tools(tools, user_text, core=(), sticky=()):
    """The names a turn cannot do without: pinned, used before, or said in the message ("search the web": web_search).
    What fit_tools adds beyond them only fills the budget."""
    words = set(_TOOL_WORD.findall((user_text or "").lower()))
    said = {n for n in ((t.get("function") or {}).get("name") for t in tools or []) if n
            and any(len(p) > 3 and (p in words or p + "s" in words) for p in n.lower().split("_"))}
    # the site's tools are pinned, yet withheld on a message about this computer: only a message that names the site
    # brings them in, not the next one that happens not to mention the computer
    return (set(bind("TOOL_CORE")[0]) - set(SITE_TOOLS)) | set(core or ()) | set(sticky or ()) | said


def _name_hits(name, words):
    """A tool whose NAME he said outranks one that merely mentions the word in its description."""
    parts = set(name.lower().split("_"))
    return len(parts & words) * 2 + (1 if name.lower() in words else 0)


def remember_tools(ctx, names):
    """Keep the tools this conversation actually uses, so the next turn still carries them."""
    if not names:
        return
    s = getattr(ctx, "s", None)
    if s is None:
        return
    keep = [n for n in (s.get("_tool_sticky") or []) if n not in names]
    s["_tool_sticky"] = (list(names) + keep)[:24]


def wanted_tools(text, known):
    """Tool names the model NAMED in its answer or reasoning. A turn whose tool was trimmed away says so
    in words ("I would use probe_matrix"); that is the signal to carry it next turn."""
    (
        re,
    ) = bind(
        "re",
    )
    if not text:
        return []
    low = text.lower()
    # word boundaries, not a length cutoff: a >4 filter silently excluded oast, bash, gnoc and race,
    # while a bare substring test matches "race" inside "trace" and "bot" inside "robots".
    return [n for n in known if re.search(r"\b" + re.escape(n.lower()) + r"\b", low)]


# a domain, or the words a question about one uses ("who registered it", "what subdomains does acme have")
_ABOUT_A_DOMAIN = re.compile(r"\b[a-z0-9-]+\.[a-z]{2,}\b|\b(?:sub)?domains?\b|\bweb ?sites?\b|\bwhois\b|\bdns\b|"
                             r"\bregist(?:ered|rar|rant|ration)\b|\bhost(?:ed|ing)\b|\bcertificates?\b|"
                             r"\bname ?servers?\b", re.I)
# A CVE id, an advisory number, a package with a version, or the words of a vulnerability question: the vuln tool
# (NVD, OSV, EPSS, CISA KEV) must survive a tight schema budget on those turns.
_VULN = re.compile(r"\bCVE-\d{4}-\d{4,}\b|\b(?:GHSA|PYSEC|GO|RUSTSEC|OSV)-[\w-]+\b|\b(?:EPSS|CVSS|KEV|CWE-\d+)\b|"
                   r"\b(?:vulnerab\w*|exploit(?:ed|able|s)?|security advisories|zero[- ]day|0[- ]day)\b|"
                   r"\b(?:pypi|npm|maven|golang|crates|cargo|nuget|rubygems|packagist|composer|pip|go):"
                   r"[A-Za-z0-9_.@/-]+\b|\b[A-Za-z0-9_.-]+(?:@|==)\d+(?:\.\d+)+\b", re.I)


def turn_tools(small, direct, hunt=False, code=False, general=False, world=False, text=""):
    """The tool list for one turn. A greeting gets none; a world-knowledge question (is_general_question) gets
    only calc and the web; a direct question gets everything except the tools
    that spawn bots, so it can still read a file or check a fact but cannot start a hunt; a hunt directive
    turn gets the hunting subset (HUNT_TOOLS); a turn in a code repo outside the hunt workspace gets CODE_TOOLS;
    a general-stance turn in the workspace gets everything but the hunt machinery (GENERAL_EXCLUDE)."""
    (
        CODE_TOOLS, GENERAL_EXCLUDE, HUNT_PHASE_TOOLS, HUNT_TOOLS, MCP_DIRTY, TOOLS, _SPAWN_TOOLS, offline, os,
        register_mcp_tools,
    ) = bind(
        "CODE_TOOLS", "GENERAL_EXCLUDE", "HUNT_PHASE_TOOLS", "HUNT_TOOLS", "MCP_DIRTY", "TOOLS", "_SPAWN_TOOLS",
        "offline", "os", "register_mcp_tools",
    )
    if MCP_DIRTY[0]:   # an mcp listing refreshed the cache last turn: swap the native tools in here, between turns
        MCP_DIRTY[0] = False
        try:
            register_mcp_tools()
        except Exception:  # noqa: BLE001 - a broken cache never costs the turn its tools
            pass
    if small:
        return []
    if world:
        # osint too: "how old is example.com" is world knowledge, and its lookups go to public services only. Only
        # with a domain to look up: "what is the square root of 40275" had it, and once the web was switched off the
        # lead looked up example.com's DNS twelve times (2026-12-24). calc is the tool that question needed.
        names = ("calc", "research", "web_search", "web_fetch") + (
            ("osint",) if not text or _ABOUT_A_DOMAIN.search(str(text)) else ()) + (
            ("vuln",) if text and _VULN.search(str(text)) else ())
        return [TOOLS[n][1] for n in names if n in TOOLS]
    trim = hunt and os.environ.get("GNOC_HUNT_TOOLS_ALL") != "1"
    ctrim = code and not hunt and os.environ.get("GNOC_CODE_TOOLS_ALL") != "1"
    gtrim = general and not hunt and not ctrim
    keep = HUNT_TOOLS
    if trim:
        # a phase directive gets that phase's tools only (HUNT_PHASE_TOOLS says why)
        import re as _re
        m = _re.search(r"\bPHASE ([A-Z]+)", str(text or ""))
        keep = HUNT_PHASE_TOOLS.get(m.group(1), HUNT_TOOLS) if m else HUNT_TOOLS
    # a hunting chat carries the whole registry and has no use for new_project, unless a website is what was asked for
    site = code or general or __import__("gnoc_newproject").wants_new(text)
    return [t[1] for n, t in TOOLS.items()
            if not (offline() and n == "claude_worker") and not (direct and n in _SPAWN_TOOLS)
            and not (n == "new_project" and not site)
            and not (trim and n not in keep) and not (ctrim and n not in CODE_TOOLS)
            and not (gtrim and n in GENERAL_EXCLUDE)]
