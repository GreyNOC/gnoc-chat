"""gnoc_newproject.py - "make me a website": where does it go, and what is it called?

The user, 2026-12-27: "when I request the gnoc chat to create a website, it should see if its in a repo or if it needs
to create a repo and if a name isn't supplied it should make one up". Before this the lead wrote index.html into
whatever folder the chat was opened in: the home folder, or the hunt workspace.

    wants_new_site(text)     True for an ORDER to create a new website ("build a site for my bakery")
    wants_new(text)          "website", "game" (2026-12-28) or ""
    given_name(text)         the name the user gave it ("called Rye & Co" -> "rye-co"), or ""
    make_name(text, parent)  a made-up name from what the site is about, free in `parent`
    decide(text, root, ws)   {"action": "here" | "init" | "create", "path", "name", "named", "why"}
    hint(d) / hold(d, ...)   what the lead is told, and the write that waits until the repo exists

The decision is code, not the model's: a small lead model skips a rule it was only told. Reading only; the one thing
that writes is gnoc_ws (scaffold_project / init_repo), called by the new_project tool.
"""
import os
import random
import re

_SITE = (r"(?:web\s*sites?|web\s*apps?|sites?|home\s*pages?|landing\s+pages?|web\s*pages?|portfolios?|blogs?|"
         r"(?:online|web)\s*(?:stores?|shops?))")
# What may follow the noun. "a website logo", "a site map", "a website scraper" are other things, so this is a list
# of what continues a site order, not a list of everything that does not.
_AFTER = (r"(?=\s*(?:$|[.,;:!?\n(\"'-])|\s+(?:for|that|with|about|called|named|titled|in|on|at|under|inside|using|where|"
          r"which|whose|like|and|or|but|showing|selling|to|please|from\s+scratch|now|i\s+can|we\s+can|by|repo|project)\b)")
_VERB = (r"(?:create|build|make|design|develop|code|generate|write|start|set\s*up|spin\s+up|put\s+together|whip\s+up|"
         r"scaffold)")
_LEAD = r"(?:^|[.!?\n]\s*|,\s*|\b(?:and|then|so|now|ok(?:ay)?|please|hey|hi|gnoc|you|to|just|let'?s|go|ahead)\s+)"
# words between "a" and "website": describing words only. A preposition or a "my/the" there means the site is not the
# thing being made ("make a button for the website").
_MID = (r"(?:(?!(?:for|on|in|to|of|from|the|my|our|your|his|her|their|this|that|with|about|into|and)\b)"
        r"[\w&'/.+-]+[\s,]+){0,6}?")
_ORDER = re.compile(
    _LEAD + _VERB + r"\s+(?:(?:me|us|him|her|them|(?:my|our)\s+[\w'-]+(?:\s+[\w'-]+)?)\s+)?"
    r"(?:(?:a|an|another|one|some)\s+|(?:my|our)\s+(?:own|new|first|personal)\s+)" + _MID + _SITE + r"\b" + _AFTER, re.I)
_WANT = re.compile(r"(?:^|[.!?\n]\s*|\b(?:and|so|hey|hi|ok(?:ay)?)\s+)(?:i|we)\s*(?:want|need|would\s+like|'d\s+like)\s+"
                   r"(?:you\s+to\s+" + _VERB + r"\s+(?:me\s+|us\s+)?)?(?:a|an|another)\s+" + _MID + _SITE + r"\b" + _AFTER,
                   re.I)
# "create website for my bakery", "new website: a bakery"
_BARE = re.compile(r"^\W*(?:please\s+)?(?:" + _VERB + r"\s+(?:me\s+)?(?:new\s+)?|new\s+)" + _SITE + r"\b" + _AFTER, re.I)
# the same order for a game to PLAY ON A SCREEN. A drinking game, a board game to print or "a game to play in the car"
# has no code in it, unless the message says web, app or code.
_GAME = (r"(?:(?:video|mini|browser|web|arcade|computer|mobile)?[\s-]*games?|platformers?|rogue-?likes?|tetris|pong|"
         r"flappy\s+bird|pac-?man|space\s+invaders|minesweeper|breakout|asteroids|tower\s+defen[sc]e|endless\s+runner|"
         r"2048|sudoku|wordle|solitaire|tic[- ]tac[- ]toe|connect\s+four|hangman|(?:snake|chess|checkers)(?=\s+clone\b)|"
         r"(?:space|arcade|top[- ]down|first[- ]person|bullet[- ]hell|side[- ]scrolling)\s+(?:shooter|racer))"
         r"(?:\s+(?:game|clone))?")
_GAME_ORDER, _GAME_WANT = (re.compile(rx.pattern.replace(_SITE, _GAME), re.I) for rx in (_ORDER, _WANT))
_GAME_BARE = re.compile(r"^\W*(?:please\s+)?" + _VERB + r"\s+(?:me\s+|us\s+)?(?:new\s+)?" + _GAME + r"\b" + _AFTER, re.I)
_NO_SCREEN = re.compile(r"\b(?:drinking|party|board|table\s*top|dice|ice\s*breaker|road\s+trip|"
                        r"classroom|outdoor|printable|paper|dnd|d&d|role-?play\w*)\b|\bto\s+play\s+(?:with|at|on|in|during)\b", re.I)
_SCREEN = re.compile(r"\b(?:browser|web|online|computer|pc|video|mobile|phone|app|html|javascript|js|python|pygame|code[ds]?|"
                     r"canvas|3d|2d|pixel|arcade|clone|multiplayer|keyboard)\b", re.I)
_HOWTO = re.compile(r"^\W*(?:how|what|why|which|when|where|who|should|is|are|does|do\s+(?:i|we|you)|did)\b", re.I)
# "don't make it too hard" says how, not that nothing is to be made
_NOT_NOW = re.compile(r"\b(?:do\s+not|don'?t|dont|never)\s+(?:\w+\s+){0,2}" + _VERB + r"\b(?!\s+(?:it|them|this|that|the\s+\w+)\s+"
                      r"(?!(?:yet|now|until|till|before|just|right|today|for\s+now|for\s+me)\b)\w)", re.I)
# "let's start a game" and "a game for my switch" are about playing one
_TO_PLAY = re.compile(r"\bstart\s+(?:a|an|another|the)\s+(?:new\s+)?game\b(?!\s+(?:called|named|about|where|that|in\s+\w+script))|"
                      r"\bgames?\s+(?:for|on)\s+(?:my|the|our)\s+(?:\w+\s+)?(?:switch|ps\s?[345]|playstation|xbox|steam\s?deck|console|wii)\b",
                      re.I)
# one loose file is what he asked for ("a small website ... saved as an html", 2026-11-23): no repo around it
_LOOSE = re.compile(r"\b(?:single|one|just\s+an?|standalone|self-contained)\s+(?:\w+\s+)?(?:html|file)\b|"
                    r"\bsaved?\s+(?:it\s+)?(?:as|to|in)\s+(?:an?\s+|one\s+)?(?:\S+\.)?html?\b", re.I)
_NEW_REPO = re.compile(r"\b(?:new|separate|fresh|own|another)\s+(?:git\s+|github\s+)?(?:repo(?:sitory)?|project|folder)\b",
                       re.I)

_NAME_WORDS = (r"([A-Za-z0-9][\w&'.-]*(?:\s+(?!(?:for|that|with|about|in|on|at|and|which|where|who|whose|when|while|if|has|have|is|"
               r"are|can|using|to|it|please)\b)"
               r"[\w&'.-]+){0,3})")
_NAMED = re.compile(r"\b(?:called|named|titled|name\s+it|call\s+it|name\s+the\s+\w+|call\s+the\s+\w+|name\s*(?:is|:|=))\s+"
                    r"(?:[\"'\u201c\u2018]([^\"'\u201d\u2019\n]{1,60})[\"'\u201d\u2019]|" + _NAME_WORDS + ")", re.I)
_UNNAMED = re.compile(r"^(?:whatever|anything|something|you|your|yourself|up\s+to|what|how|as\s+you|a\s+name|surprise)\b", re.I)
# a name given to something IN the game or on the site
_PART = re.compile(r"\b(?:enem(?:y|ies)|hero(?:es|ine)?|characters?|players?|boss(?:es)?|monsters?|villains?|npcs?|levels?|ships?|planets?|"
                   r"worlds?|weapons?|items?|pets?|dogs?|cats?|(?:sub)?pages?|sections?|buttons?|tabs?|products?|files?|scripts?|"
                   r"variables?|functions?|class(?:es)?|guy|girl|boy|man|woman|knight|robot|dragon)\s+(?:is\s+|are\s+)?$", re.I)

_STOP = set("""a an the my our your their her their me us i we you it its this that these those for of to in on at by with
about from into and or but so as is are be was new website websites site sites web page pages webpage homepage home
landing app apps create build make design develop code generate write start set up spin put together want need would
like please simple small nice cool modern beautiful clean good great awesome responsive basic little quick full
static single personal own first some one another where which who can could people users customers visitors using use
uses html css js javascript react next nextjs vue svelte astro tailwind node python has have show showing shows
selling sells sell repo repository project folder git called named name them they business company online store shop
hey hi gnoc ok okay now just go ahead let lets scratch really very looks look looking dark light theme mode color
colors blue red green black white tracks track lists list blog portfolio stores
desktop mobile phone phones tablet tablets screen screens works work working hard easy too don dont doesn
game games video browser mini fun play playable player players clone pygame godot canvas""".split())
_KEEP_SHAPE = (("portfolio", "portfolio"), ("blog", "blog"), ("shop", "shop"), ("store", "store"))
_FIRST = ("amber", "bright", "cedar", "clear", "cobalt", "copper", "ember", "golden", "harbor", "indigo", "juniper",
          "lunar", "maple", "north", "quiet", "river", "silver", "solar", "swift", "velvet")
_SECOND = ("anchor", "arbor", "beacon", "bridge", "canvas", "corner", "field", "forge", "garden", "grove", "harvest",
           "lantern", "meadow", "orchard", "pixel", "signal", "studio", "summit", "trail", "window")

# folders that HOLD projects: a site is made in its own folder inside them, never spread over them
_CONTAINERS = {"desktop", "documents", "downloads", "projects", "code", "src", "dev", "repos", "git", "github", "sites",
               "websites", "workspace", "work", "tmp", "temp"}
_MANIFESTS = ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "composer.json", "Gemfile",
              "index.html", "GNOC.md", "CLAUDE.md", "AGENTS.md")
_WHERE = re.compile(r"\b(?:in|on|to|under|inside|into|at)\s+(?:the\s+folder\s+)?[\"'`]?((?:~|/|[A-Za-z]:[\\/])[^\s\"'`,;]*)",
                    re.I)
# "looks good on desktop and mobile" is about screens, not about the Desktop folder
_WHERE_WORD = re.compile(r"\b(?:(?:in|to|under|inside|into)\s+(?:my\s+|the\s+)?|on\s+(?:my|the)\s+)(desktop|documents|downloads)\b"
                         r"(?!\s*(?:,|and|or|&|/)\s*(?:on\s+)?(?:the\s+|my\s+)?(?:mobile|phones?|tablets?|web|laptops?)\b|"
                         r"\s+(?:browsers?|computers?|pcs?|apps?|users?|screens?|version|sites?)\b)", re.I)


def wants_new_site(text):
    t = str(text or "").split("\n\n[gnoc", 1)[0].strip()
    if not t or len(t) > 6000 or _NOT_NOW.search(t) or _LOOSE.search(t):
        return False
    polite = re.sub(r"(?i)^\W*(?:(?:can|could|would|will)\s+you\s+|please\s+)+", "", t)
    if _HOWTO.match(polite):
        return False
    return bool(_ORDER.search(polite) or _WANT.search(polite) or _BARE.search(polite))


def wants_new_game(text):
    """True for an ORDER to create a new game that runs on a screen."""
    t = str(text or "").split("\n\n[gnoc", 1)[0].strip()
    if not t or len(t) > 6000 or _NOT_NOW.search(t) or _LOOSE.search(t) or _TO_PLAY.search(t) or (_NO_SCREEN.search(t) and not _SCREEN.search(t)):
        return False
    polite = re.sub(r"(?i)^\W*(?:(?:can|could|would|will)\s+you\s+|please\s+)+", "", t)
    if _HOWTO.match(polite):
        return False
    return bool(_GAME_ORDER.search(polite) or _GAME_WANT.search(polite) or _GAME_BARE.search(polite))


def wants_new(text):
    """"website", "game" or "": what a new repo is wanted for."""
    return "website" if wants_new_site(text) else "game" if wants_new_game(text) else ""


def slug(name):
    s = re.sub(r"['\u2019]", "", str(name or "")).lower()
    s = re.sub(r"\.(?:com|net|org|io|co|dev|app|site|shop|me)\b.*$", "", s)
    return re.sub(r"[^a-z0-9]+", "-", s).strip("-")[:40].strip("-")


def given_name(text):
    text = str(text or "")
    for m in _NAMED.finditer(text):
        if _PART.search(text[:m.start()]):
            continue
        raw = (m.group(1) or m.group(2) or "").strip(" .")
        if raw and not _UNNAMED.match(raw) and slug(raw):
            return slug(raw)
    return ""


def make_name(text, parent, rng=None):
    """A made-up name nothing in `parent` uses yet: the site's own subject ("bakery-site"), or two plain words."""
    low = _WHERE.sub(" ", _WHERE_WORD.sub(" ", str(text or ""))).lower()
    words = [w for w in re.findall(r"[a-z][a-z0-9]{2,}", re.sub(r"['\u2019]\w*", "", low)) if w not in _STOP]
    topic = list(dict.fromkeys(words))[:2]
    if topic:
        tail = next((s for k, s in _KEEP_SHAPE if re.search(r"\b" + k, low)), "game" if wants_new(text) == "game" else "site")
        base = "-".join(topic + [tail])
    else:
        rng = rng or random
        base = f"{rng.choice(_FIRST)}-{rng.choice(_SECOND)}"
    name, n = base[:40].strip("-"), 2
    while os.path.lexists(os.path.join(parent, name)):
        name, n = f"{base[:36].strip('-')}-{n}", n + 1
    return name


def repo_top(path, ws=None):
    """The git repo `path` is in, or "". The home folder (a dotfiles repo) and the hunt workspace are not a place
    for a website, so they do not count. A .git FILE is a worktree or submodule: a repo too."""
    home = os.path.realpath(os.path.expanduser("~"))
    stop = (home, os.path.realpath(ws) if ws else home)
    d = os.path.realpath(path)
    while d not in stop:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        up = os.path.dirname(d)
        if up == d:
            return ""
        d = up
    return ""


def _is_container(d):
    home = os.path.realpath(os.path.expanduser("~"))
    return d in (home, os.path.dirname(home)) or os.path.dirname(d) == d or (
        os.path.basename(d).lower() in _CONTAINERS and not os.path.isfile(os.path.join(d, "package.json")))


def _where(text):
    """The folder the user named in the message, or ""."""
    m = _WHERE.search(str(text or ""))
    if m:
        return os.path.realpath(os.path.expanduser(m.group(1).rstrip(".!?):")))
    m = _WHERE_WORD.search(str(text or ""))
    return os.path.join(os.path.realpath(os.path.expanduser("~")), m.group(1).capitalize()) if m else ""


def decide(text, root, ws=None, rng=None):
    """Where the new project goes. Reads the disk, changes nothing."""
    return dict(_decide(text, root, ws, rng), kind=wants_new(text) or "website")


def _decide(text, root, ws=None, rng=None):
    home = os.path.realpath(os.path.expanduser("~"))
    name = given_name(text)
    named = bool(name)
    where = _where(text)
    if where and not os.path.isdir(where):
        if named and slug(os.path.basename(where)) != name:     # "called Foo in ~/new": Foo goes inside it
            return {"action": "create", "path": os.path.join(where, name), "name": name, "named": True,
                    "why": f"{where} does not exist yet"}
        # "in ~/sites/bakery", which is not there yet: that IS the project folder
        return {"action": "create", "path": where, "name": os.path.basename(where), "named": True,
                "why": f"{where} does not exist yet"}
    here = where or os.path.realpath(root)
    wsr = os.path.realpath(ws) if ws else ""
    in_ws = bool(wsr) and (here == wsr or here.startswith(wsr + os.sep))
    top = "" if in_ws else repo_top(here, ws)
    if top and not _NEW_REPO.search(str(text or "")):
        return {"action": "here", "path": here, "name": os.path.basename(top), "named": named,
                "move": here != os.path.realpath(root),
                "why": f"{here} is in the git repo {top}"}
    if top:
        parent, why = os.path.dirname(top), "The user asked for a new repo"
    elif in_ws:
        parent, why = home, "the chat is in the hunt workspace, which is no place for a website"
    elif _is_container(here):
        parent, why = here, f"{here} is not a git repo"
    else:
        try:
            files = [f for f in os.listdir(here) if f not in (".DS_Store", "gchat.md")]
        except OSError:
            files = ["?"]
        fits = not named or slug(os.path.basename(here)) == name
        if fits and (not files or any(f in _MANIFESTS for f in files)):
            return {"action": "init", "path": here, "name": os.path.basename(here), "named": named,
                    "why": f"{here} is {'a project folder' if files else 'an empty folder'}, not a git repo yet"}
        parent, why = here, f"{here} is not a git repo"
    name = name or make_name(text, parent, rng)
    return {"action": "create", "path": os.path.join(parent, name), "name": name, "named": named, "why": why}


def _kit(d):
    return (" For a browser game call game(action=\"start\") next: it writes a tested kit to build on." if d.get("kind") == "game"
            else "")


def hint(d):
    """What the lead is told, once the decision is made."""
    what = d.get("kind") or "website"
    if d["action"] == "here":
        at = (f"the folder the user named is already in a git repo ({d['why']}). change_dir to {d['path']} first and build "
              f"the {what} there." if d.get("move") else
              f"this chat is already in a git repo ({d['why']}). Build the {what} HERE.")
        return (f"[gnoc: checked: {at} Do not create "
                "another repo or run git init. Look at what the repo holds first and follow its layout; if it is an "
                "unrelated project, put it in its own subfolder and say so. Say which repo you used in your "
                "answer." + _kit(d) + "]")
    call = f"new_project(name=\"{d['name']}\")"
    if d["action"] == "init":
        return (f"[gnoc: checked: {d['why']}. Call {call} FIRST: it makes this folder a git repo. Then build the {what} "
                "there with relative paths." + _kit(d) + "]")
    who = "the name the user gave" if d["named"] else "made up, since the user gave no name; do not ask them for one"
    return (f"[gnoc: checked: not in a repo for this ({d['why']}). Call {call} FIRST ({who}): it creates the git repo "
            f"{d['path']} and moves this chat into it. Then build the {what} there with relative paths, and tell them "
            "the name and the folder in your answer." + _kit(d) + "]")


def note(d):
    """The one line the user sees in the terminal."""
    if d["action"] == "here":
        return f"building in this repo: {d['name']}"
    if d["action"] == "init":
        return f"not a repo yet: git init in {d['path']}"
    return f"new repo: {d['path']}" + ("" if d["named"] else "  (name made up)")


_SHELL_START = re.compile(r"\bmkdir\b|\bgit\s+(?:init|clone)\b|\b(?:npm|pnpm|yarn|bun)\s+(?:create|init|dlx)\b|\bnpx\b|"
                          r"(?<![0-9&>])>{1,2}\s*(?!/dev/null|[&>])|\btee\b", re.I)
HOLDS = 3   # then the call goes through: a lead that cannot follow must not be stuck for the whole turn


def inside(state, root, args):
    """args, with a path that starts with the new folder's own name read from inside it. The chat moved there when
    new_project made it, and a model that still says "bakery-site/index.html" would nest a second bakery-site."""
    path = args.get("path") if isinstance(args, dict) else None
    if not isinstance(path, str) or not isinstance(state, dict) or state.get("_made_repo") != os.path.realpath(root):
        return args
    name = os.path.basename(state["_made_repo"])
    head, _, rest = re.sub(r"^(?:\./)+", "", path.replace("\\", "/")).partition("/")
    if head != name or os.path.lexists(os.path.join(root, name)):
        return args
    return dict(args, path=rest or ".")


def hold(d, name, args):
    """The refusal for a write that comes before the repo exists, or "". Counts itself in d["holds"]."""
    if not d or d.get("action") == "here" or int(d.get("holds") or 0) >= HOLDS:
        return ""
    if name in ("bash", "bg"):
        if not _SHELL_START.search(str((args or {}).get("command") or (args or {}).get("text") or "")):
            return ""
    elif name == "game":
        if str((args or {}).get("action") or "").lower() != "start":
            return ""
    elif name not in ("write_file", "make_dir", "apply_patch"):
        return ""
    d["holds"] = int(d.get("holds") or 0) + 1
    return (f"not run: the {d.get('kind') or 'website'} has no repo yet ({d['why']}). Call new_project(name=\"{d['name']}\") first, then send "
            "this again with a path relative to the new folder.")
