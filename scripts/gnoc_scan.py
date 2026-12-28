"""gnoc_scan.py - the three standard authorized web-bug-bounty scanners (nuclei, ffuf, sqlmap), each fenced in code.

These are WEB application security scanners for a researcher's OWN authorized in-scope testing. Every fence is here
in code, none is left to the model:
  - lib_policy must say network work is allowed for the program AND its PROGRAM.md must carry no line that bans
    scanners / fuzzing / brute force (scanner_ban() below; any doubt blocks)
  - ONE in-scope URL per run (the agent scope-gates it); no host lists, no CIDR ranges
  - the request rate is the program's stated rate (lib_policy rps); the identification header is attached
  - fixed detection-only arguments: nuclei excludes dos/intrusive/fuzz/brute templates; sqlmap runs level 1 risk 1
    with NO data-dump, file, OS or query options reachable; ffuf auto-calibrates and stops on errors
  - every run in gnoc chat is approved by hand, /auto included; `gnoc chat -s-p` runs one without asking when every
    target is in the active hunt's scope (cleared() below). All runs share one limit, PER_MINUTE
  - output is raw files under targets/<program>/hunts/gnoc-scan-<ts>/; every hit is a LEAD to reproduce by hand
Bug-bounty programs commonly ban automated scanning; that is why the ban check blocks rather than warns.
"""
import collections
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone

WS = (os.environ.get("GNOC_WORKSPACE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GO = os.path.expanduser("~/go/bin")
WORDLISTS = {"common": "/usr/share/seclists/Discovery/Web-Content/common.txt",
             "raft-small": "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
             "api": "/usr/share/seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt"}
# a line restricts the scanners when it names a scanning activity AND a prohibition (either order); any doubt blocks
_SCAN_WORD = re.compile(r"\b(scanner|scanning|automated (tool|scan|test)|automation|fuzz|brute[- ]?forc|nuclei|"
                        r"sqlmap|dirb|gobuster|ffuf|burp (scanner|intruder)|mass (scan|request))", re.I)
# no trailing \b: the prohibition verbs must match their inflections too (prohibit->prohibited,
# forbid->forbidden, disallow->disallowed, ban->banned), which a trailing \b silently blocks. The
# co-required scan-word on the same line keeps false positives bounded, and this gate fails safe.
_BAN_WORD = re.compile(r"\b(no|not|never|prohibit|forbid|disallow|ban|must not|do not|don't|avoid|"
                       r"strictly|off[- ]limits|out of bounds|without (prior|written) (approval|permission))", re.I)


def _rel_path(p, base):
    """os.path.relpath, or the whole path when Windows has none (`p` on another drive than `base`)."""
    try:
        return os.path.relpath(p, base)
    except ValueError:
        return str(p)


def _ban_line(ln):
    return bool(_SCAN_WORD.search(ln) and _BAN_WORD.search(ln))
MAX_S = 1200


def _bin(name):
    p = shutil.which(name) or os.path.join(GO, name)
    return p if p and os.path.isfile(p) else None


def scanner_ban(program):
    """PROGRAM.md lines that restrict scanning / fuzzing / brute force. Any match blocks the scanners for safety."""
    try:
        with open(os.path.join(WS, "targets", program, "PROGRAM.md"), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return ["no PROGRAM.md: the policy was never read, so scanning is not cleared"]
    return [" ".join(ln.split())[:200] for ln in text.splitlines() if _ban_line(ln)]


# ---- scanners under `gnoc chat -s-p`: no question when every target is in the active hunt's scope, at most 10 a minute
PER_MINUTE = 10
_RUNS: collections.deque[float] = collections.deque()  # start times (monotonic) of the scanner runs of the last minute, all workers
_RUNS_LOCK = threading.Lock()
# Password guessing and packet floods are not reconnaissance: they ask every time, in scope or not.
_NEVER_CLEARED = {"hydra", "medusa", "ncrack", "crackmapexec", "nxc", "hping3"}
# sqlmap / nmap switches that take data, run code or pick targets at random
_HEAVY = re.compile(r"--?(?:dump|os-|sql-|file-|reg-|passwords|priv-esc|eval|flood|iR|iL|crawl|script|all$|a$)", re.I)
_URLISH = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"]+", re.I)
# a word that cannot be a target: ports and small numbers, a local file, an HTTP method, a severity, a header
_PLAIN_VALUE = re.compile(r"\d{1,5}(?:[-,]\d{1,5})*|(?:\d+(?:ms|s|m))|(?:\.{0,2}/|~/)[\w./+-]+|[\w-]+\.(?:txt|lst|json|xml|csv|"
                          r"ya?ml|g?nmap|log|out)(?::FUZZ)?|GET|POST|HEAD|PUT|OPTIONS|(?:info|low|medium|high|critical)"
                          r"(?:,(?:info|low|medium|high|critical))*|fqdn|(?!host\b)[A-Za-z][\w-]*: [^\r\n]*", re.I)


def _runs(command):
    """[[scanner, word, ...], ...] for a shell line, or None when what it runs cannot be read off the text."""
    import gnoc_defend
    naive = gnoc_defend.scanner_targets(command)
    out = []
    for line in str(command or "").splitlines():
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=True)
            lex.whitespace_split, lex.commenters = True, ""
            words = list(lex)
        except ValueError:
            return None
        seg = []
        for w in words + [";"]:
            if w and set(w) <= set("();<>|&"):
                if set(w) & set("()<"):
                    return None
                if ">" in w:             # the word after it is an output file, and a digit before it a descriptor
                    seg.append(">")
                    continue
                if seg:
                    out.append(seg)
                seg = []
            else:
                seg.append(w)
    mine = []
    for seg in out:
        while seg and re.fullmatch(r"nohup|time|env|timeout|\d+[smh]?|[A-Za-z_]\w*=[\w./-]*", seg[0]):
            seg = seg[1:]
        if any(os.path.basename(w) in gnoc_defend.SCANNERS for w in seg[1:]):
            return None                  # xargs nmap, sh -c, a loop body: not a plain run
        if seg and os.path.basename(seg[0]) in gnoc_defend.SCANNERS:
            if not (seg[1:] and all(gnoc_defend._ONLY_INFO.fullmatch(w) for w in seg[1:])):
                mine.append([os.path.basename(seg[0])] + seg[1:])
    return mine if len(mine) == len(naive) else None


def cleared(command, program):
    """May this shell line's scanners run under -s-p without a question? Only when every target is written out in the
    line and is in `program`'s scope, and its policy allows scanning. Anything that cannot be read off the text (a
    variable, a target file, a pipe of hosts, an unknown word) is False: the approval prompt asks, as it always did."""
    if not program:
        return False
    runs = _runs(command)
    if not runs or scanner_ban(program):
        return False
    from bbtools import lib_scope
    import gnoc_defend

    def inside(target):
        return bool(lib_scope.program_allows(target, program)[0])

    for words in runs:
        if words[0] in _NEVER_CLEARED or (words[0] == "katana" and "fqdn" not in words):
            return False                 # katana follows links to sibling hosts unless told to keep to one name
        targets, after_redirect = 0, False
        for w in words[1:]:
            if after_redirect:
                after_redirect = False
                continue
            if w == ">":
                after_redirect = True
                continue
            if re.search(r"[$`*{}\\]", w) or _HEAVY.match(w):
                return False
            flag, eq, value = w.partition("=") if w.startswith("-") else ("", "=", w)
            if flag and not eq:
                if "://" in w or "." in w or flag in ("-l", "-list", "--list", "-L", "-M", "-m", "-r"):
                    return False         # a target glued to its flag, or a file of targets
                continue
            if _URLISH.fullmatch(value) or (gnoc_defend._HOSTLIKE.match(value)
                                            and not gnoc_defend._FILELIKE.search(value)):
                if not inside(value):
                    return False
                targets += 1
            elif not _PLAIN_VALUE.fullmatch(value):
                return False
        if not targets:
            return False
    return True


def take_slot(n=1, stop=None, clock=time.monotonic, sleep=time.sleep):
    """Wait until n more scanner runs fit in PER_MINUTE for the last 60 s. '' = go, else why the call is not run."""
    if n > PER_MINUTE:
        return f"refused: {n} scanner runs in one command; the limit is {PER_MINUTE} a minute. Split it up."
    while True:
        with _RUNS_LOCK:
            now = clock()
            while _RUNS and now - _RUNS[0] >= 60:
                _RUNS.popleft()
            if len(_RUNS) + n <= PER_MINUTE:
                _RUNS.extend([now] * n)
                return ""
        if stop and stop():
            return "not run: stopped while waiting for the scanner limit"
        sleep(0.25)


def _out(program, tool):
    d = os.path.join(WS, "targets", program, "hunts", f"gnoc-scan-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{tool}")
    os.makedirs(d, exist_ok=True)
    return d


def _hdr(pol):
    return f"{pol['header'][0]}: {pol['header'][1]}" if pol.get("header") else None


def _run(argv, out, timeout):
    with open(os.path.join(out, "command.txt"), "w") as f:
        f.write(" ".join(argv) + "\n")
    try:
        pr = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        code, text = pr.returncode, (pr.stdout or "") + (pr.stderr or "")
    except subprocess.TimeoutExpired as e:
        got = e.stdout or b""
        code = 124
        text = f"stopped at the {timeout}s cap\n" + (got.decode("utf-8", "replace") if isinstance(got, bytes) else got)
    with open(os.path.join(out, "output.txt"), "w") as f:
        f.write(text)
    return code, text


def nuclei(program, pol, url, severity="medium,high,critical", tags=None):
    """nuclei with the intrusive template classes excluded: detection and misconfiguration templates only."""
    exe = _bin("nuclei")
    if not exe:
        return "nuclei not installed"
    out = _out(program, "nuclei")
    rps = max(1, int(float(pol.get("rps") or 1)))
    argv = [exe, "-u", url, "-jsonl", "-o", os.path.join(out, "results.jsonl"), "-rl", str(rps), "-c", "5",
            "-bs", "5", "-severity", re.sub(r"[^a-z,]", "", severity or "medium,high,critical"),
            "-etags", "dos,intrusive,fuzz,brute-force,bruteforce", "-duc", "-ni", "-silent", "-nc", "-timeout", "10",
            # -dr: a template that follows a redirect lands on whatever host the target names, scope or not (QAQC r2)
            "-dr"]
    if tags:
        argv += ["-tags", re.sub(r"[^a-z0-9,_-]", "", tags.lower())]
    if _hdr(pol):
        argv += ["-H", _hdr(pol)]
    _run(argv, out, MAX_S)
    rows = []
    try:
        with open(os.path.join(out, "results.jsonl")) as fh:
            for ln in fh:
                r = json.loads(ln)
                info = r.get("info", {})
                rows.append(f"[{info.get('severity', '?').upper()}] {r.get('template-id')}  {r.get('matched-at')}  "
                            + info.get("name", "")[:80])
    except (OSError, ValueError):
        pass
    head = f"nuclei on {url} at {rps} req/s ({severity}; dos/intrusive/fuzz/brute excluded): "
    return head + (f"{len(rows)} hit(s), each a LEAD to reproduce by hand\n" + "\n".join(rows[:40]) if rows
                   else "no hits") + f"\nraw: {_rel_path(out, WS)}/"


def ffuf(program, pol, url, wordlist="common", extensions=""):
    """Content discovery: which paths exist. A 200 is not a finding (check content-type, length, a nonsense control)."""
    exe = _bin("ffuf")
    if not exe:
        return "ffuf not installed"
    import urllib.parse
    sp = urllib.parse.urlsplit(url)
    if "FUZZ" in (sp.scheme + "://" + sp.netloc):
        # the scope gate checked the literal host ("fuzz.acme.com"); every word would be a DIFFERENT host, never
        # checked (QAQC r2). Content discovery fuzzes the path, query or a header value, never the host.
        return "refused: FUZZ in the scheme/host part fuzzes hostnames the scope gate never saw; put it in the path"
    if "FUZZ" not in url:
        url = url.rstrip("/") + "/FUZZ"
    wl = WORDLISTS.get(wordlist, wordlist)
    # checked on the RESOLVED path: '/usr/share/../../etc/hostname' starts with /usr/share/ as a string, and a
    # secrets file named as the wordlist would be sent to the target line by line
    wl = os.path.realpath(str(wl or ""))
    if wordlist not in WORDLISTS and not (os.path.isfile(wl) and wl.startswith("/usr/share/")):
        return f"wordlist must be one of {', '.join(WORDLISTS)} or a file under /usr/share/"
    out = _out(program, "ffuf")
    rps = max(1, int(float(pol.get("rps") or 1)))
    argv = [exe, "-u", url, "-w", wl, "-rate", str(rps), "-t", "5", "-ac", "-se", "-sf", "-noninteractive",
            "-mc", "200,201,204,301,302,307,308,401,403,405,500", "-of", "json",
            "-o", os.path.join(out, "results.json"), "-s", "-timeout", "10", "-maxtime", str(MAX_S - 30)]
    if extensions:
        argv += ["-e", ",".join("." + e.strip(". ") for e in extensions.split(",") if e.strip())[:60]]
    if _hdr(pol):
        argv += ["-H", _hdr(pol)]
    _run(argv, out, MAX_S)
    try:
        with open(os.path.join(out, "results.json")) as fh:
            res = json.load(fh).get("results", [])
    except (OSError, ValueError):
        res = []
    rows = [f"{r.get('status')} {r.get('url')}  len={r.get('length')} words={r.get('words')}"
            for r in sorted(res, key=lambda r: (r.get("status"), r.get("url")))]
    try:
        with open(wl, errors="replace") as fh:
            n = sum(1 for _ in fh)
    except OSError:
        n = 0
    return (f"ffuf {url} with {os.path.basename(wl)} ({n} words, ~{round(n / rps / 60, 1)} min at {rps} req/s, "
            f"auto-calibrated): {len(rows)} path(s)\n" + "\n".join(rows[:60])
            + f"\nraw: {_rel_path(out, WS)}/  (a 200 is not a finding: verify content-type, length-differs, "
              "and a nonsense-path 404 control)")


def sqlmap(program, pol, url, param=None, data=None, method=None, cookie_header=None):
    """DETECTION ONLY: is a parameter injectable, and of what type. The argument list is fixed - no data retrieval,
    no file read/write, no OS access, no arbitrary query option can be passed through this wrapper."""
    exe = _bin("sqlmap")
    if not exe:
        return "sqlmap not installed"
    out = _out(program, "sqlmap")
    rps = max(1, int(float(pol.get("rps") or 1)))
    argv = [exe, "-u", url, "--batch", "--level", "1", "--risk", "1", "--delay", f"{1 / rps:.2f}", "--threads", "1",
            "--output-dir", out, "--disable-coloring", "--flush-session", "--smart", "--timeout", "15",
            "--retries", "1", "--answers", "follow=N,crawl=N,dump=N"]
    if param:
        argv += ["-p", re.sub(r"[^\w.-]", "", param)]
    if data:
        argv += ["--data", data]
    if method:
        argv += ["--method", re.sub(r"[^A-Z]", "", method.upper())]
    hdrs = [h for h in (_hdr(pol), cookie_header) if h]
    if hdrs:
        argv += ["--headers", "\\n".join(hdrs)]
    _, text = _run(argv, out, MAX_S)
    keep = [ln for ln in text.splitlines()
            if re.search(r"(is vulnerable|injectable|Parameter:|Type:|Title:|Payload:|back-end DBMS|"
                         r"not injectable|all tested parameters|WAF/IPS|CRITICAL|\[ERROR\])", ln)]
    injectable = bool(re.search(r"(is vulnerable|sqlmap identified the following injection)", text))
    verdict = ("INJECTABLE (LEAD: confirm by hand with one benign boolean or time pair, then stop)" if injectable
               else "no injection detected at level 1 / risk 1")
    return (f"sqlmap detection on {url}" + (f" param {param}" if param else "") + f": {verdict}\n"
            + "\n".join(keep[:40]) + f"\nraw: {_rel_path(out, WS)}/")
