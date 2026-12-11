"""The `osint` tool: passive domain lookups and the OSINT report, for gnoc chat. The lookups are gnoc_osint's; this
file is the chat side: the refusals, the untrusted fence, the report's extra sections and where the report goes.
Dependencies are imported explicitly (AGENTS.md: no new runtime.bind lookups)."""
import glob
import os

import gnoc_osint


def reports_dir(ws):
    """The folder reports go in. The operator's workspace (it has targets/) keeps them next to the hunt reports in
    <ws>/reports; an installed release's workspace is the release folder, replaced by every update, so there they
    go to the user's data folder instead. GNOC_REPORTS_DIR names the folder itself (it used to be a parent, and
    the drive's reports landed in <dir>/reports/osint, OSINT drive 2026-12-10)."""
    if os.environ.get("GNOC_REPORTS_DIR"):
        return os.path.expanduser(os.environ["GNOC_REPORTS_DIR"])
    if os.path.isdir(os.path.join(ws, "targets")):
        return os.path.join(ws, "reports")
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "gnoc-chat", "reports")


def _noscope(ws, program, domain):
    """True when the active program lists the domain OUT of scope. A passive lookup never touches the host, but
    the program said to leave it alone, and web_fetch already honours that (QAQC r2)."""
    if not program:
        return False
    try:
        from bbtools import lib_scope
        nos = lib_scope._scope_paths(program, ws)[1]
        return os.path.isfile(nos) and bool(lib_scope.host_in_scope(domain, nos))
    except Exception:  # noqa: BLE001 - no scope library (a public install) means no program lists
        return False


def program_extras(ws, program, domain, intel=None):
    """Report sections from the hunt side, when a program is active: its newest passive host map (only the hosts
    under this domain), the hosts that map added since the one before, and intel cards for the program."""
    out = []
    if not program:
        return out
    maps = sorted(glob.glob(os.path.join(ws, "targets", program, "recon", "unauth-map*", "hosts.tsv")),
                  key=os.path.getmtime)
    if maps:
        def hosts(path):
            rows = []
            with open(path, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    h = ln.split("\t")[0].strip().lower()
                    if h == domain or h.endswith("." + domain):
                        rows.append(ln.rstrip("\n").replace("\t", "  "))
            return rows
        now = hosts(maps[-1])
        out.append((f"Host map ({program})", os.path.relpath(maps[-1], ws),
                    now[:500] or ["(no host under " + domain + ")"]))
        if len(maps) > 1:
            before = {r.split("  ")[0] for r in hosts(maps[-2])}
            new = [r for r in now if r.split("  ")[0] not in before]
            out.append((f"New since the previous map ({program})",
                        f"{os.path.relpath(maps[-2], ws)} -> {os.path.relpath(maps[-1], ws)}",
                        new[:500] or ["(none)"]))
    if intel:
        try:
            cards = intel(program, None, 8) or []
        except Exception:  # noqa: BLE001 - no intel package installed reads as no cards
            cards = []
        if cards:
            out.append(("Technique cards (threat intel)", "patterns/intel (gnoc intel)",
                        [f"- {c.get('class', '?')}: {c.get('discriminating_probe', '')} "
                         f"({'unverified' if str(c.get('trust')) == '2' else 'verified'}; {c.get('source_url', '')})"
                         for c in cards]))
    return out


def t_osint(ctx, domain, action="lookup", parts=None, *, ws, secrets, comms, taint, intel=None, lookup=None,
            why_not=None):
    """lookup: the passive facts, fenced as untrusted text. report: the same, written to report.md + report.json,
    and recorded so /files and /download offer it. `why_not` is gnoc_privacy.why_not: the tool gate already holds a
    model's call, and checking here too keeps /osint and `gnoc osint`, which the user types, under /privacy."""
    if why_not:
        held = why_not("web")
        if held:
            return f"held, not run: {held}. osint asks public lookup services about the name, which is a web flow."
    if secrets.find(str(domain or "")):
        return "refused: that carries a secret value"
    d, why = gnoc_osint.normalize(domain)
    if not d:
        return f"refused: {why}"
    program = getattr(ctx, "program", None)
    if _noscope(ws, program, d):
        return f"refused: {d} is listed OUT of scope for {program} (NOSCOPE.txt); it is not looked up"
    action = str(action or "lookup").strip().lower()
    if action not in ("lookup", "report"):
        return "refused: action is lookup or report"
    want = [p.strip().lower() for p in (parts if isinstance(parts, list) else str(parts or "").split(","))
            if p and p.strip()]
    bad = [p for p in want if p not in gnoc_osint.PARTS]
    if bad:
        return f"refused: unknown part {', '.join(bad)}; parts are {', '.join(gnoc_osint.PARTS)}"
    res = (lookup or gnoc_osint.lookup)(d, want or gnoc_osint.PARTS)
    taint(ctx, "web")
    text = gnoc_osint.render(res)
    if action == "report":
        folder = gnoc_osint.write_report(res, reports_dir(ws), program_extras(ws, program, d, intel),
                                         redact=secrets.redact)
        path = os.path.join(folder, "report.md")
        ctx.s.setdefault("_reports_made", []).append(path)
        # gnoc's own line, outside the fence: the path is not something an outside service wrote
        return (comms.untrusted(f"osint {d}", text)
                + f"\nreport written: {path} (report.json beside it); /download offers it.")
    return comms.untrusted(f"osint {d}", text)


def plain(text):
    """The tool's answer for the user's own screen: without the fence lines meant for the model."""
    return "\n".join(ln for ln in str(text).splitlines()
                     if not ln.startswith(("<<UNTRUSTED ", "<<END UNTRUSTED ")))


def cli(argv, ws):
    """`gnoc osint <domain> [--report]`: the same tool function as the chat's, outside a chat. Exit 0 on an answer,
    1 on a refusal or a hold, 2 on a usage error."""
    import types

    import gnoc_comms
    import gnoc_privacy
    import gnoc_secrets
    args = [a for a in argv if a != "--report"]
    if len(args) != 1 or args[0] in ("-h", "--help", "help"):
        print("usage: gnoc osint <domain> [--report]   (passive: public services only, nothing sent to the domain)")
        return 2
    ctx = types.SimpleNamespace(program=None, s={})
    out = plain(t_osint(ctx, args[0], "report" if "--report" in argv else "lookup", ws=ws, secrets=gnoc_secrets,
                        comms=gnoc_comms, taint=lambda c, src: None, why_not=gnoc_privacy.why_not))
    print(out)
    return 1 if out.startswith(("refused", "held")) else 0
