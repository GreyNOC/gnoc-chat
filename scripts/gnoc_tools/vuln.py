"""The `vuln` tool: on-demand vulnerability intelligence (CVE, package or keyword) for gnoc chat and the CLI.

The lookups are gnoc_vuln's; this file is the chat side: the refusals, the untrusted fence, redaction of the
command-line answer, and the CLI. Dependencies are passed in explicitly (AGENTS.md).
"""
import json
import types

import gnoc_vuln


def t_vuln(ctx, query, ecosystem="", version="", *, ws=None, secrets=None, comms=None, taint=None,
           why_not=None, lookup=None):
    """The `vuln` tool body. Returns fenced text for the model, or a refusal/hold sentence."""
    if why_not:
        held = why_not("web")
        if held:
            return f"held, not run: {held}. vuln asks public vulnerability feeds about the query, which is a web flow."
    q = " ".join(str(query or "").split())[:300]
    eco = str(ecosystem or "").strip()[:64]
    ver = str(version or "").strip()[:64]
    if secrets and secrets.find(" ".join(x for x in (q, eco, ver) if x)):
        return "refused: that carries a secret value"
    res = (lookup or gnoc_vuln.lookup)(q, eco, ver)
    text = gnoc_vuln.render(res)
    if not isinstance(res, dict) or res.get("kind") == "error":
        return text
    if taint:
        taint(ctx, "web")
    if comms:
        return comms.untrusted(f"vuln {res.get('kind', 'lookup')}", text)
    return text


def plain(text):
    """The tool's answer for the user's own screen: without the fence lines meant for the model."""
    return "\n".join(ln for ln in str(text).splitlines()
                     if not ln.startswith(("<<UNTRUSTED ", "<<END UNTRUSTED ")))


def cli(argv, ws=None):
    """`gnoc vuln <query> [--ecosystem NAME] [--version V] [--json]`: the same lookup outside a chat.
    Exit 0 on an answer, 1 on a refusal or a hold, 2 on a usage error."""
    import gnoc_comms
    import gnoc_privacy
    import gnoc_secrets
    args = list(argv or [])
    eco = ver = ""
    as_json = False
    rest = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--json":
            as_json = True
        elif a in ("--ecosystem", "-e") and i + 1 < len(args):
            i += 1
            eco = args[i]
        elif a in ("--version", "-V") and i + 1 < len(args):
            i += 1
            ver = args[i]
        elif a.startswith("--ecosystem="):
            eco = a.split("=", 1)[1]
        elif a.startswith("--version="):
            ver = a.split("=", 1)[1]
        elif a in ("-h", "--help", "help"):
            print("usage: gnoc vuln <CVE | package | words> [--ecosystem NAME] [--version V] [--json]\n"
                  "  examples: gnoc vuln CVE-2024-3400\n"
                  "            gnoc vuln pypi:requests@2.31.0\n"
                  "            gnoc vuln --ecosystem npm lodash 4.17.20\n"
                  "            gnoc vuln --ecosystem npm --version 4.17.20 lodash\n"
                  "            gnoc vuln Apache Struts RCE")
            return 2
        else:
            rest.append(a)
        i += 1
    if eco and not ver and len(rest) == 2 and rest[1][:1].isdigit():
        rest, ver = [rest[0]], rest[1]       # gnoc vuln --ecosystem npm lodash 4.17.20
    query = " ".join(rest).strip()
    if not query:
        print("usage: gnoc vuln <CVE | package | words> [--ecosystem NAME] [--version V] [--json]")
        return 2
    if as_json:
        res = gnoc_vuln.lookup(query, eco, ver)
        if not isinstance(res, dict) or res.get("kind") == "error":
            print(gnoc_vuln.render(res))
            return 1
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    ctx = types.SimpleNamespace(program=None, s={})
    out = plain(t_vuln(ctx, query, eco, ver, secrets=gnoc_secrets, comms=gnoc_comms,
                       taint=lambda c, src: None, why_not=gnoc_privacy.why_not))
    out = gnoc_secrets.redact(out)
    print(out)
    return 1 if out.startswith(("refused", "held", "vuln refused")) else 0
