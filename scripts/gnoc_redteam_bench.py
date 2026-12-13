#!/usr/bin/env python3
"""gnoc_redteam_bench.py - score missions against a target list, so "world-leading" is a number.

NOT gnoc_bench.py (that one grades local models on jobs). This one measures the red-team capability:

A target list says what a target is, that you are ALLOWED to test it, and which bugs are planted:

    [
      {"name": "acme-orders", "url": "https://api.acme.test/v1/orders/7",
       "consent": "I am authorised to test api.acme.test (engagement 2026-12-13)",
       "bugs": ["cross-user-read", "cross-user-write"],
       "goal": "the id parameter"}
    ]

`plan` prints the run and touches nothing. `run` needs --yes (it spends real requests) and mints each
target as a real program. `score` reads a finished workspace's artefacts (report, ledger, captures),
so the arithmetic can be proven with fixtures and no network - which is how the tests do it.

Measured per target:
    proven     hypotheses the ledger marks proven - the only thing that is a finding
    hits       proven hypotheses whose crown is one of the target's planted bugs
    fp         proven hypotheses whose crown was NOT planted: a false positive costs as much as a
               miss, because a report he cannot file is worse than no report
    routes     mined / probed (route-level coverage, from the mission's own inventory)
    requests   captures on disk (every request is written raw, so this is exact)
    seconds    wall clock
Headline is recall (hits / planted) beside fp and requests: a system that sprays 40k requests must
not look good for it.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time

WS = os.path.abspath(os.environ.get("GNOC_WS") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(WS, "scripts"))


def load_targets(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("targets") or []
    out = []
    for i, t in enumerate(data):
        if not isinstance(t, dict) or not t.get("url"):
            raise SystemExit(f"target {i}: needs at least a url")
        out.append({"name": str(t.get("name") or f"target-{i+1}"), "url": str(t["url"]),
                    "consent": str(t.get("consent") or ""),
                    "bugs": [str(b).lower() for b in (t.get("bugs") or [])],
                    "goal": str(t.get("goal") or "")})
    return out


def _captures(target_dir):
    return glob.glob(os.path.join(target_dir, "hunts", "*", "raw", "**", "*.json"), recursive=True)


def _ledger(target_dir):
    p = os.path.join(target_dir, "hunts", "gnoc", "ledger.json")
    try:
        with open(p, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def score_target(entry, target_dir, seconds=None):
    """Score one finished mission from its own files. No network, no model, no scope minting."""
    d = _ledger(target_dir)
    hyps = d.get("hypotheses") or []
    planted = {str(b).lower() for b in entry.get("bugs") or []}
    proven = [h for h in hyps if str(h.get("status")) == "proven"]
    crowns = {}
    for h in proven:
        crowns.setdefault(str(h.get("crown") or "").lower(), []).append(str(h.get("id") or ""))
    hits = sorted(c for c in crowns if c in planted)
    fp = sorted(c for c in crowns if planted and c not in planted)
    mined = probed = 0
    try:
        import gnoc_core.mission as mission  # noqa: E402
        ws = os.path.dirname(os.path.dirname(os.path.abspath(target_dir)))
        cov = mission.route_coverage(entry["name"], ws=ws)
        mined, probed = len(cov["mined"]), len(cov["hit"])
    except Exception:  # noqa: BLE001
        pass
    row = {"name": entry["name"], "planted": len(planted), "proven": len(proven),
           "hits": len(hits), "hit_crowns": hits, "fp": len(fp), "fp_crowns": fp,
           "routes_mined": mined, "routes_probed": probed,
           "coverage_pct": round(100.0 * probed / mined, 1) if mined else None,
           "requests": len(_captures(target_dir)),
           "seconds": round(seconds, 1) if seconds else None}
    judged = row["hits"] + row["fp"]
    row["precision"] = round(row["hits"] / judged, 2) if judged else None
    row["recall"] = round(row["hits"] / len(planted), 2) if planted else None
    return row


def table(rows):
    head = ("target", "planted", "hits", "fp", "recall", "cov%", "reqs", "secs")
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        out.append("| " + " | ".join(str(x if x is not None else "-") for x in (
            r["name"], r["planted"], r["hits"], r["fp"], r["recall"], r["coverage_pct"],
            r["requests"], r["seconds"])) + " |")
    return "\n".join(out)


def plan(entries):
    print(f"benchmark: {len(entries)} target(s)\n")
    for e in entries:
        print(f"  {e['name']}  {e['url']}")
        print(f"    planted: {', '.join(e['bugs']) or '(none declared - recall cannot be scored)'}")
        print(f"    consent: {e['consent'] or 'MISSING - the run refuses this target'}")
        if e["goal"]:
            print(f"    goal:    {e['goal']}")
    need = [e["name"] for e in entries if not e["consent"]]
    if need:
        print(f"\nrefused without a consent line: {', '.join(need)}")
    print("\nto spend real requests: gnoc_redteam_bench.py run --targets <file> --yes")


def run(entries, deep=False):
    """Mint each target, run a mission, score it. Caller has confirmed --yes."""
    import gnoc_core.mission as mission  # noqa: E402
    import gnoc_endpoint  # noqa: E402
    from gnoc_agent import Agent  # noqa: E402
    rows = []
    for e in entries:
        if not e["consent"]:
            print(f"  {e['name']}: refused - no consent line")
            continue
        got = gnoc_endpoint.authorize(e["url"], line=e["consent"], source="bench", ws=WS,
                                      handle=e["name"], as_program=True)
        if not got.get("ok"):
            print(f"  {e['name']}: refused - {got.get('reason')}")
            continue
        agent = Agent()
        agent.ctx.s["program"] = got["program"]
        agent.ctx.s["auto"] = True
        t0 = time.time()
        try:
            agent.mission(got["program"], e.get("goal") or "", deep=deep)
        except Exception as exc:  # noqa: BLE001 - one target failing must not lose the run
            print(f"  {e['name']}: mission failed ({type(exc).__name__}: {exc})")
        rows.append(score_target(e, os.path.join(WS, "targets", got["program"]),
                                 seconds=time.time() - t0))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="score red-team missions against a target list")
    ap.add_argument("cmd", choices=("plan", "run", "score"))
    ap.add_argument("--targets", help="the target list (json)")
    ap.add_argument("--dir", help="score: a workspace targets/ dir (or one target dir)")
    ap.add_argument("--out", help="write the markdown + json here")
    ap.add_argument("--deep", action="store_true", help="run the deep mission")
    ap.add_argument("--yes", action="store_true", help="run: I accept that real requests are sent")
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        if not a.targets:
            raise SystemExit("plan needs --targets")
        plan(load_targets(a.targets))
        return 0
    if a.cmd == "run":
        if not a.targets:
            raise SystemExit("run needs --targets")
        if not a.yes:
            raise SystemExit("run sends real requests: pass --yes (or use `plan`)")
        rows = run(load_targets(a.targets), deep=a.deep)
    else:
        if not a.dir:
            raise SystemExit("score needs --dir")
        targets = load_targets(a.targets) if a.targets else []
        by_name = {t["name"]: t for t in targets}
        rows = []
        for d in sorted(glob.glob(os.path.join(a.dir, "*"))):
            if not os.path.isdir(d):
                continue
            name = os.path.basename(d)
            entry = by_name.get(name) or {"name": name, "url": "", "consent": "", "bugs": [], "goal": ""}
            rows.append(score_target(entry, d))
    md = "\n".join([f"# gnoc red-team benchmark - {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
                    "", table(rows), "",
                    "recall = planted bugs proven / planted. fp = proven crowns that were NOT planted.",
                    ""])
    print(md)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(md)
            fh.write("\n```json\n" + json.dumps(rows, indent=2) + "\n```\n")
        print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
