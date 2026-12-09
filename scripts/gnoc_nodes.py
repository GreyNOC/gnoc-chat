#!/usr/bin/env python3
"""gnoc_nodes.py - find, enroll and use local compute nodes (GPUs and CPUs) on this LAN.

    gnoc nodes                         local + enrolled hardware, models and whether each node answers
    gnoc nodes discover [--cidr C]     explicit, bounded probe of this private LAN for model servers
    gnoc nodes bootstrap [--out FILE]  the one-paste install for another Linux/macOS/WSL machine
    gnoc nodes add --line '<GNOC-NODE ...>'            enroll the line that machine printed
    gnoc nodes add <name> <address[:port]> [key]       enroll by hand
    gnoc nodes test <name>             re-probe a node and refresh its hardware snapshot
    gnoc nodes remove <name>           forget it here (and forget its key)
    gnoc nodes offload <role> <node> [model]  set a role to a model on that node
    gnoc nodes slots                   the machines fan-out can use as worker slots

What a node is: another computer running gnoc's engine (`gnoc-engine share on`) on this private network,
behind its share key. Inference is offloaded; this computer's tools, files and approvals stay here. There is no
remote shell in this mode. A device that cannot run Python 3.10+ (a coffee maker, a fridge) can be seen by
`discover` but cannot be enrolled as a compute node.

WHY THE SHAPE: the user 2026-12-08 asked to "ingest all local compute ... offload onto local machines or run sub
agents on the hardware". The safe implementation is a keyed model-server mesh, not SSH: every enrolled node joins
llm_endpoints.HOSTS, so `model@node` roles and `gnoc models --on node` already work, and fan-out adds one worker
slot per answering node. Discovery and enrollment are commands the user types, never a startup scan.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gnoc_engine  # noqa: E402
import gnoc_mesh  # noqa: E402
import llm_endpoints  # noqa: E402

WS = os.environ.get("GNOC_WORKSPACE") or os.path.dirname(HERE)
ROLES_FILE = os.path.join(WS, ".claude", "state", "orch", "models.json")
OFFLOAD_ROLES = {"lead", "worker", "chat", "brain"}
ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,20}$")
EMBED_RE = re.compile(r"embed|nomic|bge-|e5-|gte-|minilm|paraphrase", re.I)
MAX_NODE_SLOTS = 8
SLOT_CACHE_TTL = 60.0
_SLOT_CACHE: dict[str, tuple[float, list[tuple[str, str]]]] = {}
_SLOT_LOCK = threading.Lock()


# ------------------------------------------------------------------ small shared helpers
def _gb(n: Any) -> str:
    try:
        value = int(n or 0)
    except (TypeError, ValueError):
        return "?"
    return f"{value / 2 ** 30:.0f} GB" if value >= 2 ** 30 else f"{value / 1e9:.1f} GB"


def _hw(machine: dict[str, Any]) -> str:
    """One deterministic hardware line from a validated machine snapshot."""
    bits = []
    gpu = gnoc_mesh.safe_text(machine.get("gpu_name") or machine.get("gpu"), 60)
    if gpu:
        bits.append(gpu + (f" {_gb(machine.get('vram'))}" if machine.get("vram") else ""))
    elif machine.get("vram"):
        bits.append(f"{_gb(machine.get('vram'))} GPU")
    else:
        bits.append("CPU only")
    if machine.get("ram"):
        bits.append(f"{_gb(machine.get('ram'))} RAM")
    if machine.get("disk_free"):
        bits.append(f"{_gb(machine.get('disk_free'))} free")
    if machine.get("models"):
        bits.append(f"{int(machine['models'])} model(s)")
    if machine.get("llama_cpp") is False:
        bits.append("llama.cpp missing")
    return ", ".join(bits)


def _key_for(addr: str) -> str:
    return str(llm_endpoints.host_keys().get(addr, ""))


def _probe(addr: str, timeout: float = 2.0) -> dict[str, Any]:
    return gnoc_mesh.probe(addr, _key_for(addr), timeout=timeout)


def _request(addr: str, path: str, timeout: float = 2.5) -> Any:
    status, data = gnoc_mesh.request_json(addr, path, _key_for(addr), timeout)
    return data if status == 200 else None


def _models_on(addr: str, timeout: float = 2.5) -> list[str]:
    """Chat model names on a node, validated and bounded. Embedding models are not worker slots."""
    data = _request(addr, "/api/tags", timeout)
    out: list[str] = []
    for row in (data.get("models") if isinstance(data, dict) else None) or []:
        name = row.get("name") if isinstance(row, dict) else ""
        if isinstance(name, str) and gnoc_mesh.valid_model(name) and not EMBED_RE.search(name) and name not in out:
            out.append(name)
    return out[:200]


def _loaded_on(addr: str) -> list[str]:
    data = _request(addr, "/api/ps", 2.0)
    out = []
    for row in (data.get("models") if isinstance(data, dict) else None) or []:
        name = row.get("name") if isinstance(row, dict) else ""
        if isinstance(name, str) and gnoc_mesh.valid_model(name):
            out.append(gnoc_mesh.safe_text(name, 80))
    return out[:20]


def _pick_model(models: list[str], preferred: str = "") -> str:
    """The worker model when the node has it, else the first chat model the node lists."""
    if not models:
        return ""
    if preferred:
        for cand in (preferred, preferred + ":latest"):
            if cand in models:
                return cand.removesuffix(":latest") if cand.endswith(":latest") else cand
    return models[0]


def _roles() -> dict[str, str]:
    try:
        with open(ROLES_FILE, encoding="utf-8") as f:
            got = json.load(f)
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in got.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(got, dict) else {}


def _save_roles(data: dict[str, str]) -> None:
    os.makedirs(os.path.dirname(ROLES_FILE), exist_ok=True)
    tmp = f"{ROLES_FILE}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}, f, indent=1)
    os.replace(tmp, ROLES_FILE)


def _suggest_name(ip: str, machine: dict[str, Any]) -> str:
    """A safe name for a discovered machine: its own hostname when it is a valid node name, else node-<last octet>."""
    name = gnoc_mesh.node_name(machine.get("name"))
    if name:
        return name
    tail = str(ip).rsplit(".", 1)[-1]
    return gnoc_mesh.node_name(f"node-{tail}") or "node"


def _registered_by_addr() -> dict[str, str]:
    return {str(rec.get("addr")): name for name, rec in gnoc_mesh.load_nodes().items()}


# ------------------------------------------------------------------ status
def _local_row() -> dict[str, Any]:
    info = gnoc_engine.machine()
    return {"name": "this computer", "addr": "local", "kind": "gnoc", "machine": info,
            "models": int(info.get("models") or 0), "loaded": [], "answering": True, "registered": "local"}


def _node_row(name: str, rec: dict[str, Any]) -> dict[str, Any]:
    addr = str(rec["addr"])
    row = _probe(addr)
    machine = row.get("machine") or rec.get("machine") or {}
    models = _models_on(addr) if row.get("kind") in ("gnoc", "ollama") else []
    loaded = _loaded_on(addr) if row.get("kind") == "gnoc" else []
    return {"name": name, "addr": addr, "kind": row.get("kind") or rec.get("kind") or "",
            "version": row.get("version") or "", "machine": machine, "models": len(models),
            "model_names": models, "loaded": loaded, "answering": row.get("kind") in ("gnoc", "ollama"),
            "error": row.get("error") or ""}


def collect_status() -> dict[str, Any]:
    local = _local_row()
    nodes = [_node_row(name, rec) for name, rec in sorted(gnoc_mesh.load_nodes().items())]
    answering = [r for r in nodes if r["answering"]]
    all_live = [local] + answering

    def total(field: str) -> int:
        return sum(int((row.get("machine") or {}).get(field) or 0) for row in all_live)

    totals = {"machines": len(all_live), "enrolled": len(nodes) + 1, "answering_nodes": len(answering),
              "vram": total("vram"), "ram": total("ram"), "disk_free": total("disk_free"),
              "models": sum(int(row.get("models") or 0) for row in all_live)}
    return {"local": local, "nodes": nodes, "totals": totals, "discovered": gnoc_mesh.load_discovered()}


def _status_text(data: dict[str, Any]) -> str:
    lines = ["LOCAL COMPUTE"]
    local = data["local"]
    lines.append(f"  {local['name']:<16} {_hw(local['machine'])}")
    lines.append("")
    lines.append("ENROLLED NODES" if data["nodes"] else "ENROLLED NODES  (none: gnoc nodes discover)")
    for row in data["nodes"]:
        if row["answering"]:
            extra = f"loaded: {', '.join(row['loaded'])}" if row["loaded"] else ""
            lines.append(f"  {row['name']:<16} {row['addr']:<24} {row['kind']} {row['version']:<12} "
                         f"{_hw(row['machine'])}" + (f"  {extra}" if extra else ""))
        else:
            why = row.get("error") or "not answering"
            lines.append(f"  {row['name']:<16} {row['addr']:<24} {why[:100]}")
    totals = data["totals"]
    lines.append("")
    lines.append(f"TOTAL  {totals['machines']} of {totals['enrolled']} machine(s) answering  "
                 f"{_gb(totals['vram'])} GPU memory, {_gb(totals['ram'])} RAM, "
                 f"{_gb(totals['disk_free'])} free, {totals['models']} model(s)")
    disc = data.get("discovered") or {}
    if disc.get("hosts"):
        lines.append(f"LAST DISCOVERY  {disc.get('at', '?')} on {disc.get('cidr', '?')}: "
                     f"{len(disc['hosts'])} model server(s)")
    return "\n".join(lines)


def cmd_status(args: argparse.Namespace) -> int:
    data = collect_status()
    if getattr(args, "json", False):
        print(json.dumps(data, indent=1, sort_keys=True))
    else:
        print(_status_text(data))
        if not data["nodes"]:
            print("\n  next: gnoc nodes discover  (then gnoc nodes bootstrap for a machine without the engine)")
    return 0


# ------------------------------------------------------------------ discovery
def _ports(text: str | None) -> tuple[int, ...]:
    if not text:
        return gnoc_mesh.DEFAULT_PORTS
    out = []
    for bit in re.split(r"[,\s]+", text.strip()):
        if not bit:
            continue
        try:
            port = int(bit)
        except ValueError:
            raise ValueError(f"bad port {bit!r}") from None
        if not 1 <= port <= 65535:
            raise ValueError(f"bad port {port}")
        if port not in out:
            out.append(port)
    return tuple(out) or gnoc_mesh.DEFAULT_PORTS


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        ports = _ports(args.ports)
        result = gnoc_mesh.discover(args.cidr, ports, max(0.1, min(2.0, float(args.timeout))),
                                    keys=llm_endpoints.host_keys())
    except ValueError as e:
        print(f"gnoc nodes discover: {e}")
        return 2
    rows = result["hosts"]
    gnoc_mesh.save_discovered(rows, result["cidr"])
    registered = _registered_by_addr()
    print(f"DISCOVERY on {result['cidr']}: {result['scanned']} connect(s), {len(rows)} machine(s) answered")
    for row in rows:
        addr = str(row.get("addr") or "")
        kind = str(row.get("kind") or "?")
        machine = row.get("machine") or {}
        ip = addr.rsplit(":", 1)[0]
        if addr in registered:
            nxt = f"already enrolled as {registered[addr]}"
        elif kind == "gnoc":
            nxt = f"gnoc nodes add {_suggest_name(ip, machine)} {addr}"
        elif kind == "ollama":
            nxt = f"gnoc nodes add {_suggest_name(ip, machine)} {addr}"
        elif kind == "locked":
            nxt = f"gnoc nodes add {_suggest_name(ip, machine)} {addr} --key <its key>"
        else:
            nxt = "run gnoc nodes bootstrap on that machine"
        label = kind + (f" {row.get('version')}" if row.get("version") else "")
        hardware = _hw(machine) if kind in ("gnoc", "ollama", "locked") else "not a model server"
        print(f"  {addr:<24} {label:<18} {hardware:<52} {nxt}")
    if not rows:
        print("  no machine answered. Devices without Python 3.10+ cannot be compute nodes; "
              "run `gnoc nodes bootstrap` on a Linux/macOS/WSL computer.")
    print("\n  Discovery only looks at this private subnet and sends no credentials. Nothing was enrolled.")
    return 0


# ------------------------------------------------------------------ bootstrap
def cmd_bootstrap(args: argparse.Namespace) -> int:
    text = gnoc_mesh.bootstrap_text()
    if args.out:
        path = os.path.abspath(os.path.expanduser(args.out))
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"wrote {path} (mode 0600). Copy it to the other machine and run:  bash {os.path.basename(path)}")
        return 0
    print("ONE-PASTE NODE BOOTSTRAP (Linux, macOS or WSL; no sudo, nothing outside your home)")
    print("Run this whole block in a terminal ON the other machine. It installs gnoc's engine, installs")
    print("llama.cpp for the GPU it detects, starts a keyed share, and prints one GNOC-NODE line.")
    print("A device without Python 3.10+ refuses cleanly; it cannot host a model.\n")
    print(text)
    return 0


# ------------------------------------------------------------------ enroll / test / remove
def _add_targets() -> dict[str, str]:
    return {str(rec.get("addr")): name for name, rec in gnoc_mesh.load_nodes().items()}


def cmd_add(args: argparse.Namespace) -> int:
    if args.line:
        try:
            got = gnoc_mesh.parse_node_line(args.line)
        except ValueError as e:
            print(f"gnoc nodes add: {e}")
            return 2
        name, addr, key = got["name"], got["addr"], got["key"]
    else:
        if not args.name or not args.addr:
            print("usage: gnoc nodes add --line '<GNOC-NODE ...>'  |  gnoc nodes add <name> <address[:port]> [key]")
            return 2
        name, addr, key = args.name, args.addr, args.key or ""
        if not gnoc_mesh.valid_name(name):
            print("gnoc nodes add: bad name: lowercase letters, digits, dashes; not "
                  + ", ".join(sorted(gnoc_mesh.RESERVED)))
            return 2
        try:
            addr = gnoc_mesh.canonical_addr(addr)
        except ValueError as e:
            print(f"gnoc nodes add: {e}")
            return 2
        if key and not gnoc_mesh.valid_key(key):
            print("gnoc nodes add: bad key (letters, digits, - and _)")
            return 2
    nodes = gnoc_mesh.load_nodes()
    old = nodes.get(name)
    if old and old.get("addr") != addr and not args.force:
        print(f"gnoc nodes add: {name} is already {old.get('addr')}; use --force to replace it")
        return 2
    clash = _add_targets().get(addr)
    if clash and clash != name and not args.force:
        print(f"gnoc nodes add: {addr} is already enrolled as {clash}; use --force to replace it")
        return 2
    row = gnoc_mesh.probe(addr, key, timeout=3.0)
    if row.get("kind") == "locked":
        print("gnoc nodes add: that engine is shared behind a key. Paste its GNOC-NODE line, or pass the key.")
        return 1
    if row.get("kind") not in ("gnoc", "ollama"):
        why = row.get("error") or "no model server answered"
        print(f"gnoc nodes add: {addr}: {why}")
        return 1
    # --force is "replace", not "add a second name for the same machine": drop the old name that
    # held this address, or status would count one machine twice and two names would share a key.
    replaced = ""
    if clash and clash != name:
        gnoc_mesh.remove_node(clash)
        replaced = f" (replaced {clash})"
    old_addr = str(old.get("addr")) if old else ""
    if key and row.get("kind") == "gnoc":
        llm_endpoints.save_host_key(addr, key)
    rec = gnoc_mesh.save_node(name, addr, str(row["kind"]), row.get("machine"), source="gnoc nodes add")
    llm_endpoints.reload_hosts()
    if old_addr and old_addr != addr and not any(
            str(other.get("addr")) == old_addr for other in gnoc_mesh.load_nodes().values()):
        # The key was scoped to the old host:port. Forget it once no node uses that address, so a
        # later unrelated machine at the same address never receives it.
        llm_endpoints.save_host_key(old_addr, "")
    machine = rec.get("machine") or {}
    print(f"node {name} -> {addr}  ({rec['kind']} {row.get('version') or ''}; {_hw(machine)}){replaced}")
    models = _models_on(addr)
    if models:
        print(f"  models: {', '.join(models[:8])}")
        print(f"  next: gnoc nodes offload worker {name}   (or gnoc models pull <owner/repo> --on {name})")
    else:
        print(f"  it has no chat model yet: gnoc models pull Qwen/Qwen3-8B-GGUF:Q4_K_M --on {name}")
    if rec["kind"] == "gnoc" and not key:
        print("  note: that engine has no share key. Run `gnoc-engine share on` there to make one.")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    nodes = gnoc_mesh.load_nodes()
    rec = nodes.get(args.name)
    if not rec:
        print(f"gnoc nodes test: no node {args.name} (gnoc nodes)")
        return 2
    row = _probe(str(rec["addr"]), timeout=3.0)
    if row.get("kind") not in ("gnoc", "ollama"):
        print(f"{args.name}: {row.get('error') or 'not answering'}")
        return 1
    rec = gnoc_mesh.save_node(args.name, str(rec["addr"]), str(row["kind"]), row.get("machine"),
                              source=str(rec.get("source") or "test"))
    llm_endpoints.reload_hosts()
    print(f"{args.name}: {rec['kind']} {row.get('version') or ''} at {rec['addr']}")
    print(f"  {_hw(rec.get('machine') or {})}")
    models = _models_on(str(rec["addr"]))
    if models:
        print(f"  models: {', '.join(models[:12])}")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    rec = gnoc_mesh.remove_node(args.name)
    if rec is None:
        print(f"gnoc nodes remove: no node {args.name}")
        return 2
    others = [r for n, r in gnoc_mesh.load_nodes().items() if r.get("addr") == rec.get("addr")]
    if not others:
        llm_endpoints.save_host_key(str(rec.get("addr")), "")
    llm_endpoints.reload_hosts()
    print(f"node {args.name} removed here" + ("" if others else " (its key was forgotten)"))
    print("  on that machine, `gnoc-engine share off` stops serving this LAN")
    return 0


# ------------------------------------------------------------------ offload and fan-out slots
def cmd_offload(args: argparse.Namespace) -> int:
    role = str(args.role or "").strip().lower()
    if not ROLE_RE.match(role) or role not in OFFLOAD_ROLES:
        print(f"gnoc nodes offload: role must be one of {', '.join(sorted(OFFLOAD_ROLES))} "
              "(use gnoc models --on <node> use hunter <model> for OpenCode)")
        return 2
    nodes = gnoc_mesh.load_nodes()
    rec = nodes.get(args.node)
    if not rec:
        print(f"gnoc nodes offload: no node {args.node} (gnoc nodes)")
        return 2
    row = _probe(str(rec["addr"]), timeout=3.0)
    if row.get("kind") not in ("gnoc", "ollama"):
        print(f"gnoc nodes offload: {args.node} is not answering ({row.get('error') or 'down'})")
        return 1
    models = _models_on(str(rec["addr"]))
    wanted = str(args.model or "").strip()
    if wanted and "@" in wanted:
        model, host = wanted.rsplit("@", 1)
        if host != args.node:
            print(f"gnoc nodes offload: {wanted} names {host}, not {args.node}")
            return 2
        wanted = model
    current = llm_endpoints.split(_roles().get(role) or "")[0]
    model = _pick_model(models, wanted or current)
    if not model:
        print(f"gnoc nodes offload: {args.node} has no chat model; "
              f"gnoc models pull Qwen/Qwen3-8B-GGUF:Q4_K_M --on {args.node}")
        return 1
    if wanted and model != wanted:
        print(f"gnoc nodes offload: {wanted} is not installed on {args.node}; "
              f"it has: {', '.join(models[:10]) or 'none'}")
        return 1
    roles = _roles()
    roles[role] = f"{model}@{args.node}"
    _save_roles(roles)
    print(f"{role} -> {model}@{args.node}")
    print(f"  inference runs on {args.node}; files, tools and approvals stay on this computer.")
    print("  when that node is off, role resolution falls back to this computer's model.")
    return 0


def worker_slots(preferred_model: str = "", timeout: float = 1.2, ttl: float = SLOT_CACHE_TTL) -> list[tuple[str, str]]:
    """[(model, node)] for each enrolled node that answers and has a chat model. This is what fan-out calls;
    tools still run here, only the child's model calls are offloaded. Cached for `ttl` seconds so a fan-out does
    not pay a second round of probes for every bot."""
    key = str(preferred_model or "")
    use_cache = ttl > 0
    if use_cache:
        with _SLOT_LOCK:
            hit = _SLOT_CACHE.get(key)
            if hit and time.time() - hit[0] < max(1.0, ttl):
                return list(hit[1])
    rows: list[tuple[str, str]] = []
    for name, addr in sorted(llm_endpoints.mesh_hosts().items()):
        row = _probe(addr, timeout=max(0.4, float(timeout)))
        if row.get("kind") not in ("gnoc", "ollama"):
            continue
        model = _pick_model(_models_on(addr, timeout=max(0.8, float(timeout) + 0.8)), key)
        if model:
            rows.append((model, name))
        if len(rows) >= MAX_NODE_SLOTS:
            break
    if use_cache:
        with _SLOT_LOCK:
            _SLOT_CACHE[key] = (time.time(), list(rows))
    return rows


def _clear_slot_cache() -> None:
    with _SLOT_LOCK:
        _SLOT_CACHE.clear()


def cmd_slots(args: argparse.Namespace) -> int:
    current = llm_endpoints.split(_roles().get("worker") or "")[0]
    rows = worker_slots(current, ttl=0)
    if getattr(args, "json", False):
        print(json.dumps({"preferred_model": current, "slots": [{"model": m, "node": n} for m, n in rows]}, indent=1))
        return 0
    if not rows:
        print("no node offers a chat model yet.")
        print("  gnoc nodes   (see who answers)   |   gnoc models pull <owner/repo> --on <node>")
        return 0
    print("FAN-OUT WORKER SLOTS (child model calls run there; tools stay on this computer)")
    for model, node in rows:
        print(f"  {node:<16} {model}")
    print("\n  delegate/fan_out/team use these automatically; set a role with gnoc nodes offload.")
    return 0


# ------------------------------------------------------------------ CLI
def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gnoc nodes", description="Discover and use local compute nodes on this LAN.")
    sub = p.add_subparsers(dest="cmd")

    st = sub.add_parser("status", help="local + enrolled hardware and reachability")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)

    di = sub.add_parser("discover", help="explicit bounded probe of a private subnet")
    di.add_argument("--cidr", default=None, help="private CIDR (default: this computer's default-route subnet)")
    di.add_argument("--timeout", default="0.35", help="per-connect timeout in seconds (0.1-2.0)")
    di.add_argument("--ports", default=None, help="comma-separated ports (default: 11434,11439,11435,22)")
    di.set_defaults(func=cmd_discover)

    bo = sub.add_parser("bootstrap", help="print the one-paste install for another machine")
    bo.add_argument("--out", default=None, help="write the block to this file instead of stdout")
    bo.set_defaults(func=cmd_bootstrap)

    ad = sub.add_parser("add", help="enroll a node")
    ad.add_argument("name", nargs="?", help="short lowercase node name")
    ad.add_argument("addr", nargs="?", help="private address[:port]")
    ad.add_argument("key", nargs="?", default="", help="the share key from GNOC-NODE (omit when none)")
    ad.add_argument("--line", default="", help="the whole GNOC-NODE line")
    ad.add_argument("--force", action="store_true", help="replace an existing name/address")
    ad.set_defaults(func=cmd_add)

    te = sub.add_parser("test", help="re-probe a node")
    te.add_argument("name")
    te.set_defaults(func=cmd_test)

    rm = sub.add_parser("remove", help="forget a node here")
    rm.add_argument("name")
    rm.set_defaults(func=cmd_remove)

    of = sub.add_parser("offload", help="set a role to a model on a node")
    of.add_argument("role")
    of.add_argument("node")
    of.add_argument("model", nargs="?", default="")
    of.set_defaults(func=cmd_offload)

    sl = sub.add_parser("slots", help="machines fan-out can use as worker slots")
    sl.add_argument("--json", action="store_true")
    sl.set_defaults(func=cmd_slots)
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    if not getattr(args, "cmd", ""):
        return cmd_status(argparse.Namespace(json=False))
    try:
        return int(args.func(args))
    except (ValueError, OSError) as e:
        print(f"gnoc nodes: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
