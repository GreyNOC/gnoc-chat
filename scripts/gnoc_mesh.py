#!/usr/bin/env python3
"""gnoc_mesh.py - the validated registry and private-LAN plumbing for local compute nodes.

WHY THIS FILE EXISTS. The harness could already use one other computer (`gnoc pair` -> the `desktop` role) and a
USB phone. The user 2026-12-08 asked for the whole LAN: "find and communicate with local machines ... ingest all
local compute ... offload onto local machines or run sub agents on the hardware". This module is the part that
must never depend on the rest of gnoc: `llm_endpoints.py` imports it at startup, so it stays standard-library
only and never reaches back into the facade.

What it does
    registry       .claude/state/orch/nodes.json: name -> {addr, kind, machine, added, last_seen}. Keys are NOT
                   stored here; they live in the owner-only host-keys.json that gnoc pair already uses.
    validation     a node name and a private IPv4 host:port are checked on every load. A record edited to point
                   at the internet is ignored, never used. Scalar text from another machine is stripped of
                   control/bidi characters and cut before it can reach a terminal.
    discovery      a bounded TCP probe of this computer's default-route subnet: at most 1024 addresses, 0.35 s
                   per connect, three model-server ports. It sends no credentials and changes nothing.
    bootstrap      the one-paste, no-sudo script that installs gnoc's engine, the right llama.cpp build for the
                   detected GPU, starts a keyed share, and prints a single GNOC-NODE line to bring back here.

What it deliberately does NOT do: SSH, remote shells, file copies, password prompts, sudo, public addresses,
automatic enrollment, or a scan at startup. Discovery is a command the user types. Enrollment is another one.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from typing import Any

WS = os.environ.get("GNOC_WORKSPACE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(WS, ".claude", "state", "orch")
NODES_FILE = os.environ.get("GNOC_NODES_FILE") or os.path.join(STATE, "nodes.json")
DISCOVERED_FILE = os.environ.get("GNOC_NODES_DISCOVERED") or os.path.join(STATE, "nodes-discovered.json")
RESERVED = {"local", "desktop", "phone", "split"}   # names llm_endpoints already uses
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
MODEL_RE = re.compile(r"^[\w./:+-]{1,160}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,200}$")
HOST_PORT_RE = re.compile(r"^(?P<host>[0-9.]{7,15}):(?P<port>[0-9]{1,5})$")
MODEL_PORTS = (11434, 11439, 11435)
DEFAULT_PORTS = MODEL_PORTS + (22,)   # 22 only inventories a machine; it never authenticates to it
MAX_SCAN_ADDRESSES = 1024
MAX_RESPONSE = 64 << 10


def _release_base():
    """The download folder a node's bootstrap fetches from: gnoc_update.BASE, the updater's own (GNOC_UPDATE_URL
    included). A literal here is rewritten to a placeholder by the public build's sanitizer, so the public copy
    would have bootstrapped nodes from "your-site.example" (export port 2026-12-11)."""
    try:
        import gnoc_update
        return gnoc_update.BASE
    except Exception:  # noqa: BLE001 - a test tree without the updater: the documented default
        return (os.environ.get("GNOC_UPDATE_URL") or "https://your-site.example/downloads/gnoc-chat/").rstrip("/") + "/"


RELEASE_BASE = _release_base()
# 100.64.0.0/10 is the shared address space Tailscale and some carrier/CGNAT LANs use. Python classifies it as
# neither private nor global; a node there is still a local machine, not the internet.
CGNAT = ipaddress.ip_network("100.64.0.0/10")
_SKIP_DEV = re.compile(r"^(lo|wg|tun|tap|docker|br-|veth|virbr|podman|tailscale|zt|proton|nordlynx|utun|cni|flannel)")


# ------------------------------------------------------------------ text and names
def safe_text(value: Any, limit: int = 120) -> str:
    """Untrusted text from another machine, safe for one terminal line: no control, bidi or invisible format
    characters (the injection/invisible-character rule this repo applies to every loaded text), one line, cut."""
    text = str(value or "")
    out = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat == "Cf":
            out.append(" ")   # bidi overrides / zero-width markers: a space, so words on either side stay apart
            continue
        if cat in ("Cc", "Cs", "Co", "Cn"):
            continue
        out.append(ch)
    return " ".join("".join(out).split())[:limit]


def node_name(raw: Any) -> str:
    """A hostname turned into a valid node name: 'Example-Desk.local' -> 'example-desk-local'."""
    text = safe_text(raw, 64).lower()
    text = re.sub(r"[^a-z0-9-]+", "-", text).strip("-")
    text = re.sub(r"-{2,}", "-", text)
    if not text or not text[0].isalpha():
        text = "node-" + text if text else "node"
    text = text[:24].rstrip("-")
    return text if NAME_RE.match(text) and text not in RESERVED else ""


def valid_name(name: Any) -> bool:
    return bool(NAME_RE.match(str(name or ""))) and str(name) not in RESERVED


def valid_key(key: Any) -> bool:
    return bool(KEY_RE.match(str(key or "")))


def valid_host(host: Any, allow_loopback: bool = False) -> bool:
    """A host this mesh may talk to: private IPv4 only. Public, multicast, reserved and (by default) loopback
    addresses are refused, so a registry edited by hand cannot turn a node into an internet request."""
    try:
        ip = ipaddress.ip_address(str(host or "").strip())
    except ValueError:
        return False
    if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return False
    if ip.is_loopback:
        return bool(allow_loopback)
    if ip.is_link_local:
        return False
    return bool(ip.is_private or ip in CGNAT)


def parse_addr(addr: Any, default_port: int = 11434, allow_loopback: bool = False) -> tuple[str, int] | None:
    """'192.168.1.20:11434' -> ('192.168.1.20', 11434). A bare private address takes the engine's default port.
    Anything carrying a scheme, userinfo, path, IPv6 zone or a public host is refused."""
    text = str(addr or "").strip()
    if not text or len(text) > 80 or "@" in text or "/" in text or "://" in text or text.startswith("["):
        return None
    m = HOST_PORT_RE.match(text if ":" in text else f"{text}:{default_port}")
    if not m:
        return None
    host, port = m.group("host"), int(m.group("port"))
    if not valid_host(host, allow_loopback=allow_loopback) or not 1 <= port <= 65535:
        return None
    return host, port


def canonical_addr(addr: Any) -> str:
    got = parse_addr(addr)
    if not got:
        raise ValueError(f"not a private IPv4 host:port: {safe_text(addr, 80)}")
    return f"{got[0]}:{got[1]}"


def valid_model(name: Any) -> bool:
    return bool(MODEL_RE.match(str(name or "")))


def parse_node_line(text: Any) -> dict[str, str]:
    """The GNOC-NODE line the bootstrap prints. Raises ValueError on anything else; no shell interpolation."""
    m = re.search(r"(?m)^\s*GNOC-NODE\s+(\S+)\s+(\S+)\s+(\S+)\s*$", str(text or ""))
    if not m:
        raise ValueError("that is not a GNOC-NODE line (want: GNOC-NODE <name> <address:port> <key>)")
    name, addr, key = m.group(1), m.group(2), m.group(3)
    if not valid_name(name):
        raise ValueError(f"bad node name {safe_text(name, 40)!r}: lowercase letters, digits, dashes; "
                         f"not {', '.join(sorted(RESERVED))}")
    if ":" not in addr or not parse_addr(addr):
        raise ValueError("bad node address: a private IPv4 address AND port, e.g. 192.168.1.20:11434")
    if key != "-" and not valid_key(key):
        raise ValueError("bad key: paste the GNOC-NODE line exactly (the key is letters, digits, - and _)")
    return {"name": name, "addr": canonical_addr(addr), "key": "" if key == "-" else key}


def format_node_line(name: str, addr: str, key: str) -> str:
    return f"GNOC-NODE {name} {canonical_addr(addr)} {key or '-'}"


# ------------------------------------------------------------------ the registry
def machine_snapshot(info: Any) -> dict[str, Any]:
    """Only the fields this mesh displays, coerced and bounded. A remote engine's response is data, never code."""
    info = info if isinstance(info, dict) else {}
    out: dict[str, Any] = {}
    for key, limit in (("name", 80), ("os", 20), ("gpu", 16), ("gpu_name", 120), ("variant", 60), ("release", 40)):
        val = info.get(key)
        if isinstance(val, str) and val:
            out[key] = safe_text(val, limit)
    for key in ("vram", "ram", "disk_free", "models", "cpu_count"):
        try:
            val = int(info.get(key) or 0)
        except (TypeError, ValueError):
            val = 0
        if val > 0:
            out[key] = val
    for key in ("android", "llama_cpp"):
        if key in info:
            out[key] = bool(info.get(key))
    try:
        load = float(info.get("load1") or 0)
    except (TypeError, ValueError):
        load = 0.0
    if load > 0:
        out["load1"] = round(load, 2)
    return out


def valid_record(rec: Any) -> str:
    """'' when a node record is safe to use, else why not. Re-checked on every load, like links.json."""
    if not isinstance(rec, dict):
        return "not a record"
    if not parse_addr(rec.get("addr")):
        return "bad address (private IPv4 only)"
    if rec.get("kind") not in ("gnoc", "ollama", ""):
        return "bad kind"
    if not isinstance(rec.get("machine") or {}, dict):
        return "bad machine snapshot"
    if not isinstance(rec.get("added") or "", str) or not isinstance(rec.get("last_seen") or "", str):
        return "bad timestamps"
    return ""


def load_nodes() -> dict[str, dict[str, Any]]:
    """Configured nodes whose name and record both pass validation. An invalid one is left out, never contacted."""
    try:
        with open(NODES_FILE, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, rec in raw.items():
        if valid_name(name) and not valid_record(rec):
            out[str(name)] = dict(rec, machine=machine_snapshot(rec.get("machine")))
    return out


def node_hosts() -> dict[str, str]:
    return {name: str(rec["addr"]) for name, rec in load_nodes().items()}


def _write_private(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def save_node(name: str, addr: str, kind: str = "", machine: Any = None, source: str = "bootstrap") -> dict[str, Any]:
    """Add or refresh one validated node. The address must already be private IPv4; the caller keeps the key."""
    if not valid_name(name):
        raise ValueError("bad node name")
    rec = {"addr": canonical_addr(addr), "kind": kind if kind in ("gnoc", "ollama") else "",
           "machine": machine_snapshot(machine), "added": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "last_seen": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source": safe_text(source, 40)}
    why = valid_record(rec)
    if why:
        raise ValueError(why)
    nodes = load_nodes()
    old = nodes.get(name) or {}
    rec["added"] = str(old.get("added") or rec["added"])   # a refresh keeps the first enrollment time
    nodes[name] = rec
    _write_private(NODES_FILE, nodes)
    return rec


def remove_node(name: str) -> dict[str, Any] | None:
    nodes = load_nodes()
    rec = nodes.get(name)
    if rec is None:
        return None
    nodes.pop(name)
    _write_private(NODES_FILE, nodes)
    return rec


def save_discovered(rows: list[dict[str, Any]], cidr: str) -> None:
    """The last explicit discovery, for `gnoc nodes status` to show without scanning anything by itself."""
    data = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cidr": safe_text(cidr, 64),
            "hosts": [discovery_row(r) for r in rows]}
    _write_private(DISCOVERED_FILE, data)


def load_discovered() -> dict[str, Any]:
    try:
        with open(DISCOVERED_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


# ------------------------------------------------------------------ discovery (explicit, bounded, private)
def _run(argv: list[str], timeout: int) -> str:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout if r.returncode == 0 else ""


def local_subnet() -> tuple[str | None, str | None]:
    """(this computer's default-route IPv4, its private subnet). The default route wins, so a VPN tunnel or a
    link-local address cannot become the only network the mesh is allowed to look at."""
    route = _run(["ip", "-4", "route", "get", "1.1.1.1"], 5)
    addrs = _run(["ip", "-4", "-o", "addr", "show"], 5)
    m = re.search(r"\bdev\s+(\S+).*?\bsrc\s+(\S+)", route)
    for line in addrs.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        dev, cidr = fields[1], fields[3]
        if _SKIP_DEV.match(dev) or (m and dev != m.group(1)):
            continue
        try:
            iface = ipaddress.ip_interface(cidr)
        except ValueError:
            continue
        if iface.ip.version == 4 and iface.ip.is_private and not iface.ip.is_link_local and not iface.ip.is_loopback:
            return str(iface.ip), str(iface.network)
    return None, None


def private_network(cidr: Any) -> ipaddress.IPv4Network:
    """A CIDR discovery may touch: private IPv4, at most 1024 addresses. Raises ValueError with the reason."""
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
    except ValueError:
        raise ValueError("not a CIDR (e.g. 192.168.1.0/24)") from None
    if net.version != 4:
        raise ValueError("refused: discovery is IPv4 only (the engine's pairing line is IPv4)")
    if net.is_global or net.is_multicast or net.is_reserved or net.network_address.is_unspecified \
            or net.network_address.is_loopback:
        raise ValueError("refused: only a private LAN range may be discovered")
    in_cgnat = int(net.network_address) >= int(CGNAT.network_address) \
        and int(net.broadcast_address) <= int(CGNAT.broadcast_address)
    if not (net.network_address.is_private or in_cgnat):
        raise ValueError("refused: only a private LAN range may be discovered")
    if net.num_addresses > MAX_SCAN_ADDRESSES:
        raise ValueError(f"refused: {net.num_addresses} addresses is too many for one discovery "
                         f"(at most {MAX_SCAN_ADDRESSES}); narrow the CIDR")
    return net


def _tcp_open(host: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(max(0.1, min(2.0, float(timeout))))
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def request_json(addr: str, path: str, key: str = "", timeout: float = 1.5) -> tuple[int, Any]:
    headers = {"Accept": "application/json", "User-Agent": "gnoc-nodes"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(f"http://{addr}{path}", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=max(0.2, min(10.0, timeout))) as r:
            raw = r.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                return r.status, None
            return r.status, json.loads(raw.decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        return int(e.code), None
    except (urllib.error.URLError, OSError, ValueError):
        return 0, None


def probe(addr: str, key: str = "", timeout: float = 1.5, allow_loopback: bool = False) -> dict[str, Any]:
    """Identify the model server at one private address. GET /api/version only; with a key, GET /api/machine too.
    Never raises: an unreachable or malformed server is a row with kind='' and a short safe error."""
    got = parse_addr(addr, allow_loopback=allow_loopback)
    row: dict[str, Any] = {"addr": f"{got[0]}:{got[1]}" if got else safe_text(addr, 80), "kind": "", "version": "",
                           "release": "", "machine": {}, "error": ""}
    if not got or not valid_host(got[0], allow_loopback=allow_loopback):
        row["error"] = "not a private IPv4 host:port"
        return row
    at = f"{got[0]}:{got[1]}"
    status, data = request_json(at, "/api/version", key, timeout)
    if status in (401, 403):
        row["kind"] = "locked"
        row["error"] = "gnoc engine is shared behind a key: run gnoc nodes add with the GNOC-NODE line"
        return row
    if not isinstance(data, dict):
        row["error"] = "no model server answered /api/version"
        return row
    if data.get("engine") == "gnoc":
        row["kind"] = "gnoc"
        row["release"] = safe_text(data.get("release"), 40)
        row["version"] = safe_text(data.get("version"), 40)
        status, machine = request_json(at, "/api/machine", key, timeout + 1.0)
        row["machine"] = machine_snapshot(machine) if status == 200 else {}
        return row
    if data.get("version"):
        row["kind"] = "ollama"
        row["version"] = safe_text(data.get("version"), 40)
        return row
    row["error"] = "something answers, but not a model server"
    return row


def discovery_row(row: dict[str, Any]) -> dict[str, Any]:
    return {"addr": safe_text(row.get("addr"), 80), "kind": safe_text(row.get("kind"), 16),
            "version": safe_text(row.get("version"), 40), "release": safe_text(row.get("release"), 40),
            "machine": machine_snapshot(row.get("machine")), "error": safe_text(row.get("error"), 200)}


def discover(cidr: Any = None, ports: tuple[int, ...] = DEFAULT_PORTS, timeout: float = 0.35,
             keys: dict[str, str] | None = None, max_workers: int = 64) -> dict[str, Any]:
    """Probe this computer's private default-route subnet (or a CIDR the user named) for model servers.

    No credentials are sent unless the user already paired that exact address (then its key is reused). The
    function is deliberately synchronous and bounded: the caller prints a progress line first."""
    if cidr is None:
        _ip, cidr = local_subnet()
        if not cidr:
            raise ValueError("could not tell which private subnet this computer is on; pass --cidr 192.168.1.0/24")
    net = private_network(cidr)
    hosts = [str(h) for h in net.hosts()]
    keys = keys or {}
    work: list[tuple[str, int]] = [(h, int(p)) for h in hosts for p in ports if 1 <= int(p) <= 65535]
    open_at: dict[str, set[int]] = {}
    workers = max(1, min(128, int(max_workers)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_tcp_open, h, p, timeout): (h, p) for h, p in work}
        for fut in concurrent.futures.as_completed(futs):
            h, p = futs[fut]
            try:
                if fut.result():
                    open_at.setdefault(h, set()).add(p)
            except Exception:  # noqa: BLE001 - one failed connect is not an answer about the host
                continue
    rows: list[dict[str, Any]] = []
    for host in sorted(open_at, key=lambda x: ipaddress.ip_address(x)):
        model_ports = sorted(p for p in open_at[host] if p != 22)
        best: dict[str, Any] | None = None
        for port in model_ports:
            at = f"{host}:{port}"
            row = probe(at, keys.get(at, ""), timeout=max(1.0, timeout * 3))
            if row.get("kind") in ("gnoc", "locked") or best is None:
                best = row
            if row.get("kind") == "gnoc":
                break
        if best:
            best = dict(best, ports=sorted(open_at[host]))
            rows.append(best)
        elif 22 in open_at[host]:
            # A machine that answers SSH is worth inventoring, but this mode never logs in and never enrolls
            # it: it needs the same one-paste bootstrap, run by its own user.
            rows.append({"addr": f"{host}:22", "kind": "ssh", "version": "", "release": "", "machine": {},
                         "error": "SSH only; run gnoc nodes bootstrap there (no model server)", "ports": [22]})
    return {"cidr": str(net), "scanned": len(work), "hosts": [discovery_row(r) | {"ports": r.get("ports", [])}
                                                              for r in rows]}


# ------------------------------------------------------------------ one-paste bootstrap
_BOOTSTRAP_PY = r'''
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

BASE = os.environ.get("GNOC_UPDATE_URL") or "__BASE__"
MAX = 512 * 1024 * 1024
print("[gnoc-node] checking Python", flush=True)
if sys.version_info < (3, 10):
    sys.exit("gnoc-node: Python 3.10 or newer is needed (this is %s)" % (sys.version.split()[0],))


def get(url, limit, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "gnoc-node-bootstrap"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("response too large")
    return data


print("[gnoc-node] reading the signed release manifest", flush=True)
base = BASE.rstrip("/") + "/"
manifest = json.loads(get(base + "manifest.json", 256 * 1024).decode("utf-8"))
meta = (manifest.get("files") or {}).get("engine")
if manifest.get("name") != "gnoc-chat" or not isinstance(meta, dict):
    sys.exit("gnoc-node: no gnoc engine package in the release manifest")
name = str(meta.get("file") or "")
if not name or "/" in name or "\\" in name or name.startswith("."):
    sys.exit("gnoc-node: the manifest names an unsafe package")
want = str(meta.get("sha256") or "").lower()
size = int(meta.get("bytes") or 0)
if len(want) != 64 or size <= 0 or size > MAX:
    sys.exit("gnoc-node: the manifest's engine package entry is not usable")

tmp = tempfile.mkdtemp(prefix="gnoc-node-")
arc = os.path.join(tmp, name)
print("[gnoc-node] downloading the engine (%d MB)" % (size // 1000000,), flush=True)
h = hashlib.sha256()
got = 0
req = urllib.request.Request(base + name, headers={"User-Agent": "gnoc-node-bootstrap"})
with urllib.request.urlopen(req, timeout=60) as r, open(arc, "wb") as f:
    while True:
        chunk = r.read(1 << 20)
        if not chunk:
            break
        got += len(chunk)
        if got > MAX:
            sys.exit("gnoc-node: the engine package is larger than expected")
        h.update(chunk)
        f.write(chunk)
if got != size or h.hexdigest() != want:
    sys.exit("gnoc-node: the engine package did not match the release manifest; nothing installed")

stage = os.path.join(tmp, "x")
os.makedirs(stage)
with tarfile.open(arc, "r:gz") as tf:
    for m in tf.getmembers():
        p = m.name.replace("\\", "/")
        if p.startswith("/") or ".." in p.split("/") or m.issym() or m.islnk() or not (m.isfile() or m.isdir()):
            sys.exit("gnoc-node: the package carries an unsafe path")
    tf.extractall(stage)
top = next((os.path.join(stage, d) for d in os.listdir(stage) if os.path.isdir(os.path.join(stage, d))), stage)
print("[gnoc-node] installing the engine for this user (no administrator password)", flush=True)
try:
    subprocess.run(["sh", "install.sh"], cwd=top, check=True, timeout=300,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
except Exception as e:
    sys.exit("gnoc-node: the engine installer failed (%s); nothing else was changed" % (e.__class__.__name__,))
eng = os.path.expanduser("~/.local/bin/gnoc-engine")
if not os.path.isfile(eng):
    sys.exit("gnoc-node: the installer did not create ~/.local/bin/gnoc-engine")
env = dict(os.environ, GNOC_ENGINE_PROG="gnoc-engine")
try:
    print("[gnoc-node] installing llama.cpp for this GPU (CUDA on NVIDIA, Vulkan otherwise)", flush=True)
    subprocess.run([eng, "install"], check=True, timeout=1800, env=env, stdin=subprocess.DEVNULL)
except Exception as e:
    print("[gnoc-node] llama.cpp install did not finish (%s); the engine will run on the CPU until it is installed"
          % (e.__class__.__name__,), flush=True)
print("[gnoc-node] starting a keyed share for this LAN", flush=True)
try:
    subprocess.run([eng, "share", "on"], check=True, timeout=180, env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL)
except Exception as e:
    sys.exit("gnoc-node: the engine did not start its share (%s); run  gnoc-engine share on  there"
             % (e.__class__.__name__,))
share = os.path.join(os.environ.get("GNOC_ENGINE_HOME") or os.path.expanduser("~/.local/share/gnoc-chat/engine"),
                     "share.json")
with open(share, encoding="utf-8") as f:
    conf = json.load(f)
key, port = str(conf.get("key") or ""), int(conf.get("port") or 11434)
if not key:
    sys.exit("gnoc-node: the engine started without a share key; run  gnoc-engine share on  there and retry")
try:
    with urllib.request.urlopen("http://127.0.0.1:%d/api/version" % (port,), timeout=8) as r:
        if r.status != 200:
            raise RuntimeError("HTTP %s" % (r.status,))
except Exception as e:
    sys.exit("gnoc-node: the engine did not answer on 127.0.0.1:%d (%s); run  gnoc-engine start  there and retry"
             % (port, e.__class__.__name__))
ip = ""
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.connect(("192.0.2.1", 9))
    ip = s.getsockname()[0]
except OSError:
    pass
finally:
    s.close()
if not ip or ip.startswith("127."):
    ip = socket.gethostbyname(socket.gethostname())
host = re.sub(r"[^a-z0-9-]+", "-", socket.gethostname().lower()).strip("-")[:24] or "node"
if not host[0].isalpha() or host in ("local", "desktop", "phone", "split"):
    host = "node-" + host
host = host[:24].rstrip("-")
print()
print("GNOC-NODE %s %s:%d %s" % (host, ip, port, key))
print()
print("Copy that GNOC-NODE line back to the controller and run:")
print("  gnoc nodes add --line '<the line above>'")
print()
print("If this computer's firewall is on, allow TCP port %d from the controller's address only." % (port,))
shutil.rmtree(tmp, ignore_errors=True)
'''

_BOOTSTRAP_SH = """bash -s <<'GNOC_NODE_BOOTSTRAP'
set -eu
if ! command -v python3 >/dev/null 2>&1; then
  echo "[gnoc-node] this computer has no python3. gnoc's engine needs Python 3.10 or newer;" >&2
  echo "[gnoc-node] this device cannot be a compute node (it can still be inventoried by gnoc nodes discover)." >&2
  exit 1
fi
python3 - <<'GNOC_NODE_PY'
__PY__
GNOC_NODE_PY
GNOC_NODE_BOOTSTRAP
"""


def bootstrap_text() -> str:
    """The command to paste on a Linux, macOS or WSL machine. No sudo, no password, one user-level install.
    It downloads the same release package the signed updater uses and checks its manifest SHA-256 before
    installing; runtime updates after this are signature-checked by gnoc_update on that machine."""
    body = _BOOTSTRAP_PY.replace("__BASE__", RELEASE_BASE)
    return _BOOTSTRAP_SH.replace("__PY__", body.strip("\n"))


def exact_bootstrap_marker() -> str:
    """Used by tests and by the printer, so the one line the user must recognize is never renamed silently."""
    return "GNOC-NODE"


if __name__ == "__main__":
    print(json.dumps({"nodes": load_nodes(), "discovered": load_discovered()}, indent=1))
