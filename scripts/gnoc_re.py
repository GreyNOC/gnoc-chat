#!/usr/bin/env python3
"""gnoc_re.py - reverse engineering and malware analysis, STATIC ONLY. Nothing is ever executed.

The harness can hunt a target; this lets it read what the target gave back (a dropped binary, a
Beacon config, a phishing macro, a packed JS loader) and say what it is and what it does:

  identify()   magic sniff + sha256 + `file` when it is installed (no sample execution, ever)
  pe()         headers, sections + entropy, imports, imphash, compile time, packer hints  (pefile)
  elf()        class/arch/entry, loaded objects, section entropy                        (readelf/pure)
  macho()      magic + slices (enough to say what it is; no loader work)
  strings_of() ASCII + UTF-16LE minimum-length strings, with the offset of each
  iocs()       URLs, domains, IPv4s, emails, wallets, registry keys, mutex-ish names, paths
  unpack()     one pass to N layers of the classic script obfuscators - PowerShell -enc /
               FromBase64String, Python exec(base64), JS eval(function(p,a,c,k,e,d)) - decoding only
  capabilities() API + string evidence mapped to what an operator calls a behaviour (persistence,
               execution, credential access, C2, defence evasion, loader, ransomware)
  disasm_entry() first bytes of the entry point, with capstone when it is installed
  analyze()    all of the above -> one dict, plus a markdown report under .claude/state/re/<sha>/

RULES THIS FILE KEEPS, because the alternative is an incident:
  * a sample is DATA. It is never executed, imported, sourced, or fed to a shell. The only programs
    run against it are read-only ones NAMED in _READONLY_TOOLS below (file/readelf/objdump), and a
    test writes a canary to prove it.
  * size is capped (MAX_BYTES) and a whole file is read at most once into memory.
  * an IOC is quoted, never contacted: nothing in this module opens a socket.

CLI:  python3 scripts/gnoc_re.py triage <path> [--json] [--out DIR]
      python3 scripts/gnoc_re.py unpack <path>          print the decoded layers, do not run them
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import time
import zlib

MAX_BYTES = 64 * 1024 * 1024
MIN_STR = 4
#: the ONLY external programs this module may run against a sample: each reads, none execute.
_READONLY_TOOLS = ("file", "readelf", "objdump", "strings")

ARCH = {0x8664: "x86-64", 0x14c: "x86", 0xaa64: "arm64", 0x1c0: "arm", 0x200: "ia64"}
MACHINE_ELF = {0x3e: "x86-64", 0x03: "x86", 0xb7: "arm64", 0x28: "arm"}


def _sha256(data):
    return hashlib.sha256(data or b"").hexdigest()


def read(path, cap=MAX_BYTES):
    """The whole sample, at most once, capped. Refuses anything that is not a regular file."""
    p = os.path.abspath(os.path.expanduser(str(path or "")))
    if not p or not os.path.isfile(p):
        raise FileNotFoundError(p or "(empty path)")
    size = os.path.getsize(p)
    with open(p, "rb") as fh:
        return fh.read(min(size, cap))


def _tool(name, *args):
    """Run one of the read-only tools, if installed. Never the sample itself."""
    assert name in _READONLY_TOOLS, name
    exe = shutil.which(name)
    if not exe:
        return ""
    try:
        out = subprocess.run([exe, *args], capture_output=True, timeout=60)  # noqa: S603 - allowlisted
        return (out.stdout or b"").decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


# ------------------------------------------------------------------ identify
def identify(path, data=None):
    data = read(path) if data is None else data
    kind = "data"
    if data[:2] == b"MZ":
        kind = "pe"
    elif data[:4] == b"\x7fELF":
        kind = "elf"
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        kind = "macho"
    elif data[:2] == b"PK":
        kind = "zip"
    elif data[:4] == b"%PDF":
        kind = "pdf"
    elif data[:4] == b"\xd0\xcf\x11\xe0":
        kind = "ole"          # legacy Office / MSI
    elif data[:2] == b"#!":
        kind = "script"
    elif data[:5] == b"\x1bLuaQ" or data[:4] == b"LuaQ":
        kind = "luac"
    elif _looks_text(data):
        kind = "text"
    return {"path": os.path.abspath(str(path)), "size": len(data), "sha256": _sha256(data),
            "md5": hashlib.md5(data).hexdigest(), "kind": kind,
            "file": _tool("file", "-b", os.path.abspath(str(path))).strip()}


def _looks_text(data, probe=4096):
    chunk = data[:probe]
    if not chunk:
        return True
    if b"\x00" in chunk and chunk.count(b"\x00") > len(chunk) // 8:
        return False
    printable = sum(1 for b in chunk if 32 <= b < 127 or b in b"\r\n\t\f\b")
    return printable >= len(chunk) * 0.9


# ------------------------------------------------------------------ entropy / sections
def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = float(len(data))
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def pe(data):
    """PE headers, sections (+entropy), imports, imphash, compile time, packing hints."""
    out = {"machine": None, "compile_time": None, "sections": [], "imports": [], "imphash": None,
           "packed_hints": [], "entry_rva": None, "subsystem": None}
    try:
        import pefile
    except Exception:  # noqa: BLE001 - the fallback below still says something useful
        pefile = None
    if pefile is not None:
        try:
            p = pefile.PE(data=data, fast_load=False)
        except Exception as e:  # noqa: BLE001
            out["packed_hints"].append(f"pefile could not parse it ({type(e).__name__}) - malformed or truncated")
            return out
        out["machine"] = ARCH.get(getattr(p.FILE_HEADER, "Machine", 0), str(getattr(p.FILE_HEADER, "Machine", "")))
        ts = int(getattr(p.FILE_HEADER, "TimeDateStamp", 0) or 0)
        out["compile_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if 0 < ts < 2 ** 32 else None
        out["entry_rva"] = int(getattr(p.OPTIONAL_HEADER, "AddressOfEntryPoint", 0) or 0)
        out["subsystem"] = int(getattr(p.OPTIONAL_HEADER, "Subsystem", 0) or 0)
        for s in getattr(p, "sections", []) or []:
            raw = p.get_data(s.VirtualAddress, max(1, s.SizeOfRawData)) if s.SizeOfRawData else b""
            out["sections"].append({"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                                    "va": hex(int(s.VirtualAddress)), "raw": int(s.SizeOfRawData),
                                    "entropy": round(entropy(raw), 2)})
        names = []
        for entry in getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
            fns = []
            for imp in entry.imports or []:
                fn = imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name or imp.ordinal)
                fns.append(fn)
            out["imports"].append({"dll": dll, "functions": fns})
            names.append((dll, fns))
        try:
            out["imphash"] = p.get_imphash()
        except Exception:  # noqa: BLE001
            out["imphash"] = None
        total = sum(len(f) for _, f in names)
        high = [s for s in out["sections"] if s["entropy"] >= 7.2]
        if high and total <= 8:
            out["packed_hints"].append("few imports and a near-random section (packed or crypted)")
        if len(high) >= 2:
            out["packed_hints"].append(f"{len(high)} sections at entropy >= 7.2")
        if not out["sections"]:
            out["packed_hints"].append("no sections parsed")
        if any(s["name"] == "UPX0" for s in out["sections"]):
            out["packed_hints"].append("UPX section names")
        return out
    # no pefile: the header facts that need no library
    try:
        e_lfanew = int.from_bytes(data[0x3c:0x40], "little")
        coff = data[e_lfanew + 4: e_lfanew + 24]
        machine = int.from_bytes(coff[0:2], "little")
        nsec = int.from_bytes(coff[2:4], "little")
        ts = int.from_bytes(coff[4:8], "little")
        out["machine"] = ARCH.get(machine, hex(machine))
        out["compile_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None
        opt_size = int.from_bytes(coff[16:18], "little")
        sec_off = e_lfanew + 24 + opt_size
        for i in range(min(nsec, 96)):
            s = data[sec_off + 40 * i: sec_off + 40 * (i + 1)]
            if len(s) < 40:
                break
            out["sections"].append({"name": s[:8].rstrip(b"\x00").decode("ascii", "replace"),
                                    "raw": int.from_bytes(s[16:20], "little"), "entropy": None})
        out["packed_hints"].append("parsed without pefile (imports and imphash unavailable)")
    except Exception as e:  # noqa: BLE001
        out["packed_hints"].append(f"header parse failed: {type(e).__name__}")
    return out


def elf(data, path=None):
    """ELF class/arch/entry + needed objects + interpreter, via readelf when present.

    readelf only READS the file. If it is missing, the header fields are parsed here instead.
    """
    out = {"class": None, "machine": None, "entry": None, "sections": [], "needed": [], "interp": None,
           "packed_hints": []}
    try:
        cls = data[4]
        enc = "little" if data[5] == 1 else "big"
        out["class"] = "elf64" if cls == 2 else "elf32"
        machine = int.from_bytes(data[18:20], enc)
        out["machine"] = MACHINE_ELF.get(machine, hex(machine))
        out["entry"] = hex(int.from_bytes(data[24:32] if cls == 2 else data[24:28], enc))
    except Exception:  # noqa: BLE001
        return out
    if path:
        dyn = _tool("readelf", "-dW", str(path))
        out["needed"] = re.findall(r"NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn)[:40]
        progs = _tool("readelf", "-lW", str(path))
        m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", progs)
        out["interp"] = m.group(1) if m else None
        if not out["needed"] and data[:4] == b"\x7fELF":
            out["packed_hints"].append("no NEEDED entries (static or packed)")
    return out


def macho(data):
    return {"magic": data[:4].hex(),
            "bits": "64" if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf") else "32",
            "hint": "mach-o (ARM/Intel) - slices not unpacked here"}


# ------------------------------------------------------------------ strings and IOCs
_PRINT_RUN = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STR)


def strings_of(data, limit=4000):
    """The printable strings, with offsets. UTF-16LE too, because Windows samples are full of it."""
    out = []
    for m in _PRINT_RUN.finditer(data or b""):
        out.append((m.start(), m.group(0).decode("ascii", "replace")))
        if len(out) >= limit:
            return out
    # UTF-16LE: a run of 2-byte units whose high byte is 0..4 covers Latin-1, Greek and Cyrillic, which
    # is what a Windows sample's wide strings actually look like. ASCII-only would miss every
    # non-English path, mutex and ransom note (measured 2026-12-13 on a Cyrillic fixture).
    for m in re.finditer(rb"(?:[\x20-\xff][\x00-\x04]){%d,}" % MIN_STR, data or b""):
        try:
            txt = m.group(0).decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        if sum(1 for ch in txt if ch.isprintable()) < len(txt) * 0.9:
            continue
        out.append((m.start(), txt))
        if len(out) >= 2 * limit:
            break
    return out


URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>)\]]{4,}", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|top|xyz|info|biz|"
                       r"onion|su|cc|buzz|live|club|shop|site|app|dev|cloud|me|co)\b", re.I)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b")
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKEY_[A-Z_]+|SOFTWARE\\)[\\\w .{}-]{4,}", re.I)
MUTEX_RE = re.compile(r"\b(?:Global|Local)\\[A-Za-z0-9_{}-]{4,}")
PATH_RE = re.compile(r"\b(?:[A-Za-z]:\\|/etc/|/tmp/|/usr/|~/)[^\s\"'<>|]{3,}")
UA_RE = re.compile(r"\bMozilla/5\.0[^\n\"']{0,120}", re.I)


def iocs(text):
    """Everything that looks like an indicator, deduplicated in order. Nothing is contacted."""
    def uniq(rx, cap=40):
        seen, out = set(), []
        for m in rx.finditer(text or ""):
            v = m.group(0).rstrip(".,;:)")
            if v.lower() not in seen:
                seen.add(v.lower())
                out.append(v)
            if len(out) >= cap:
                break
        return out
    return {"urls": uniq(URL_RE), "domains": uniq(DOMAIN_RE), "ips": uniq(IPV4_RE), "emails": uniq(EMAIL_RE),
            "btc": uniq(BTC_RE, 10), "eth": uniq(ETH_RE, 10), "registry": uniq(REG_RE, 20),
            "mutexes": uniq(MUTEX_RE, 10), "paths": uniq(PATH_RE, 20), "user_agents": uniq(UA_RE, 10)}


# ------------------------------------------------------------------ script unpacking
_PS_ENC = re.compile(r"(?:-|/)(?:e|en|enc|enco|encod|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
_B64_CALL = re.compile(r"(?:FromBase64String|b64decode|base64\.b64decode|atob)\s*\(\s*['\"]([A-Za-z0-9+/=\s]{16,})['\"]", re.I)
_LONG_B64 = re.compile(r"['\"]([A-Za-z0-9+/]{40,}={0,2})['\"]")
_JS_PACKED = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)")


def _b64(text):
    t = re.sub(r"\s+", "", text or "")
    for candidate in (t, t + "=" * (-len(t) % 4)):
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = fn(candidate)
            except (binascii.Error, ValueError):
                continue
            if not raw:
                continue
            if raw[:2] == b"\xff\xfe" or raw.count(b"\x00") > len(raw) // 3:
                try:
                    return raw.decode("utf-16-le", "replace")
                except Exception:  # noqa: BLE001
                    pass
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
    return ""


def unpack_js(text):
    """The classic Dean Edwards packer: rebuild the payload from p/a/c/k. Decoding, never eval."""
    m = re.search(r"\}\s*\(\s*'((?:[^'\\]|\\.)*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:[^'\\]|\\.)*)'"
                  r"\s*\.\s*split\s*\(\s*'\|'\s*\)", text or "", re.S)
    if not m:
        return ""
    payload, _a, _c, words = m.group(1), m.group(2), m.group(3), m.group(4)
    table = words.split("|")
    try:
        packed = bytes(payload, "utf-8").decode("unicode_escape")
    except Exception:  # noqa: BLE001
        packed = payload
    def replace(mt):
        tok = mt.group(0)
        try:
            idx = int(tok, 36)
        except ValueError:
            return tok
        return table[idx] if 0 <= idx < len(table) else tok
    return re.sub(r"\b[0-9a-zA-Z]{1,4}\b", replace, packed)


def unpack(text, depth=4, say=None):
    """Peel the classic script layers. Returns [{'layer': n, 'how': ..., 'text': ...}].

    Never executes, never fetches: base64/UTF-16/`p,a,c,k,e,d`/zlib decode only, and each layer is
    only peeled if it actually decodes to something new.
    """
    layers = []
    cur = str(text or "")
    for n in range(1, max(1, depth) + 1):
        got, how = "", ""
        m = _PS_ENC.search(cur)
        if m:
            got, how = _b64(m.group(1)), "powershell -enc (base64/UTF-16LE)"
        if not got:
            m = _B64_CALL.search(cur)
            if m:
                got, how = _b64(m.group(1)), "base64 decode call"
        if not got and _JS_PACKED.search(cur):
            got, how = unpack_js(cur), "js p,a,c,k,e,d packer"
        if not got:
            m = _LONG_B64.search(cur)
            if m:
                got, how = _b64(m.group(1)), "long base64 literal"
        if not got:
            # a bare base64 blob (the usual second layer): the whole text, or one long token in it
            bare = cur.strip()
            cand = bare if re.fullmatch(r"[A-Za-z0-9+/=\s]{24,}", bare) else ""
            if not cand:
                m = re.search(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])", cur)
                cand = m.group(1) if m else ""
            if cand:
                got, how = _b64(cand), "bare base64"
        if not got:
            m = re.search(r"zlib\.decompress\s*\(\s*b?['\"]([A-Za-z0-9+/=]{16,})", cur)
            if m:
                try:
                    got, how = zlib.decompress(base64.b64decode(m.group(1))).decode("utf-8", "replace"), "zlib"
                except Exception:  # noqa: BLE001
                    got = ""
        if not got or got.strip() == cur.strip():
            break
        layers.append({"layer": n, "how": how, "text": got})
        if say:
            say(f"  layer {n}: {how} -> {len(got)} chars")
        cur = got
    return layers


# ------------------------------------------------------------------ behaviour
_CAPS = (
    ("persistence", ("CurrentVersion\\\\Run", "schtasks", "CreateService", "crontab", "/etc/rc.local",
                     "LaunchAgent", "systemd", "Startup\\\\", "RegSetValue")),
    ("execution", ("WinExec", "CreateProcess", "ShellExecute", "WScript.Shell", "powershell -", "cmd.exe /c",
                   "system(", "popen", "os.system", "subprocess")),
    ("credential-access", ("lsass", "Mimikatz", "sekurlsa", "SAM\\\\", "Login Data", "keychain", "Credentials",
                           "LSASS", "vault", "dpapi")),
    ("c2", ("WinHttp", "HttpClient", "InternetOpen", "URLDownloadToFile", "socket", "connect(", "beacon",
            "User-Agent", "POST /", "dns")),
    ("defence-evasion", ("VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
                         "IsDebuggerPresent", "AmsiScanBuffer", "amsi.dll", "SetThreadContext",
                         "NtUnmapViewOfSection", "sleep(", "Sleep(")),
    ("loader", ("LoadLibrary", "GetProcAddress", "LdrLoadDll", "reflective", "ReflectiveLoader",
                "EnumSystemLocales", "NtCreateSection")),
    ("ransomware", ("CryptEncrypt", "CryptGenKey", "AES", "ChaCha", "vssadmin", ".locked", "README.txt",
                    "your files", "bitcoin")),
    ("discovery", ("GetComputerName", "GetUserName", "GetSystemInfo", "net view", "ipconfig", "whoami",
                   "uname", "hostname")),
    ("collection", ("keylog", "GetAsyncKeyState", "SetWindowsHookEx", "clipboard", "screenshot",
                    "BitBlt", "avicap32")),
    ("lateral", ("net use", "PsExec", "WMI", "Win32_Process", "SMB", "admin$")),
)


def capabilities(imports, text, kind=""):
    """What the evidence supports, as behaviours with the exact evidence that named them."""
    blobs = [text or ""]
    for entry in imports or []:
        if isinstance(entry, dict):
            blobs.append(entry.get("dll") or "")
            blobs.extend(entry.get("functions") or [])
    hay = "\n".join(blobs)
    out = []
    for name, needles in _CAPS:
        hit = [n for n in needles if n.lower() in hay.lower()]
        if hit:
            out.append({"behaviour": name, "evidence": hit[:6]})
    if kind == "pe":
        pass
    return out


# ------------------------------------------------------------------ entry disassembly
def disasm_entry(data, entry_rva=None, count=40):
    """The first instructions at the entry point. capstone if installed; otherwise the raw bytes."""
    try:
        import pefile
        import capstone
    except Exception:  # noqa: BLE001
        return {"available": False, "note": "capstone/pefile not installed"}
    try:
        p = pefile.PE(data=data, fast_load=True)
        rva = int(entry_rva if entry_rva is not None else p.OPTIONAL_HEADER.AddressOfEntryPoint)
        off = p.get_offset_from_rva(rva)
        arch = ARCH.get(p.FILE_HEADER.Machine, "x86-64")
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if "64" in arch else capstone.CS_MODE_32)
        code = data[off: off + 16 * count]
        ins = [{"addr": hex(i.address), "mnemonic": i.mnemonic, "op": i.op_str} for i in md.disasm(code, rva)]
        return {"available": True, "arch": arch, "entry_rva": hex(rva), "instructions": ins[:count]}
    except Exception as e:  # noqa: BLE001
        return {"available": False, "note": f"{type(e).__name__}: {e}"}


# ------------------------------------------------------------------ the whole analysis
def analyze(path, out_dir=None, yara_rules=None, disasm=True):
    """Static analysis of one sample. Never executes it; writes a report if out_dir is given."""
    data = read(path)
    info = identify(path, data=data)
    kind = info["kind"]
    detail = {}
    if kind == "pe":
        detail["pe"] = pe(data)
    elif kind == "elf":
        detail["elf"] = elf(data, path)
    elif kind == "macho":
        detail["macho"] = macho(data)
    strs = strings_of(data)
    text = "\n".join(s for _, s in strs)
    detail["strings"] = {"count": len(strs), "samples": [s for _, s in strs[:60]]}
    detail["iocs"] = iocs(text)
    layers = unpack(text)
    if layers:
        # indicators in the DECODED text count too: that is where the C2 usually is
        deep = iocs("\n".join(x["text"] for x in layers))
        for k, v in deep.items():
            for item in v:
                if item not in detail["iocs"][k]:
                    detail["iocs"][k].append(item)
    detail["unpacked"] = [{"layer": x["layer"], "how": x["how"], "chars": len(x["text"]),
                           "head": x["text"][:400]} for x in layers]
    detail["capabilities"] = capabilities((detail.get("pe") or {}).get("imports") or [], text, kind)
    if disasm and kind == "pe":
        detail["entry"] = disasm_entry(data, (detail.get("pe") or {}).get("entry_rva"))
    detail["yara"] = _yara(path, yara_rules)
    res = {"identify": info, "detail": detail, "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if out_dir:
        res["report"] = write_report(res, out_dir)
    return res


def _yara(path, rules):
    if not rules:
        return {"ran": False, "note": "no rules given (--yara PATH)"}
    try:
        import yara
    except Exception:  # noqa: BLE001
        return {"ran": False, "note": "yara module not installed"}
    try:
        compiled = yara.compile(filepath=rules) if os.path.isfile(rules) else yara.compile(source=rules)
        matches = compiled.match(filepath=str(path), timeout=30)
        return {"ran": True, "matches": [m.rule for m in matches]}
    except Exception as e:  # noqa: BLE001
        return {"ran": False, "note": f"{type(e).__name__}: {e}"}


def report_md(res):
    i, d = res["identify"], res["detail"]
    L = [f"# sample: {os.path.basename(i['path'])}", "",
         f"- sha256: `{i['sha256']}`", f"- md5: `{i['md5']}`", f"- size: {i['size']} bytes",
         f"- kind: {i['kind']}", f"- file: {i.get('file') or '(file tool absent)'}",
         f"- analysed: {res['when']} (STATIC ONLY - the sample was never executed)", ""]
    p = d.get("pe") or {}
    if p:
        L += ["## pe", f"- machine: {p.get('machine')}", f"- compiled: {p.get('compile_time')}",
              f"- entry rva: {p.get('entry_rva') if p.get('entry_rva') is None else hex(p['entry_rva'])}",
              f"- imphash: {p.get('imphash')}"]
        if p.get("packed_hints"):
            L += ["- packing: " + "; ".join(p["packed_hints"])]
        if p.get("sections"):
            L += ["", "| section | va | raw | entropy |", "|---|---|---|---|"]
            L += [f"| {s['name']} | {s['va']} | {s['raw']} | {s['entropy']} |" for s in p["sections"]]
        if p.get("imports"):
            L += ["", "## imports"] + [f"- {e['dll']}: " + ", ".join(e["functions"][:12])
                                       for e in p["imports"][:20]]
    e = d.get("elf") or {}
    if e:
        L += ["## elf", f"- {e.get('class')} {e.get('machine')}  entry {e.get('entry')}"]
    if d.get("capabilities"):
        L += ["", "## behaviour"] + [f"- **{c['behaviour']}**: " + ", ".join(c["evidence"])
                                     for c in d["capabilities"]]
    io = d.get("iocs") or {}
    if any(io.values()):
        L += ["", "## indicators (quoted, never contacted)"]
        for k, v in io.items():
            if v:
                L.append(f"- {k}: " + ", ".join(str(x) for x in v[:12]))
    if d.get("unpacked"):
        L += ["", "## decoded layers (nothing was run)"]
        for x in d["unpacked"]:
            L += [f"- layer {x['layer']} ({x['how']}, {x['chars']} chars):",
                  "```", x["head"][:400], "```"]
    ent = d.get("entry") or {}
    if ent.get("instructions"):
        L += ["", f"## entry point ({ent.get('arch')})", "```"]
        L += [f"{x['addr']}: {x['mnemonic']} {x['op']}" for x in ent["instructions"][:30]]
        L += ["```"]
    y = d.get("yara") or {}
    if y.get("ran"):
        L += ["", "## yara", "- matches: " + (", ".join(y.get("matches") or []) or "(none)")]
    elif y.get("note"):
        L += ["", f"## yara", f"- {y['note']}"]
    L += ["", "## next", "- the sample is data: nothing here executes it, imports it or contacts an IOC.",
          "- if it came from a target, the capture it arrived in is the evidence; cite both.",
          ""]
    return "\n".join(L)


def write_report(res, out_dir):
    sub = os.path.join(out_dir, res["identify"]["sha256"][:16])
    os.makedirs(sub, exist_ok=True)
    p = os.path.join(sub, "REPORT.md")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(report_md(res))
    with open(os.path.join(sub, "analysis.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    return p


# ------------------------------------------------------------------ CLI
def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="static reverse engineering and malware triage (never executes)")
    ap.add_argument("cmd", choices=("triage", "unpack", "capabilities"))
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                  ".claude", "state", "re"))
    ap.add_argument("--yara", help="a .yar file or inline rule source")
    ap.add_argument("--no-disasm", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "triage":
            res = analyze(a.path, out_dir=a.out, yara_rules=a.yara, disasm=not a.no_disasm)
            if a.json:
                print(json.dumps(res, indent=2, default=str))
            else:
                print(report_md(res))
                print(f"report: {res['report']}")
            return 0
        text = read(a.path).decode("utf-8", "replace")
        if a.cmd == "unpack":
            ls = unpack(text)
            if not ls:
                print("no decodable layer found")
            for x in ls:
                print(f"--- layer {x['layer']} ({x['how']}) ---")
                print(x["text"][:4000])
            return 0
        caps = capabilities([], text)
        print(json.dumps(caps, indent=2) if a.json else
              "\n".join(f"{c['behaviour']}: {', '.join(c['evidence'])}" for c in caps) or "no behaviour evidence")
        return 0
    except FileNotFoundError as e:
        raise SystemExit(f"no such sample: {e}")


if __name__ == "__main__":
    raise SystemExit(main())
