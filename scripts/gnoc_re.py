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


def _zip_read(z, name, cap=4 * 1024 * 1024):
    """A zip entry, bounded to `cap` uncompressed bytes (a hostile sample can be a zip bomb)."""
    try:
        with z.open(name) as fh:
            return fh.read(cap + 1)[:cap]
    except Exception:  # noqa: BLE001 - a bad entry reads as empty
        return b""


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
    elif data[:4] == b"\xca\xfe\xba\xbe":
        # 0xcafebabe is BOTH a Java class and a Mach-O universal binary. Java's next fields are
        # minor/major and a real major is 45..70; a fat header has a small nfat_arch there instead.
        major = int.from_bytes(data[6:8], "big") if len(data) >= 8 else 0
        kind = "java" if 40 <= major <= 100 else "machofat"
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
    payload, words = m.group(1), m.group(4)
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


# ------------------------------------------------------------------ .NET
def _metadata_streams(data, root):
    """The metadata streams (#~, #Strings, #US, #Blob, #GUID) as {name: (offset, size)}."""
    try:
        ver_len = int.from_bytes(data[root + 12:root + 16], "little")
        pos = root + 16 + max(0, min(ver_len, 256))
        n = int.from_bytes(data[pos + 2:pos + 4], "little")
        pos += 4
        out = {}
        for _ in range(max(0, min(n, 16))):
            off = int.from_bytes(data[pos:pos + 4], "little")
            size = int.from_bytes(data[pos + 4:pos + 8], "little")
            raw = data[pos + 8:pos + 8 + 64].split(b"\x00", 1)[0]
            name = raw.decode("ascii", "replace")
            pos += 8 + ((len(name) + 1 + 3) // 4) * 4
            if name:
                out[name] = (root + off, size)
        return out
    except Exception:  # noqa: BLE001
        return {}


def dotnet(data):
    """A managed (.NET) assembly, decompiled as far as names go: types, methods and user strings.

    This is not a CIL decompiler: it reads the metadata heaps the CLR itself uses, which is where the
    class/method names and the literal strings a dropper is built from actually live.
    """
    out = {"managed": False, "runtime": None, "names": [], "user_strings": [], "note": ""}
    root = data.find(b"BSJB")
    if root < 0:
        return out
    out["managed"] = True
    streams = _metadata_streams(data, root)
    if not streams:
        out["note"] = "BSJB found but the metadata root did not parse"
        return out
    if "#Strings" in streams:
        off, size = streams["#Strings"]
        blob = data[off:off + min(size, 1 << 20)]
        names = []
        for chunk in blob.split(b"\x00"):
            try:
                txt = chunk.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if 2 <= len(txt) <= 120 and all(c.isprintable() for c in txt) and txt not in names:
                names.append(txt)
            if len(names) >= 400:
                break
        out["names"] = names
    if "#US" in streams:
        off, size = streams["#US"]
        blob = data[off:off + min(size, 1 << 20)]
        out["user_strings"] = [t for _, t in strings_of(blob, limit=200) if len(t) >= 4][:60]
    try:
        import pefile
        p = pefile.PE(data=data, fast_load=True)
        for entry in getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
            if dll.lower() == "mscoree.dll":
                out["runtime"] = "clr (.NET)"
    except Exception:  # noqa: BLE001
        pass
    if not out["runtime"]:
        out["runtime"] = "clr (.NET, mscoree not in the import table)"
    return out


# ------------------------------------------------------------------ Java
def java(data, path=None):
    """A .class constant pool, or a .jar's entries: class names, method names, string literals."""
    out = {"kind": "", "major": None, "class_names": [], "methods": [], "strings": [], "entries": []}
    if data[:2] == b"PK":          # a zip magic is TWO bytes: PK\x03\x04, so data[:4] == b"PK" was never true
        import zipfile
        from io import BytesIO
        out["kind"] = "zip"       # only a package with class files (or a jar manifest) is a jar
        try:
            with zipfile.ZipFile(BytesIO(data)) as z:
                out["entries"] = [i.filename for i in z.infolist()][:400]
                if any(e.endswith(".class") or e == "META-INF/MANIFEST.MF" for e in out["entries"]):
                    out["kind"] = "jar"
                classes = [e for e in out["entries"] if e.endswith(".class")]
                out["class_names"] = [c[:-6].replace("/", ".") for c in classes[:120]]
                for name in classes[:6]:
                    try:
                        sub = java(_zip_read(z, name, 4 * 1024 * 1024))
                        out["methods"].extend(sub.get("methods") or [])
                        out["strings"].extend(sub.get("strings") or [])
                    except Exception:  # noqa: BLE001
                        continue
        except zipfile.BadZipFile as e:
            out["note"] = f"bad zip: {e}"
        return out
    if data[:4] != b"\xca\xfe\xba\xbe":
        out["kind"] = "not-java"
        return out
    out["kind"] = "class"
    try:
        minor = int.from_bytes(data[4:6], "big")
        major = int.from_bytes(data[6:8], "big")
        out["major"] = major
        out["minor"] = minor
        count = int.from_bytes(data[8:10], "big")
        pos = 10
        pool = {}
        i = 1
        while i < count and pos + 3 <= len(data):
            tag = data[pos]
            if tag == 1:                      # Utf8
                ln = int.from_bytes(data[pos + 1:pos + 3], "big")
                pool[i] = data[pos + 3:pos + 3 + ln].decode("utf-8", "replace")
                pos += 3 + ln
            elif tag in (3, 4):               # Integer, Float
                pos += 5
            elif tag in (5, 6):               # Long, Double take two slots
                pos += 9
                i += 2
                continue
            elif tag in (7, 8, 16, 19, 20):   # Class, String, MethodType, Module, Package
                pool[i] = ("ref", int.from_bytes(data[pos + 1:pos + 3], "big"), tag)
                pos += 3
            elif tag in (9, 10, 11, 12, 17, 18):
                pos += 5
            elif tag == 15:                   # MethodHandle
                pos += 4
            else:
                break
            i += 1
        names = [v for v in pool.values() if isinstance(v, str)]
        out["strings"] = [n for n in names if len(n) >= 3 and not n.startswith(("(", "["))][:80]
        for v in pool.values():
            if isinstance(v, tuple) and v[2] == 7:
                nm = pool.get(v[1])
                if isinstance(nm, str):
                    out["class_names"].append(nm.replace("/", "."))
        # method_info: at pos, access(2) this(2) super(2) ifaces(2) + ifaces*2, fields, methods
        try:
            pos += 6
            iface = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2 + 2 * iface
            nfields = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
            for _ in range(nfields):
                pos += 6
                nattr = int.from_bytes(data[pos:pos + 2], "big")
                pos += 2
                for _ in range(nattr):
                    ln = int.from_bytes(data[pos + 2:pos + 6], "big")
                    pos += 6 + ln
            nmethods = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
            for _ in range(nmethods):
                name_idx = int.from_bytes(data[pos + 2:pos + 4], "big")
                nm = pool.get(name_idx)
                if isinstance(nm, str):
                    out["methods"].append(nm)
                pos += 6
                nattr = int.from_bytes(data[pos:pos + 2], "big")
                pos += 2
                for _ in range(nattr):
                    ln = int.from_bytes(data[pos + 2:pos + 6], "big")
                    pos += 6 + ln
        except Exception as e:  # noqa: BLE001
            out["note"] = f"member table stopped early: {type(e).__name__}"
    except Exception as e:  # noqa: BLE001
        out["note"] = f"constant pool failed: {type(e).__name__}: {e}"
    return out


# ------------------------------------------------------------------ VBA / OLE
def _ovba_decompress(blob):
    """MS-OVBA compression (the VBA project streams use it). Decompression only, never evaluation."""
    if not blob:
        return b""
    out = bytearray()
    pos = 0
    if blob[pos] == 0x01:                     # signature byte
        pos += 1
    while pos + 2 <= len(blob):
        header = int.from_bytes(blob[pos:pos + 2], "little")
        pos += 2
        size = (header & 0x0FFF) + 3
        compressed = bool(header & 0x8000)
        if not compressed:
            out += blob[pos:pos + size - 3]
            pos += size - 3
            continue
        end = min(len(blob), pos + size - 3)
        while pos < end:
            flag = blob[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flag & (1 << bit):
                    out.append(blob[pos])
                    pos += 1
                    continue
                if pos + 2 > end:
                    pos = end
                    break
                token = int.from_bytes(blob[pos:pos + 2], "little")
                pos += 2
                diff = (token >> 12) & 0x0FFF
                length = (token & 0x0FFF) + 3
                if diff == 0:
                    continue
                start = len(out) - diff
                if start < 0:
                    continue
                for k in range(length):
                    out.append(out[start + k] if start + k < len(out) else 0)
    return bytes(out)


VBA_SUSPICIOUS = ("AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open", "Shell", "WScript",
                  "CreateObject", "WinHttp", "XMLHTTP", "Environ", "Chr(", "ChrW(", "StrReverse",
                  "Base64", "powershell", "cmd.exe", "AppData", "DownloadFile", "GetObject")


def vba(data, open_ole=None):
    """VBA macros out of an OLE container or a macro-enabled Office zip (docm/xlsm/pptm).

    Module streams hold the source in the clear; only the project/dir streams are MS-OVBA compressed,
    so this reads them, decompresses those, and reports the modules with the dangerous calls named.
    """
    out = {"kind": "", "modules": [], "dir_chars": 0, "suspicious": [], "note": ""}
    blob = data
    if data[:2] == b"PK":
        import zipfile
        from io import BytesIO
        out["kind"] = "ooxml"
        try:
            with zipfile.ZipFile(BytesIO(data)) as z:
                names = [n for n in z.namelist() if n.lower().endswith("vbaproject.bin")]
                if not names:
                    out["note"] = "no vbaProject.bin in the package (no macros)"
                    return out
                blob = _zip_read(z, names[0], 8 * 1024 * 1024)
                out["source_entry"] = names[0]
        except zipfile.BadZipFile as e:
            out["note"] = f"bad zip: {e}"
            return out
    elif data[:4] == b"\xd0\xcf\x11\xe0":
        out["kind"] = "ole"
    else:
        return out
    if open_ole is None:
        try:
            import olefile
        except Exception:  # noqa: BLE001
            out["note"] = "olefile not installed"
            return out
        open_ole = olefile.OleFileIO
    try:
        from io import BytesIO
        ole = open_ole(BytesIO(blob))
        try:
            for entry in ole.listdir():
                name = "/".join(entry)
                if not name.startswith("VBA/"):
                    continue
                leaf = entry[-1]
                try:
                    raw = ole.openstream(entry).read()
                except Exception:  # noqa: BLE001
                    continue
                if leaf in ("dir", "_VBA_PROJECT", "PROJECT", "PROJECTwm") or leaf.startswith("__SRP"):
                    if leaf == "dir":
                        plain = _ovba_decompress(raw)
                        out["dir_chars"] = len(plain)
                        for tok in re.findall(rb"[A-Za-z_][A-Za-z0-9_]{2,40}", plain):
                            t = tok.decode("ascii", "replace")
                            if t not in out["suspicious"] and t in VBA_SUSPICIOUS:
                                out["suspicious"].append(t)
                    continue
                text = raw.decode("utf-8", "replace") if b"\x00" not in raw[:64] else raw.decode("latin-1", "replace")
                hits = [t for t in VBA_SUSPICIOUS if t.lower() in text.lower()]
                for h in hits:
                    if h not in out["suspicious"]:
                        out["suspicious"].append(h)
                out["modules"].append({"name": leaf, "chars": len(text), "head": text[:1200],
                                       "suspicious": hits[:8]})
        finally:
            try:
                ole.close()
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        out["note"] = f"OLE read failed: {type(e).__name__}: {e}"
    if not out["modules"] and not out["note"]:
        out["note"] = "no macro modules found"
    return out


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
def analyze(path, out_dir=None, yara_rules=None, disasm=True, dynamic=False):
    """Static analysis of one sample (+ emulation with dynamic=True). Never executes it."""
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
    if kind == "pe":
        dn = dotnet(data)
        if dn.get("managed"):
            detail["dotnet"] = dn
    jv = java(data, path)
    if jv.get("kind") in ("class", "jar"):
        detail["java"] = jv
    if kind in ("zip", "ole"):
        vb = vba(data)
        # only a container that really carries a macro project earns a section: a plain jar or zip
        # used to get an empty "## vba / no vbaProject.bin" block (measured 2026-12-13)
        if vb.get("modules") or vb.get("source_entry") or vb.get("kind") == "ole":
            detail["vba"] = vb
    detail["capabilities"] = capabilities((detail.get("pe") or {}).get("imports") or [], text, kind)

    # ---- deep static layer (gnoc_re_lab): format parsers, carving, code overview, ATT&CK, risk
    lab = None
    try:
        import gnoc_re_lab as lab
    except Exception:  # noqa: BLE001 - the basic report still stands without the deep layer
        lab = None
    if lab is not None:
        try:
            if kind == "pe":
                detail["pe_deep"] = lab.pe_deep(data)
            elif kind == "elf":
                detail["elf_deep"] = lab.elf_deep(data, path)
            elif kind in ("macho", "machofat"):
                detail["macho"] = lab.macho_deep(data)
            if data[:2] == b"PK" or data[:4] == b"\xd0\xcf\x11\xe0" or data[:5].lower() == b"{\\rtf":
                apk_res = lab.apk(data)
                if apk_res.get("available"):
                    detail["apk"] = apk_res
                off_res = lab.office(data)
                if off_res.get("available"):
                    detail["office"] = off_res
            if data[:4] == b"%PDF" or data.find(b"%PDF-", 0, 1024) >= 0:
                pdf_res = lab.pdf_deep(data)
                if pdf_res.get("available"):
                    detail["pdf"] = pdf_res
            if kind in ("text", "script", "data") or (detail.get("office") or {}).get("kind") == "rtf":
                sc = lab.script_deep(data)
                if sc.get("available"):
                    # analyse the DECODED layers too: an encoded cradle is still a cradle
                    if layers:
                        sc2 = lab.script_deep("\n".join(x["text"] for x in layers).encode("utf-8", "replace"))
                        if sc2.get("available"):
                            by_name = {f["name"]: f for f in sc.get("features") or []}
                            for f in sc2.get("features") or []:
                                if f["name"] in by_name:
                                    by_name[f["name"]]["count"] += f["count"]
                                else:
                                    sc.setdefault("features", []).append(f)
                            for u in sc2.get("urls") or []:
                                if u not in sc.setdefault("urls", []):
                                    sc["urls"].append(u)
                            sc["decoded_analysis"] = True
                    detail["script"] = sc
            detail["carve"] = lab.carve(data)
            if disasm and kind in ("pe", "elf"):
                detail["code"] = lab.code_overview(data, kind)
            imports_for_map = ((detail.get("pe") or {}).get("imports")
                               or (detail.get("pe_deep") or {}).get("imports") or [])
            import_names = set()
            for entry in imports_for_map:
                if isinstance(entry, dict):
                    for fn in entry.get("functions") or []:
                        import_names.add(str(fn).lower())
            strong_caps = []
            for cap in detail.get("capabilities") or []:
                ev = [str(x) for x in (cap.get("evidence") or [])]
                if kind in ("text", "script", "data"):
                    strong_caps.append(cap)
                elif len(ev) >= 2 or any(e.lower() in import_names
                                         or e.lower().rstrip("aw") in {n.rstrip("aw") for n in import_names}
                                         for e in ev):
                    strong_caps.append(cap)
            extra = []
            for key in ("pe_deep", "elf_deep", "apk", "office", "pdf"):
                obj = detail.get(key) or {}
                if isinstance(obj, dict):
                    extra.extend(str(x) for x in (obj.get("indicators") or []))
            sc = detail.get("script") or {}
            for f in sc.get("features") or []:
                extra.append(f"{f.get('name')} {f.get('desc')}")
            extra.extend(sc.get("urls") or [])
            extra.extend(str(x.get("text", ""))[:4000] for x in layers)
            detail["attack"] = lab.attack_map(strong_caps, imports_for_map,
                                              text if kind in ("text", "script", "data") else "",
                                              extra, kind=kind)
        except Exception as e:  # noqa: BLE001 - a deep parser must not kill triage
            detail["deep_note"] = f"deep layer stopped: {type(e).__name__}: {e}"

    if disasm and kind == "pe":
        detail["entry"] = disasm_entry(data, (detail.get("pe") or {}).get("entry_rva"))
    if dynamic and kind in ("pe", "elf"):
        import gnoc_re_dyn
        detail["emulation"] = gnoc_re_dyn.emulate(data=data, max_ins=50_000)
    detail["yara"] = _yara(path, yara_rules)
    if lab is not None:
        try:
            detail["risk"] = lab.risk_assess(detail, info, detail.get("attack"), detail.get("yara"))
        except Exception:  # noqa: BLE001
            pass
    res = {"identify": info, "detail": detail, "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if out_dir:
        res["report"] = write_report(res, out_dir)
    return res


def _yara(path, rules):
    """Run the caller's rules, or the builtin curated set when none were given. Matches are leads."""
    source = rules
    builtin = False
    if not rules:
        try:
            import gnoc_re_lab
            source = gnoc_re_lab.default_yara_rules()
            builtin = True
        except Exception:  # noqa: BLE001
            return {"ran": False, "note": "no rules given (--yara PATH)"}
    try:
        import yara
    except Exception:  # noqa: BLE001
        return {"ran": False, "note": "yara module not installed"}
    try:
        if not builtin and os.path.isfile(rules):
            compiled = yara.compile(filepath=rules)
        else:
            compiled = yara.compile(source=source)
        matches = compiled.match(filepath=str(path), timeout=30)
        details = []
        for m in matches[:40]:
            row = {"rule": m.rule, "tags": list(getattr(m, "tags", []) or []), "strings": []}
            try:
                for sm in (getattr(m, "strings", None) or [])[:12]:
                    ident = getattr(sm, "identifier", "")
                    for inst in (getattr(sm, "instances", None) or [])[:6]:
                        off = getattr(inst, "offset", None)
                        if off is not None:
                            row["strings"].append({"id": ident, "offset": hex(off)})
            except Exception:  # noqa: BLE001 - offsets are best effort
                pass
            details.append(row)
        return {"ran": True, "matches": [m.rule for m in matches],
                "details": details, "rules": "builtin" if builtin else "custom"}
    except Exception as e:  # noqa: BLE001
        return {"ran": False, "note": f"{type(e).__name__}: {e}"}


def report_md(res):
    i, d = res["identify"], res["detail"]
    L = [f"# sample: {os.path.basename(i['path'])}", "",
         f"- sha256: `{i['sha256']}`", f"- md5: `{i['md5']}`", f"- size: {i['size']} bytes",
         f"- kind: {i['kind']}", f"- file: {i.get('file') or '(file tool absent)'}",
         f"- analysed: {res['when']} (STATIC ONLY - the sample was never executed)", ""]
    rk = d.get("risk") or {}
    if rk:
        L += [f"- **indicator score: {rk.get('level')} {rk.get('score')}/100** — {rk.get('note')}", ""]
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
    dn = d.get("dotnet") or {}
    if dn.get("managed"):
        L += ["", "## .NET (managed assembly)",
              f"- runtime: {dn.get('runtime')}",
              "- types/members: " + (", ".join(dn.get("names") or [])[:600] or "(no names parsed)")]
        if dn.get("user_strings"):
            L += ["- user strings: " + ", ".join(dn["user_strings"][:20])]
    jv = d.get("java") or {}
    if jv.get("kind") in ("class", "jar"):
        L += ["", f"## java ({jv['kind']})", f"- class major: {jv.get('major')}"]
        if jv.get("class_names"):
            L += ["- classes: " + ", ".join(jv["class_names"][:20])]
        if jv.get("methods"):
            L += ["- methods: " + ", ".join(jv["methods"][:40])]
        if jv.get("strings"):
            L += ["- constants: " + ", ".join(jv["strings"][:30])]
    vb = d.get("vba") or {}
    if vb.get("modules"):
        L += ["", f"## vba macros ({len(vb['modules'])} module(s))"]
        for m in vb["modules"]:
            L += [f"- **{m['name']}** ({m['chars']} chars)" + (": " + ", ".join(m["suspicious"]) if m.get("suspicious") else ""),
                  "```", m["head"][:800], "```"]
        if vb.get("suspicious"):
            L += ["- dangerous calls: " + ", ".join(vb["suspicious"])]
    elif vb.get("note"):
        L += ["", "## vba", f"- {vb['note']}"]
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
    em = d.get("emulation") or {}
    if em.get("ok"):
        L += ["", f"## emulation ({em.get('arch')}, {em.get('insns')} instructions)",
              f"- stop: {em.get('stop')}"]
        for sc in (em.get("syscalls") or [])[:60]:
            L += [f"- syscall {sc['nr']} {sc['name']}(" + ", ".join(sc.get("strings") or sc["args"]) + ")"]
        L += ["- no syscall was issued: unicorn only modelled the CPU."]
    elif em and em.get("note"):
        L += ["", "## emulation", f"- {em['note']}"]
    y = d.get("yara") or {}
    if y.get("ran"):
        L += ["", "## yara" + (f" ({y.get('rules', 'custom')} rules)" if y.get("rules") else ""),
              "- matches: " + (", ".join(y.get("matches") or []) or "(none)")]
        for row in (y.get("details") or [])[:12]:
            offs = ", ".join(f"{s['id']}@{s['offset']}" for s in (row.get("strings") or [])[:6])
            if offs:
                L.append(f"  - {row['rule']}: {offs}")
    elif y.get("note"):
        L += ["", "## yara", f"- {y['note']}"]
    # ---- deep evidence rendered by gnoc_re_lab (PE/ELF/Mach-O/APK/Office/PDF/script/carve/code/attack)
    try:
        import gnoc_re_lab
        L += gnoc_re_lab.sections_md(d)
    except Exception:  # noqa: BLE001 - deep rendering is optional
        if d.get("deep_note"):
            L += ["", "## deep", f"- {d['deep_note']}"]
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
    ap.add_argument("cmd", choices=("triage", "deep", "unpack", "capabilities"))
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                  ".claude", "state", "re"))
    ap.add_argument("--yara", help="a .yar file or inline rule source")
    ap.add_argument("--no-disasm", action="store_true")
    ap.add_argument("--dynamic", action="store_true", help="also EMULATE the entry point (no syscall issued)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "triage":
            res = analyze(a.path, out_dir=a.out, yara_rules=a.yara, disasm=not a.no_disasm,
                          dynamic=a.dynamic)
            if a.json:
                print(json.dumps(res, indent=2, default=str))
            else:
                print(report_md(res))
                print(f"report: {res['report']}")
            return 0
        if a.cmd == "deep":
            res = analyze(a.path, out_dir=a.out, yara_rules=a.yara, disasm=not a.no_disasm,
                          dynamic=a.dynamic)
            if a.json:
                print(json.dumps(res, indent=2, default=str))
            else:
                try:
                    import gnoc_re_lab
                    print(gnoc_re_lab.deep_text(res["detail"], res["identify"]))
                except Exception:  # noqa: BLE001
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
