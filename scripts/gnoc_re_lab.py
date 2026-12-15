#!/usr/bin/env python3
"""gnoc_re_lab.py - deep STATIC reverse engineering and malware triage for gnoc chat.

This is the depth layer behind `/re` and the `malware` tool.  Every parser here reads bytes and
returns evidence; nothing is executed, imported, sourced, or contacted, and no external program is
started.  A sample is DATA.

What it adds over gnoc_re.py's header/strings pass:

  pe_deep()      rich header, section flags + W+X, entry-section sanity, imports/delay imports with
                 API categories, exports/forwarders, TLS callbacks, resources (version info, manifest,
                 embedded PE), debug/PDB, load config (CFG/SafeSEH/cookie), CLR header, Authenticode
                 certificate table, overlay, known-packer signatures and a packing heuristic
  elf_deep()     segments/sections + entropy, dynamic tags (NEEDED/RPATH/RUNPATH), imports/exports,
                 hardening (PIE/NX/RELRO/canary/FORTIFY), build-id, Go/Rust markers, W+X segments
  macho_deep()   fat slices, segments/sections, dylibs, LC_MAIN entry, UUID, code signature,
                 encryption info, symbol table (ObjC classes, suspicious imports)
  apk()          binary AndroidManifest parser (permissions, exported components, intent filters,
                 debuggable/allowBackup/cleartext, SDKs), DEX string/class extraction, native libs,
                 assets, signing blobs and zip anomalies
  office()       OOXML external relationships, attached templates, DDE/field codes, embedded
                 objects, data connections; OLE streams (Equation.3, Ole10Native, embedded PE);
                 RTF object/hex extraction
  pdf_deep()     object/stream census, Flate/ASCIIHex decoding, JavaScript, /OpenAction, /AA,
                 /Launch, /EmbeddedFile, /URI, /XFA, encryption and embedded payloads
  script_deep()  language guess and obfuscation/behaviour feature map with evidence counts
  carve()        embedded PE/ZIP/ELF/PDF/gzip/zlib, base64 literals, single-byte XOR key recovery
  attack_map()   observed evidence mapped to MITRE ATT&CK techniques (indicator-based, not a verdict)
  risk_assess()  deterministic 0-100 indicator score with reasons (a lead, never a verdict)
  default_yara() curated builtin rules run when the caller gives none
  code_overview() bounded recursive disassembly: blocks, calls, imported-API calls, string references
                  and anti-analysis instructions (capstone)
  render helpers for report_md() and the /re terminal summary

All public entry points swallow malformed-input errors and say what happened in a "note" instead of
raising into a chat turn.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import math
import os
import re
import struct
import time
import zipfile
import zlib
from collections import Counter

MAX_BYTES = 64 * 1024 * 1024
MAX_STR = 4000
MAX_TEXT = 4 * 1024 * 1024


# ------------------------------------------------------------------ small helpers
def _sha256(data, n=64):
    return hashlib.sha256(data or b"").hexdigest()[:n]


def _md5(data, n=32):
    return hashlib.md5(data or b"").hexdigest()[:n]


def entropy(data):
    """Shannon entropy, bits per byte (0..8)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = float(len(data))
    val = -sum((c / total) * math.log2(c / total) for c in counts if c)
    return val if val else 0.0


def _clip(text, n=240):
    text = str(text or "")
    return text if len(text) <= n else text[:n - 1] + "…"


def _printable_ratio(data):
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(data)


def _ascii_runs(data, min_len=4, limit=200):
    """Printable ASCII runs straight out of a bytes blob (no execution)."""
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data or b""):
        out.append((m.start(), m.group(0).decode("ascii", "replace")))
        if len(out) >= limit:
            break
    return out


def _u16(data, off, endian="<"):
    if off < 0 or off + 2 > len(data):
        return 0
    return struct.unpack_from(endian + "H", data, off)[0]


def _u32(data, off, endian="<"):
    if off < 0 or off + 4 > len(data):
        return 0
    return struct.unpack_from(endian + "I", data, off)[0]


def _u64(data, off, endian="<"):
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from(endian + "Q", data, off)[0]


# ------------------------------------------------------------------ API behaviour vocabulary
_API_CATS = {
    "injection": (
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "SetThreadContext",
        "NtMapViewOfSection", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtWriteVirtualMemory",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "OpenProcess", "NtOpenProcess",
        "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
    ),
    "process-exec": (
        "CreateProcess", "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecute",
        "ShellExecuteA", "ShellExecuteW", "system", "popen", "execve", "execl", "execvp",
        "CreateThread", "NtCreateUserProcess",
    ),
    "persistence": (
        "RegSetValue", "RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
        "schtasks", "Startup", "LaunchAgent", "crontab", "systemd",
    ),
    "registry": (
        "RegOpenKey", "RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValue", "RegQueryValueExA",
        "RegQueryValueExW", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
    ),
    "network": (
        "InternetOpen", "InternetOpenUrl", "InternetConnect", "HttpSendRequest", "HttpSendRequestA",
        "HttpSendRequestW", "URLDownloadToFile", "URLDownloadToFileA", "URLDownloadToFileW",
        "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "WinHttpReceiveResponse",
        "WSASocket", "WSAStartup", "socket", "connect", "sendto", "recvfrom", "getaddrinfo",
        "gethostbyname", "inet_addr", "curl_easy_init", "SSL_connect",
    ),
    "credential": (
        "lsass", "Mimikatz", "sekurlsa", "CryptUnprotectData", "OpenProcessToken", "DuplicateToken",
        "AdjustTokenPrivileges", "LsaEnumerateLogonSessions", "SamQueryInformationUser",
    ),
    "crypto": (
        "CryptAcquireContext", "CryptGenKey", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt",
        "BCryptDecrypt", "BCryptGenerateSymmetricKey", "EVP_EncryptInit", "EVP_DecryptInit",
    ),
    "anti-analysis": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugString", "GetTickCount", "QueryPerformanceCounter", "GetForegroundWindow",
        "FindWindow", "FindWindowA", "FindWindowW", "CreateToolhelp32Snapshot", "Process32First",
        "Process32Next", "GetModuleHandle", "LoadLibrary", "LdrLoadDll",
    ),
    "evasion": (
        "VirtualProtect", "SetThreadContext", "NtUnmapViewOfSection", "RtlMoveMemory", "AmsiScanBuffer",
        "EtwEventWrite", "NtSetInformationThread", "ZwSetInformationThread", "Sleep",
        "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
    ),
    "collection": (
        "GetAsyncKeyState", "SetWindowsHookEx", "BitBlt", "GetClipboardData", "OpenClipboard",
        "GetDC", "CopyFromScreen",
    ),
    "discovery": (
        "GetComputerName", "GetUserName", "GetSystemInfo", "GetVersionEx", "GetDriveType",
        "GetLogicalDrives", "EnumWindows", "CreateToolhelp32Snapshot", "GetAdaptersInfo",
    ),
    "service": (
        "OpenSCManager", "CreateService", "StartService", "ChangeServiceConfig", "CreateServiceA",
        "CreateServiceW", "ControlService",
    ),
    "dynamic-load": (
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress",
        "LdrLoadDll", "dlopen", "dlsym",
    ),
    "file": (
        "CreateFile", "CreateFileA", "CreateFileW", "WriteFile", "DeleteFile", "MoveFile",
        "CopyFile", "SetFileAttributes", "unlink", "rename", "chmod", "chown",
    ),
}


_API_CACHE = {}


def _api_cat_set(cat):
    if cat not in _API_CACHE:
        _API_CACHE[cat] = frozenset(x.lower() for x in _API_CATS[cat])
    return _API_CACHE[cat]


def categorize_api(name):
    """Return the behaviour categories an API name belongs to (A/W suffix tolerant)."""
    if not name:
        return []
    base = str(name).split("!")[-1].strip()
    lower = base.lower()
    candidates = {lower}
    if lower.endswith(("a", "w")) and len(lower) > 4:
        candidates.add(lower[:-1])
    out = []
    for cat in _API_CATS:
        if candidates & _api_cat_set(cat):
            out.append(cat)
    return out


_LINUX_SUSPICIOUS = (
    "system", "execve", "execl", "execlp", "execvp", "execv", "popen", "fork", "vfork", "ptrace",
    "dlopen", "dlsym", "mprotect", "mmap", "socket", "connect", "bind", "listen", "accept",
    "accept4", "sendto", "recvfrom", "chmod", "chown", "unlink", "rename", "kill", "setuid",
    "setgid", "seteuid", "prctl", "syscall", "inet_addr", "gethostbyname", "getaddrinfo",
    "unlinkat", "fchmodat", "memfd_create", "process_vm_writev", "ptrace",
)


# ------------------------------------------------------------------ PE deep
_PE_SECTION_FLAGS = (
    (0x00000020, "CODE"), (0x00000040, "INITIALIZED_DATA"), (0x00000080, "UNINITIALIZED_DATA"),
    (0x02000000, "DISCARDABLE"), (0x04000000, "NOT_CACHED"), (0x08000000, "NOT_PAGED"),
    (0x10000000, "SHARED"), (0x20000000, "EXECUTE"), (0x40000000, "READ"), (0x80000000, "WRITE"),
)
_PE_DLL_FLAGS = (
    (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"), (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"), (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"), (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"), (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
)
_RT_TYPES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR",
    8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR",
    14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR",
    22: "ANIICON", 23: "HTML", 24: "MANIFEST",
}
_PACKER_SECTION_NAMES = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX", "upx!": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite", ".mpress1": "MPRESS",
    ".mpress2": "MPRESS", ".themida": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".enigma1": "Enigma", ".enigma2": "Enigma", "fsg!": "FSG", ".nsp0": "NsPack", "pec2": "PECompact",
    ".y0da": "Yoda", ".perplex": "Perplex",
}
_PACKER_MAGIC = (b"UPX!", b"ASPack", b"MPRESS", b"Themida", b"VMProtect", b"PECompact", b"FSG!",
                 b"Petite", b"MEW", b"Enigma protector", b"WinLicense")


def _section_entropy(data, ptr, size, cap=4 * 1024 * 1024):
    if not size or ptr < 0 or ptr >= len(data):
        return 0.0
    return round(entropy(data[ptr:ptr + min(size, cap)]), 3)


def _pe_rich(data, e_lfanew):
    out = {"present": False, "entries": [], "count": 0}
    try:
        if e_lfanew <= 0x80 or e_lfanew > len(data):
            return out
        rich = data.find(b"Rich", 0x80, min(e_lfanew, len(data)))
        if rich < 0 or rich + 8 > len(data):
            return out
        key = int.from_bytes(data[rich + 4:rich + 8], "little")
        dans = (0x536E6144 ^ key).to_bytes(4, "little")
        start = data.rfind(dans, 0x80, rich)
        if start < 0:
            return out
        out["present"] = True
        out["key"] = hex(key)
        entries = []
        pos = start + 16
        while pos + 8 <= rich:
            prod = int.from_bytes(data[pos:pos + 4], "little") ^ key
            cnt = int.from_bytes(data[pos + 4:pos + 8], "little") ^ key
            if prod or cnt:
                entries.append({"product_id": prod >> 16, "build_id": prod & 0xFFFF,
                                "count": cnt & 0xFFFF})
            pos += 8
            if len(entries) >= 64:
                break
        out["entries"] = entries
        out["count"] = sum(e["count"] for e in entries) if entries else 0
        out["dans_offset"] = start
    except Exception:
        pass
    return out


def _pe_version_strings(blob):
    out = {}
    try:
        txt = blob.decode("utf-16-le", "ignore")
        for key in ("CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright",
                    "OriginalFilename", "ProductName", "ProductVersion"):
            m = re.search(re.escape(key) + r"[\x00\s]{0,32}([^\x00]{1,160})", txt)
            if m:
                val = m.group(1).strip()
                if val and val != key:
                    out[key] = _clip(val, 120)
    except Exception:
        pass
    return out


def _pe_manifest(blob):
    out = {}
    try:
        txt = blob.decode("utf-8", "ignore")
        m = re.search(r"requestedExecutionLevel[^>]*level\s*=\s*[\"']([^\"']+)[\"']", txt, re.I)
        if m:
            out["requested_execution_level"] = m.group(1)
        if re.search(r"uiAccess\s*=\s*[\"']true[\"']", txt, re.I):
            out["ui_access"] = True
        if re.search(r"<autoElevate>\s*true\s*</autoElevate>", txt, re.I):
            out["auto_elevate"] = True
        if re.search(r"<dll\s", txt, re.I):
            out["dll_dependency"] = True
        if len(txt) > 0:
            out["chars"] = len(txt)
    except Exception:
        pass
    return out


def _pe_resources(p, data):
    """Walk the resource tree; return (leaves, summary). Bounded, read-only."""
    leaves = []
    summary = {"count": 0, "types": {}, "has_embedded_pe": False, "version": {}, "manifest": {},
               "embedded": []}
    try:
        entries = getattr(p, "DIRECTORY_ENTRY_RESOURCE", None)
        if not entries:
            return leaves, summary
        root = entries.entries
    except Exception:
        return leaves, summary

    def node_name(e):
        try:
            if getattr(e, "name", None) is not None and getattr(e.name, "string", None):
                s = e.name.string
                return s.decode("utf-8", "replace") if isinstance(s, (bytes, bytearray)) else str(s)
            return str(getattr(e, "id", ""))
        except Exception:
            return "?"

    def walk(items, path, depth):
        if depth > 4 or len(leaves) >= 250:
            return
        for e in items[:200]:
            if len(leaves) >= 250:
                return
            nm = node_name(e)
            npath = path + [nm]
            try:
                if hasattr(e, "directory") and e.directory is not None:
                    walk(e.directory.entries, npath, depth + 1)
                    continue
                if not hasattr(e, "data") or e.data is None:
                    continue
                st = e.data.struct
                rva, size = int(st.OffsetToData), int(st.Size)
                blob = p.get_data(rva, min(size, 2 * 1024 * 1024)) or b""
                top = npath[0]
                try:
                    rtype = _RT_TYPES.get(int(top), top)
                except (TypeError, ValueError):
                    rtype = top
                leaf = {"type": rtype, "name": "/".join(npath[1:]) if len(npath) > 1 else nm,
                        "size": size, "entropy": round(entropy(blob), 2), "sha256": _sha256(blob, 16),
                        "magic": ""}
                if blob[:2] == b"MZ":
                    leaf["magic"] = "pe"
                    if len(blob) > 0x40:
                        ef = int.from_bytes(blob[0x3c:0x40], "little")
                        if 0 < ef < len(blob) - 4 and blob[ef:ef + 4] == b"PE\x00\x00":
                            summary["has_embedded_pe"] = True
                            summary["embedded"].append({"type": rtype, "name": leaf["name"],
                                                        "size": size, "sha256": _sha256(blob, 16)})
                elif blob[:4] == b"PK\x03\x04":
                    leaf["magic"] = "zip"
                elif blob[:4] == b"%PDF":
                    leaf["magic"] = "pdf"
                elif blob[:4] == b"\xd0\xcf\x11\xe0":
                    leaf["magic"] = "ole"
                if rtype in ("VERSION", "16") and blob:
                    v = _pe_version_strings(blob)
                    leaf["version"] = v
                    if v:
                        summary["version"].update(v)
                if rtype in ("MANIFEST", "24") and blob:
                    mf = _pe_manifest(blob)
                    leaf["manifest"] = mf
                    if mf:
                        summary["manifest"].update(mf)
                summary["types"][rtype] = summary["types"].get(rtype, 0) + 1
                leaves.append(leaf)
            except Exception:
                continue

    try:
        walk(root, [], 0)
    except Exception:
        pass
    summary["count"] = len(leaves)
    return leaves, summary


def _pe_load_config(p):
    out = {}
    try:
        lc = getattr(p, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
        if not lc or not getattr(lc, "struct", None):
            return out
        st = lc.struct
        for key in ("SecurityCookie", "SEHandlerTable", "SEHandlerCount", "GuardCFCheckFunctionPointer",
                    "GuardCFDispatchFunctionPointer", "GuardCFFunctionTable", "GuardCFFunctionCount",
                    "GuardFlags", "GuardAddressTakenIatEntryTable", "GuardAddressTakenIatEntryCount"):
            val = getattr(st, key, None)
            if val is not None:
                if isinstance(val, int) and key not in ("SEHandlerCount", "GuardCFFunctionCount",
                                                         "GuardAddressTakenIatEntryCount"):
                    out[key] = hex(val) if val else "0x0"
                else:
                    out[key] = val
        flags = getattr(st, "GuardFlags", 0) or 0
        names = []
        for bit, name in ((0x1, "CF_INSTRUMENTED"), (0x2, "CFW_INSTRUMENTED"),
                          (0x4, "CF_FUNCTION_TABLE_PRESENT"), (0x8, "SECURITY_COOKIE_UNUSED"),
                          (0x10, "PROTECT_DELAYLOAD_IAT"), (0x40, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
                          (0x100, "CF_LONGJUMP_TABLE_PRESENT"), (0x400, "RF_INSTRUMENTED"),
                          (0x800, "RF_ENABLE_FLAGS_CHECKS")):
            if flags & bit:
                names.append(name)
        if names:
            out["GuardFlags_names"] = names
    except Exception:
        pass
    return out


def _pe_clr(p, data):
    out = {"managed": False, "flags": [], "runtime": "", "entry_token": None}
    try:
        blob = b""
        try:
            dd = p.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if dd.VirtualAddress and dd.Size:
                blob = p.get_data(dd.VirtualAddress, min(dd.Size, 2 * 1024 * 1024)) or b""
        except Exception:
            blob = b""
        if len(blob) < 24:
            return out
        out["managed"] = True
        out["major"] = int.from_bytes(blob[4:6], "little")
        out["minor"] = int.from_bytes(blob[6:8], "little")
        out["metadata_rva"] = hex(int.from_bytes(blob[8:12], "little"))
        out["metadata_size"] = int.from_bytes(blob[12:16], "little")
        flags = int.from_bytes(blob[16:20], "little")
        out["entry_token"] = hex(int.from_bytes(blob[20:24], "little"))
        fnames = []
        for bit, name in ((0x1, "ILONLY"), (0x2, "32BITREQUIRED"), (0x4, "ILLIBRARY"),
                          (0x8, "STRONGNAMESIGNED"), (0x10, "NATIVE_ENTRYPOINT"),
                          (0x10000, "TRACKDEBUGDATA"), (0x20000, "32BITPREFERRED")):
            if flags & bit:
                fnames.append(name)
        out["flags"] = fnames
        bsjb = data.find(b"BSJB")
        if bsjb >= 0 and bsjb + 16 <= len(data):
            ln = min(int.from_bytes(data[bsjb + 12:bsjb + 16], "little"), 256)
            out["runtime"] = data[bsjb + 16:bsjb + 16 + ln].split(b"\x00")[0].decode("utf-8", "replace")
    except Exception:
        pass
    return out


def _pe_certificates(p, data):
    out = {"present": False, "entries": []}
    try:
        entries = getattr(p, "DIRECTORY_ENTRY_SECURITY", None)
        if entries:
            for ent in entries[:8]:
                st = getattr(ent, "struct", ent)
                off = int(getattr(st, "Offset", getattr(st, "FileOffset", 0)) or 0)
                size = int(getattr(st, "Size", 0) or 0)
                blob = data[off:off + min(size, 4 * 1024 * 1024)] if off >= 0 else b""
                out["present"] = True
                out["entries"].append({"offset": off, "size": size, "sha256": _sha256(blob, 32),
                                       "strings": [s for _, s in _ascii_runs(blob, 6, 12)]})
        if not out["present"]:
            try:
                dd = p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
                if dd.VirtualAddress and dd.Size:
                    out["present"] = True
                    out["entries"].append({"offset": int(dd.VirtualAddress), "size": int(dd.Size),
                                           "sha256": _sha256(data[int(dd.VirtualAddress):
                                                                  int(dd.VirtualAddress) + int(dd.Size)], 32),
                                           "strings": []})
            except Exception:
                pass
    except Exception:
        pass
    return out


def pe_deep(data):
    """Deep PE analysis. Returns a structured dict; never raises into the caller."""
    out = {"available": False, "note": "", "indicators": [], "packed_hints": [], "sections": [],
           "imports": [], "delay_imports": [], "exports": [], "resources": [],
           "resources_summary": {}, "rich_header": {"present": False}, "tls": {},
           "debug": [], "load_config": {}, "clr": {"managed": False}, "certificates": {"present": False},
           "overlay": None, "api_categories": {}}
    try:
        import pefile
    except Exception as e:  # noqa: BLE001
        out["note"] = f"pefile not installed ({type(e).__name__})"
        return out
    try:
        p = pefile.PE(data=data, fast_load=False)
    except Exception as e:  # noqa: BLE001
        out["note"] = f"not a parseable PE ({type(e).__name__}: {_clip(e, 120)})"
        return out
    try:
        out["available"] = True
        machine = int(getattr(p.FILE_HEADER, "Machine", 0) or 0)
        out["machine"] = "x86-64" if machine == 0x8664 else ("x86" if machine == 0x14c else
                                                              ("arm64" if machine == 0xaa64 else hex(machine)))
        out["machine_hex"] = hex(machine)
        out["is_64bit"] = machine in (0x8664, 0xaa64)
        out["is_dll"] = bool(getattr(p.FILE_HEADER, "Characteristics", 0) & 0x2000)
        ts = int(getattr(p.FILE_HEADER, "TimeDateStamp", 0) or 0)
        out["timestamp"] = ts
        out["timestamp_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if 0 < ts < 2 ** 32 else None
        now = time.time()
        if ts == 0:
            out["indicators"].append("compile timestamp is zero (reproducible or stripped build)")
        elif ts > now + 86400 * 400 or ts < 315532800:     # before 1980 or far future
            out["indicators"].append(f"compile timestamp is implausible: {out['timestamp_iso']}")
        out["le_lfanew"] = int(getattr(p.DOS_HEADER, "e_lfanew", 0) or 0)
        out["entry_rva"] = int(getattr(p.OPTIONAL_HEADER, "AddressOfEntryPoint", 0) or 0)
        out["image_base"] = int(getattr(p.OPTIONAL_HEADER, "ImageBase", 0) or 0)
        out["size_of_image"] = int(getattr(p.OPTIONAL_HEADER, "SizeOfImage", 0) or 0)
        out["subsystem"] = int(getattr(p.OPTIONAL_HEADER, "Subsystem", 0) or 0)
        dllc = int(getattr(p.OPTIONAL_HEADER, "DllCharacteristics", 0) or 0)
        out["dll_characteristics"] = [name for bit, name in _PE_DLL_FLAGS if dllc & bit]
        stored = int(getattr(p.OPTIONAL_HEADER, "CheckSum", 0) or 0)
        try:
            computed = p.generate_checksum()
        except Exception:
            computed = 0
        out["checksum"] = {"stored": hex(stored), "computed": hex(computed),
                           "match": (stored == computed) if stored else None}
        if stored and computed and stored != computed:
            out["indicators"].append("PE checksum does not match the file (patched or packed)")

        # ---- sections
        secs = []
        for s in getattr(p, "sections", []) or []:
            raw_size = int(s.SizeOfRawData or 0)
            ptr = int(s.PointerToRawData or 0)
            va = int(s.VirtualAddress or 0)
            vsize = int(s.Misc_VirtualSize or 0)
            flags = [name for bit, name in _PE_SECTION_FLAGS if int(s.Characteristics) & bit]
            wx = ("EXECUTE" in flags and "WRITE" in flags)
            sec = {"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"), "va": hex(va),
                   "vsize": vsize, "raw_size": raw_size, "raw_ptr": hex(ptr), "flags": flags,
                   "entropy": _section_entropy(data, ptr, raw_size), "wx": wx}
            secs.append(sec)
            if wx:
                out["indicators"].append(f"section {sec['name']} is writable AND executable")
            if sec["entropy"] >= 7.2:
                out["packed_hints"].append(f"section {sec['name']} entropy {sec['entropy']} (packed/crypted)")
            if 0 < vsize < raw_size * 0.5 and raw_size > 4096:
                out["indicators"].append(f"section {sec['name']} raw data far exceeds virtual size")
        out["sections"] = secs
        total_imports = 0
        # entry point sanity: inside an executable section?
        if out["entry_rva"]:
            inside = any(int(s["va"], 16) <= out["entry_rva"] < int(s["va"], 16) + max(s["vsize"], s["raw_size"])
                         for s in secs)
            exec_inside = any(int(s["va"], 16) <= out["entry_rva"] < int(s["va"], 16) + max(s["vsize"], s["raw_size"])
                              and "EXECUTE" in s["flags"] for s in secs)
            if not inside:
                out["indicators"].append("entry point RVA is outside every section (packed/obfuscated)")
            elif not exec_inside:
                out["indicators"].append("entry point RVA is not in an executable section")
        for s in secs:
            hit = _PACKER_SECTION_NAMES.get(s["name"].lower())
            if hit:
                out["packed_hints"].append(f"section name {s['name']} belongs to {hit}")
        scan = data[:min(len(data), 2 * 1024 * 1024)]
        for magic in _PACKER_MAGIC:
            if magic in scan:
                out["packed_hints"].append(f"packer signature bytes present: {magic.decode('ascii', 'replace')}")

        # ---- rich header
        out["rich_header"] = _pe_rich(data, out["le_lfanew"])

        # ---- imports
        api_cats = {}

        def note_api(name):
            for c in categorize_api(name):
                api_cats.setdefault(c, [])
                if name not in api_cats[c] and len(api_cats[c]) < 24:
                    api_cats[c].append(name)

        for entry in getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []:
            try:
                dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
                fns = []
                for imp in entry.imports or []:
                    if imp.name:
                        fn = imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name)
                    else:
                        fn = f"ord_{imp.ordinal}"
                    fns.append(fn)
                    note_api(fn)
                total_imports += len(fns)
                out["imports"].append({"dll": dll, "functions": fns[:200], "count": len(fns)})
            except Exception:
                continue
        try:
            out["imphash"] = p.get_imphash()
        except Exception:
            out["imphash"] = None
        for entry in getattr(p, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
            try:
                dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
                fns = [(imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name or f"ord_{imp.ordinal}"))
                       for imp in (entry.imports or [])]
                out["delay_imports"].append({"dll": dll, "functions": fns[:100]})
                for fn in fns:
                    note_api(fn)
            except Exception:
                continue
        out["api_categories"] = api_cats
        if total_imports < 6 and len(data) > 4096:
            out["packed_hints"].append(f"only {total_imports} imported function(s)")

        # ---- exports
        for sym in (getattr(getattr(p, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or [])[:150]:
            try:
                out["exports"].append({"name": (sym.name.decode("ascii", "replace") if isinstance(sym.name, bytes) else (sym.name or "")),
                                       "ordinal": sym.ordinal, "rva": hex(int(sym.address or 0)),
                                       "forwarder": (sym.forwarder.decode("ascii", "replace") if isinstance(getattr(sym, "forwarder", None), bytes) else getattr(sym, "forwarder", None))})
            except Exception:
                continue

        # ---- TLS callbacks
        try:
            tls = getattr(p, "DIRECTORY_ENTRY_TLS", None)
            if tls and getattr(tls, "struct", None):
                ib = out["image_base"]
                callbacks = []
                va = int(getattr(tls.struct, "AddressOfCallBacks", 0) or 0)
                if va >= ib:
                    rva = va - ib
                    cb = p.get_data(rva, 8 * 24) or b""
                    step = 8 if out["is_64bit"] else 4
                    for i in range(0, min(len(cb), 8 * 24), step):
                        val = int.from_bytes(cb[i:i + step], "little")
                        if not val:
                            break
                        callbacks.append(hex(val - ib if val >= ib else val))
                        if len(callbacks) >= 16:
                            break
                out["tls"] = {"callback_count": len(callbacks), "callbacks": callbacks,
                              "start": hex(int(getattr(tls.struct, "StartAddressOfRawData", 0) or 0))}
                if callbacks:
                    out["indicators"].append(f"TLS callbacks present ({len(callbacks)}): anti-debug or unpacking")
        except Exception:
            pass

        # ---- resources
        res, res_summary = _pe_resources(p, data)
        out["resources"] = res
        out["resources_summary"] = res_summary
        if res_summary.get("has_embedded_pe"):
            out["indicators"].append("an embedded PE is stored in a resource (dropper/loader)")
        if res_summary.get("version"):
            out["version_info"] = res_summary["version"]
        if res_summary.get("manifest"):
            out["manifest"] = res_summary["manifest"]
            if res_summary["manifest"].get("ui_access"):
                out["indicators"].append("manifest requests uiAccess=true (UIAccess privilege)")
            if res_summary["manifest"].get("auto_elevate"):
                out["indicators"].append("manifest requests autoElevate (auto UAC elevation)")
            lvl = res_summary["manifest"].get("requested_execution_level")
            if lvl and lvl.lower() == "requireadministrator":
                out["indicators"].append("manifest requests requireAdministrator")

        # ---- debug directory / PDB
        for ent in (getattr(p, "DIRECTORY_ENTRY_DEBUG", []) or [])[:12]:
            try:
                st = ent.struct
                typ = int(getattr(st, "Type", 0) or 0)
                ptr = int(getattr(st, "PointerToRawData", 0) or 0)
                size = int(getattr(st, "SizeOfData", 0) or 0)
                blob = data[ptr:ptr + min(size, 1024 * 1024)] if ptr and size else b""
                rec = {"type": typ, "size": size, "data_sha256": _sha256(blob, 16)}
                if typ == 2 and blob[:4] == b"RSDS":
                    rec["signature"] = "RSDS"
                    rec["guid"] = blob[4:20].hex()
                    rec["age"] = int.from_bytes(blob[20:24], "little")
                    rec["pdb"] = blob[24:].split(b"\x00")[0].decode("utf-8", "replace")
                elif typ == 2 and blob[:4] == b"NB10":
                    rec["signature"] = "NB10"
                    rec["pdb"] = blob[16:].split(b"\x00")[0].decode("utf-8", "replace")
                out["debug"].append(rec)
                if rec.get("pdb"):
                    out["pdb"] = rec["pdb"]
            except Exception:
                continue

        # ---- CLR / .NET
        out["clr"] = _pe_clr(p, data)
        out["load_config"] = _pe_load_config(p)
        out["certificates"] = _pe_certificates(p, data)
        out["authenticode"] = bool(out["certificates"].get("present"))

        # ---- overlay
        try:
            last_end = max([int(s.PointerToRawData or 0) + int(s.SizeOfRawData or 0)
                            for s in getattr(p, "sections", []) or []] or [0])
            cert_off = 0
            cert_size = 0
            for ent in (out["certificates"].get("entries") or []):
                cert_off, cert_size = int(ent.get("offset") or 0), int(ent.get("size") or 0)
            payload_end = len(data)
            if cert_off and cert_off <= len(data) <= cert_off + cert_size + 16:
                payload_end = min(payload_end, cert_off)
            if last_end and payload_end > last_end:
                ov = data[last_end:payload_end]
                item = {"offset": last_end, "size": len(ov), "entropy": round(entropy(ov[:4 * 1024 * 1024]), 2),
                        "sha256": _sha256(ov, 32), "magic": ""}
                if ov[:2] == b"MZ":
                    item["magic"] = "pe"
                elif ov[:4] == b"PK\x03\x04":
                    item["magic"] = "zip"
                elif ov[:4] == b"%PDF":
                    item["magic"] = "pdf"
                elif ov[:4] == b"\x7fELF":
                    item["magic"] = "elf"
                elif ov[:2] in (b"\x1f\x8b",) or ov[:1] == b"\x78":
                    item["magic"] = "compressed"
                out["overlay"] = item
                if item["magic"] in ("pe", "zip", "elf"):
                    out["indicators"].append(f"overlay after last section carries an embedded {item['magic']} ({len(ov)} bytes)")
                else:
                    out["indicators"].append(f"overlay after last section: {len(ov)} bytes, entropy {item['entropy']}")
        except Exception:
            pass

        # ---- packing heuristic
        high = [s for s in secs if s["entropy"] >= 7.2]
        if len(high) >= 2:
            out["packed_hints"].append(f"{len(high)} sections at entropy >= 7.2")
        if any(s["wx"] for s in secs):
            out["packed_hints"].append("writable+executable section")
        out["packed"] = bool(out["packed_hints"])
        if out["packed_hints"] and not out["indicators"]:
            out["indicators"].append("packing heuristic: " + out["packed_hints"][0])
        elif out["packed_hints"]:
            out["indicators"].append("packing heuristic: " + out["packed_hints"][0])
        # de-duplicate indicators preserving order
        out["indicators"] = list(dict.fromkeys(out["indicators"]))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"deep PE parse stopped: {type(e).__name__}: {_clip(e, 140)}"
    return out


# ------------------------------------------------------------------ ELF deep
_ELF_MACHINE = {
    "EM_X86_64": "x86-64", "EM_386": "x86", "EM_AARCH64": "arm64", "EM_ARM": "arm",
    "EM_MIPS": "mips", "EM_RISCV": "riscv", "EM_PPC": "ppc", "EM_PPC64": "ppc64",
}
_ELF_TYPE = {"ET_NONE": "none", "ET_REL": "object", "ET_EXEC": "executable", "ET_DYN": "shared/pie",
             "ET_CORE": "core"}


def _elf_notes(blob, little=True):
    out = {}
    end = "<" if little else ">"
    pos = 0
    while pos + 12 <= len(blob):
        namesz, descsz, ntype = struct.unpack_from(end + "III", blob, pos)
        pos += 12
        name = blob[pos:pos + namesz]
        pos += (namesz + 3) & ~3
        desc = blob[pos:pos + descsz]
        pos += (descsz + 3) & ~3
        if namesz > 1024 or descsz > 65536:
            break
        if name.startswith(b"GNU") and ntype == 3:
            out["build_id"] = desc.hex()
        elif name.startswith(b"GNU") and ntype == 1:
            out["abi_tag"] = desc.hex()
    return out


def elf_deep(data, path=None):
    """Deep ELF analysis with pyelftools (pure fallback if absent)."""
    out = {"available": False, "note": "", "segments": [], "sections": [], "needed": [],
           "symbols": {"imported": [], "exported": []}, "hardening": {}, "indicators": [],
           "packed_hints": []}
    try:
        from elftools.elf.elffile import ELFFile
    except Exception as e:  # noqa: BLE001
        out["note"] = f"pyelftools not installed ({type(e).__name__})"
        return out
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"not a parseable ELF ({type(e).__name__})"
        return out
    try:
        out["available"] = True
        out["class"] = "elf64" if elf.elfclass == 64 else "elf32"
        out["little_endian"] = bool(elf.little_endian)
        out["machine"] = _ELF_MACHINE.get(elf.header.get("e_machine"), str(elf.header.get("e_machine")))
        out["type"] = _ELF_TYPE.get(elf.header.get("e_type"), str(elf.header.get("e_type")))
        out["entry"] = hex(int(elf.header.get("e_entry", 0) or 0))
        out["osabi"] = str(elf.header.get("e_ident", {}).get("EI_OSABI", "")) if hasattr(elf.header.get("e_ident", {}), "get") else ""
        out["pie"] = elf.header.get("e_type") == "ET_DYN"

        # segments
        has_gnu_stack = False
        stack_exec = False
        has_relro = False
        has_interp = False
        interp = ""
        for seg in elf.iter_segments():
            try:
                pt = seg.header.get("p_type")
                flags = int(seg.header.get("p_flags", 0) or 0)
                rec = {"type": str(pt), "vaddr": hex(int(seg.header.get("p_vaddr", 0) or 0)),
                       "memsz": int(seg.header.get("p_memsz", 0) or 0), "filesz": int(seg.header.get("p_filesz", 0) or 0),
                       "flags": "".join(c for bit, c in ((4, "R"), (2, "W"), (1, "X")) if flags & bit)}
                if (flags & 3) == 3:
                    rec["wx"] = True
                    out["indicators"].append("W+X PT_LOAD segment")
                out["segments"].append(rec)
                if pt == "PT_GNU_STACK":
                    has_gnu_stack = True
                    stack_exec = bool(flags & 1)
                elif pt == "PT_GNU_RELRO":
                    has_relro = True
                elif pt == "PT_INTERP":
                    has_interp = True
                    try:
                        interp = seg.data().split(b"\x00")[0].decode("utf-8", "replace")
                    except Exception:
                        interp = ""
            except Exception:
                continue
        out["interp"] = interp

        # sections + entropy
        for sec in elf.iter_sections():
            try:
                h = sec.header
                name = sec.name
                flags = int(h.get("sh_flags", 0) or 0)
                sflag = "".join(c for bit, c in ((2, "A"), (1, "W"), (4, "X")) if flags & bit)
                off = int(h.get("sh_offset", 0) or 0)
                size = int(h.get("sh_size", 0) or 0)
                ent = 0.0
                if size and off < len(data) and h.get("sh_type") != "SHT_NOBITS":
                    ent = round(entropy(data[off:off + min(size, 2 * 1024 * 1024)]), 3)
                rec = {"name": name, "type": str(h.get("sh_type", "")), "addr": hex(int(h.get("sh_addr", 0) or 0)),
                       "offset": hex(off), "size": size, "flags": sflag, "entropy": ent}
                out["sections"].append(rec)
                if ent >= 7.2 and size >= 4096:
                    out["packed_hints"].append(f"section {name} entropy {ent}")
            except Exception:
                continue
            if len(out["sections"]) >= 300:
                break

        # dynamic tags
        tags = {}
        try:
            dyn = elf.get_section_by_name(".dynamic")
            if dyn:
                for tag in dyn.iter_tags():
                    key = tag.entry.d_tag
                    tags.setdefault(key, []).append(getattr(tag, "needed", None) or getattr(tag, "soname", None)
                                                    or getattr(tag, "rpath", None) or getattr(tag, "runpath", None)
                                                    or getattr(tag, "entry", None) and tag.entry.d_val)
        except Exception:
            dyn = None
        need = []
        try:
            if dyn:
                for tag in dyn.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        need.append(tag.needed)
        except Exception:
            pass
        out["needed"] = [n for n in need if n][:80]
        rpath = []
        runpath = []
        try:
            if dyn:
                for tag in dyn.iter_tags():
                    if tag.entry.d_tag == "DT_RPATH":
                        rpath.append(tag.rpath)
                    elif tag.entry.d_tag == "DT_RUNPATH":
                        runpath.append(tag.runpath)
        except Exception:
            pass
        out["rpath"] = rpath[:10]
        out["runpath"] = runpath[:10]
        if rpath or runpath:
            out["indicators"].append("RPATH/RUNPATH set (library search hijack surface)")

        # symbols
        imported, exported = [], []
        try:
            ds = elf.get_section_by_name(".dynsym")
            if ds:
                for sym_i, sym in enumerate(ds.iter_symbols()):
                    if sym_i >= 20000:        # a hostile ELF can carry millions of symbol entries
                        break
                    nm = sym.name
                    if not nm:
                        continue
                    try:
                        shndx = sym["st_shndx"]
                        stype = sym["st_info"]["type"]
                    except Exception:
                        continue
                    if shndx == "SHN_UNDEF":
                        if nm not in imported and len(imported) < 400:
                            imported.append(nm)
                    elif len(exported) < 200 and stype in ("STT_FUNC", "STT_OBJECT"):
                        if nm not in exported:
                            exported.append(nm)
        except Exception:
            pass
        out["symbols"] = {"imported": imported, "exported": exported}
        suspicious = [n for n in imported if n in _LINUX_SUSPICIOUS or categorize_api(n)]
        if suspicious:
            out["suspicious_imports"] = suspicious[:60]
            out["indicators"].append("suspicious imported symbols: " + ", ".join(suspicious[:10]))
        # export names too (statically linked malware exports nothing, but dynamically useful)
        out["name_count"] = len(imported) + len(exported)

        # hardening
        canary = any("__stack_chk_fail" in n or "__stack_chk_guard" in n for n in imported + exported)
        fortify = any(n.endswith("_chk") for n in imported)
        bind_now = False
        try:
            if dyn:
                for tag in dyn.iter_tags():
                    dt = tag.entry.d_tag
                    if dt == "DT_BIND_NOW":
                        bind_now = True
                    elif dt == "DT_FLAGS" and (int(tag.entry.d_val or 0) & 0x8):
                        bind_now = True
                    elif dt == "DT_FLAGS_1" and (int(tag.entry.d_val or 0) & 0x1):
                        bind_now = True
        except Exception:
            pass
        relro = "full" if (has_relro and bind_now) else ("partial" if has_relro else "none")
        out["hardening"] = {
            "nx": (not stack_exec) if has_gnu_stack else "unknown",
            "pie": bool(out["pie"]),
            "relro": relro,
            "canary": canary,
            "fortify": fortify,
            "stripped": elf.get_section_by_name(".symtab") is None,
            "static": not (has_interp or out["needed"]),
        }
        if has_gnu_stack and stack_exec:
            out["indicators"].append("executable stack (GNU_STACK RWE)")
        if not canary:
            out["indicators"].append("no stack canary symbol")
        if relro == "none":
            out["indicators"].append("no RELRO")
        if not out["pie"] and elf.header.get("e_type") == "ET_EXEC":
            out["indicators"].append("not PIE (fixed load address)")

        # notes / build-id
        try:
            nb = elf.get_section_by_name(".note.gnu.build-id")
            if nb is not None:
                out["notes"] = _elf_notes(nb.data(), out["little_endian"])
        except Exception:
            pass

        # runtime markers
        marks = []
        secnames = {s["name"] for s in out["sections"]}
        if ".gopclntab" in secnames or ".go.buildinfo" in secnames or b"Go build ID" in data[:65536]:
            marks.append("go")
        if ".rustc" in secnames or any(s["name"] == ".comment" and b"rustc" in data[:0] for s in []):
            marks.append("rust")
        try:
            com = elf.get_section_by_name(".comment")
            if com is not None:
                blob = com.data()[:4096]
                if b"GCC:" in blob:
                    marks.append("gcc")
                if b"clang" in blob:
                    marks.append("clang")
                if b"rustc" in blob:
                    marks.append("rustc")
                out["comment"] = blob.decode("utf-8", "replace").replace("\x00", " ")[:200]
        except Exception:
            pass
        out["runtime_markers"] = marks

        if b"UPX!" in data[:2 * 1024 * 1024]:
            out["packed_hints"].append("UPX! marker present")
        if len(out["sections"]) <= 1 and len(data) > 4096:
            out["packed_hints"].append("no section table (stripped/packed)")
        out["packed"] = bool(out["packed_hints"])
        if out["packed_hints"]:
            out["indicators"].append("packing heuristic: " + out["packed_hints"][0])
        out["indicators"] = list(dict.fromkeys(out["indicators"]))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"deep ELF parse stopped: {type(e).__name__}: {_clip(e, 140)}"
    return out


# ------------------------------------------------------------------ Mach-O deep
_MACHO_CPU = {7: "x86", 0x01000007: "x86-64", 12: "arm", 0x0100000C: "arm64",
              18: "ppc", 0x01000012: "ppc64"}
_MACHO_FILETYPE = {1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload", 6: "dylib",
                   7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle"}
_MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe": (32, "<"), b"\xfe\xed\xfa\xce": (32, ">"),
    b"\xcf\xfa\xed\xfe": (64, "<"), b"\xfe\xed\xfa\xcf": (64, ">"),
}


def _macho_slim(data):
    out = {"bits": None, "cpu": "", "filetype": "", "segments": [], "sections": [], "dylibs": [],
           "entry": None, "uuid": None, "code_signature": None, "encrypted": False,
           "symbols": {"imported": [], "exported": [], "objc_classes": []}, "indicators": [],
           "packed_hints": [], "available": False}
    if len(data) < 28:
        return out
    info = _MACHO_MAGICS.get(bytes(data[:4]))
    if not info:
        return out
    bits, end = info
    out["bits"], out["available"] = bits, True
    cputype, _cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(end + "iiIIII", data, 4)
    out["cpu"] = _MACHO_CPU.get(cputype & 0xFFFFFFFF, hex(cputype & 0xFFFFFFFF))
    out["filetype"] = _MACHO_FILETYPE.get(filetype, str(filetype))
    out["flags"] = hex(flags)
    pos = 32 if bits == 64 else 28
    endcmds = min(len(data), pos + sizeofcmds)
    symtab = None
    for _ in range(min(ncmds, 512)):
        if pos + 8 > endcmds:
            break
        cmd, cmdsize = struct.unpack_from(end + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        try:
            if cmd == 0x19 and bits == 64 and cmdsize >= 72:      # LC_SEGMENT_64
                segname = data[pos + 8:pos + 24].split(b"\x00")[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                    end + "QQQQiiII", data, pos + 24)
                out["segments"].append({"name": segname, "vmaddr": hex(vmaddr), "vmsize": vmsize,
                                        "fileoff": fileoff, "filesize": filesize,
                                        "prot": "".join(c for bit, c in ((1, "R"), (2, "W"), (4, "X")) if initprot & bit)})
                sp = pos + 72
                for _i in range(min(nsects, 64)):
                    if sp + 80 > pos + cmdsize:
                        break
                    sectname = data[sp:sp + 16].split(b"\x00")[0].decode("ascii", "replace")
                    sseg = data[sp + 16:sp + 32].split(b"\x00")[0].decode("ascii", "replace")
                    addr, size = struct.unpack_from(end + "QQ", data, sp + 32)
                    soff, align, reloff, nreloc, fflags = struct.unpack_from(end + "IIIII", data, sp + 48)
                    ent = round(entropy(data[soff:soff + min(size, 2 * 1024 * 1024)]), 3) if size and soff < len(data) else 0.0
                    out["sections"].append({"name": f"{sseg},{sectname}", "addr": hex(addr), "size": size,
                                            "offset": soff, "flags": hex(fflags), "entropy": ent})
                    sp += 80
            elif cmd == 0x1 and bits == 32 and cmdsize >= 56:     # LC_SEGMENT
                segname = data[pos + 8:pos + 24].split(b"\x00")[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                    end + "IIIIiiII", data, pos + 24)
                out["segments"].append({"name": segname, "vmaddr": hex(vmaddr), "vmsize": vmsize,
                                        "fileoff": fileoff, "filesize": filesize,
                                        "prot": "".join(c for bit, c in ((1, "R"), (2, "W"), (4, "X")) if initprot & bit)})
                sp = pos + 56
                for _i in range(min(nsects, 64)):
                    if sp + 68 > pos + cmdsize:
                        break
                    sectname = data[sp:sp + 16].split(b"\x00")[0].decode("ascii", "replace")
                    sseg = data[sp + 16:sp + 32].split(b"\x00")[0].decode("ascii", "replace")
                    addr, size = struct.unpack_from(end + "II", data, sp + 32)
                    soff, align, reloff, nreloc, fflags = struct.unpack_from(end + "IIIII", data, sp + 40)
                    out["sections"].append({"name": f"{sseg},{sectname}", "addr": hex(addr), "size": size,
                                            "offset": soff, "flags": hex(fflags), "entropy": 0.0})
                    sp += 68
            elif cmd in (0xC, 0xD, 0x20, 0x80000018, 0x8000001F, 0x80000023):   # dylib commands
                if cmdsize >= 24:
                    name_off = struct.unpack_from(end + "I", data, pos + 8)[0]
                    if 0 < name_off < cmdsize:
                        nm = data[pos + name_off:pos + cmdsize].split(b"\x00")[0].decode("utf-8", "replace")
                        out["dylibs"].append(nm)
            elif cmd == 0x80000028 and cmdsize >= 24:              # LC_MAIN
                entryoff = struct.unpack_from(end + "Q", data, pos + 8)[0]
                out["entry"] = {"kind": "LC_MAIN", "entryoff": hex(entryoff)}
            elif cmd == 0x5:                                       # LC_UNIXTHREAD
                out.setdefault("entry", {"kind": "LC_UNIXTHREAD"})
            elif cmd == 0x1B and cmdsize >= 24:                    # LC_UUID
                b = data[pos + 8:pos + 24]
                out["uuid"] = f"{b[0:4].hex()}-{b[4:6].hex()}-{b[6:8].hex()}-{b[8:10].hex()}-{b[10:16].hex()}"
            elif cmd == 0x1D and cmdsize >= 16:                    # LC_CODE_SIGNATURE
                doff, dsize = struct.unpack_from(end + "II", data, pos + 8)
                out["code_signature"] = {"dataoff": doff, "datasize": dsize}
            elif cmd in (0x21, 0x2C) and cmdsize >= 20:           # LC_ENCRYPTION_INFO
                cryptoff, cryptsize, cryptid = struct.unpack_from(end + "III", data, pos + 8)
                out["encryption"] = {"offset": cryptoff, "size": cryptsize, "cryptid": cryptid}
                out["encrypted"] = cryptid != 0
            elif cmd == 0x2 and cmdsize >= 24:                     # LC_SYMTAB
                symoff, nsyms, stroff, strsize = struct.unpack_from(end + "IIII", data, pos + 8)
                symtab = (symoff, nsyms, stroff, strsize)
        except Exception:
            pass
        pos += cmdsize

    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        try:
            ent_size = 16 if bits == 64 else 12
            for i in range(min(nsyms, 20000)):
                sp = symoff + i * ent_size
                if sp + ent_size > len(data):
                    break
                strx = struct.unpack_from(end + "I", data, sp)[0]
                ntype = data[sp + 4]
                if strx >= strsize or stroff + strx >= len(data):
                    continue
                ne = data.find(b"\x00", stroff + strx)
                if ne < 0 or ne > stroff + stroff + 4096:
                    ne = min(len(data), stroff + strx + 256)
                nm = data[stroff + strx:min(ne, stroff + strx + 256)].decode("utf-8", "replace")
                if not nm:
                    continue
                if nm.startswith("_OBJC_CLASS_$_"):
                    cls = nm[len("_OBJC_CLASS_$_"):]
                    if cls not in out["symbols"]["objc_classes"] and len(out["symbols"]["objc_classes"]) < 100:
                        out["symbols"]["objc_classes"].append(cls)
                base = nm[1:] if nm.startswith("_") else nm
                if (ntype & 0x0E) == 0 and (ntype & 0x01):
                    if base not in out["symbols"]["imported"] and len(out["symbols"]["imported"]) < 300:
                        out["symbols"]["imported"].append(base)
                elif (ntype & 0x0E) == 0x0E and len(out["symbols"]["exported"]) < 200:
                    if nm not in out["symbols"]["exported"]:
                        out["symbols"]["exported"].append(nm)
        except Exception:
            pass
    susp = [n for n in out["symbols"]["imported"] if n in _LINUX_SUSPICIOUS or categorize_api(n)]
    if susp:
        out["indicators"].append("suspicious imported symbols: " + ", ".join(susp[:10]))
    if out["encrypted"]:
        out["indicators"].append("Mach-O is encrypted (cryptid != 0) - decrypt before static reading")
    if out["symbols"]["objc_classes"]:
        out["indicators"].append(f"{len(out['symbols']['objc_classes'])} Objective-C class(es) present")
    for s in out["sections"]:
        if s["entropy"] >= 7.2 and s["size"] >= 4096:
            out["packed_hints"].append(f"section {s['name']} entropy {s['entropy']}")
    if b"UPX!" in data[:2 * 1024 * 1024]:
        out["packed_hints"].append("UPX! marker present")
    out["packed"] = bool(out["packed_hints"])
    return out


def macho_deep(data):
    """Mach-O (thin or universal/fat) static analysis."""
    out = {"available": False, "note": "", "slices": [], "fat": False, "indicators": [],
           "packed_hints": []}
    try:
        if len(data) < 8:
            out["note"] = "too short for Mach-O"
            return out
        magic = bytes(data[:4])
        if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
            out["fat"] = True
            is64 = magic == b"\xca\xfe\xba\xbf"
            n = struct.unpack_from(">I", data, 4)[0]
            pos = 8
            for i in range(min(n, 8)):
                if is64:
                    if pos + 32 > len(data):
                        break
                    cputype, cpusub, off, size = struct.unpack_from(">iiQQ", data, pos)
                    pos += 32
                else:
                    if pos + 20 > len(data):
                        break
                    cputype, cpusub, off, size = struct.unpack_from(">iiII", data, pos)
                    pos += 20
                sl = data[off:off + size] if off < len(data) else b""
                info = _macho_slim(sl)
                info["fat_offset"] = off
                info["fat_size"] = size
                out["slices"].append(info)
            out["available"] = bool(out["slices"])
            if out["slices"] and any(s.get("encrypted") for s in out["slices"]):
                out["indicators"].append("at least one slice is encrypted")
            if not out["slices"]:
                out["note"] = "fat header did not yield a parseable slice"
            return out
        info = _macho_slim(data)
        if info.get("available"):
            out["available"] = True
            out["slices"] = [info]
            out["indicators"] = info.get("indicators", [])
            out["packed_hints"] = info.get("packed_hints", [])
        else:
            out["note"] = "not a Mach-O image"
    except Exception as e:  # noqa: BLE001
        out["note"] = f"Mach-O parse stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


# ------------------------------------------------------------------ Android binary XML + APK + DEX
_TYPE_STR = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_BOOL = 0x12
_TYPE_REF = 0x01
_TYPE_FLOAT = 0x04


def _uleb128(data, pos):
    val, shift = 0, 0
    while pos < len(data) and shift <= 35:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return val, pos


def _axml_strings(data, pos, csize):
    try:
        count, style_count, flags, strings_start, styles_start = struct.unpack_from("<IIIII", data, pos + 8)
    except struct.error:
        return []
    utf8 = bool(flags & 0x100)
    offs_base = pos + 28
    base = pos + strings_start
    out = []
    for i in range(min(count, 5000)):
        if offs_base + 4 * i + 4 > pos + csize:
            break
        off = struct.unpack_from("<I", data, offs_base + 4 * i)[0]
        p = base + off
        if p >= len(data):
            out.append("")
            continue
        try:
            if utf8:
                b = data[p]; p += 1
                if b & 0x80:
                    _len = ((b & 0x7F) << 8) | data[p]; p += 1
                else:
                    _len = b
                b = data[p]; p += 1
                if b & 0x80:
                    blen = ((b & 0x7F) << 8) | data[p]; p += 1
                else:
                    blen = b
                out.append(data[p:p + min(blen, 4096)].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]; p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]; p += 2
                out.append(data[p:p + 2 * min(n, 4096)].decode("utf-16-le", "replace"))
        except Exception:
            out.append("")
    return out


def axml_parse(data):
    """Parse Android binary XML into nested {tag, attrs, children} nodes."""
    out = {"ok": False, "strings": [], "nodes": [], "note": ""}
    try:
        if len(data) < 8:
            out["note"] = "short"
            return out
        ctype, hsize, total = struct.unpack_from("<HHI", data, 0)
        if ctype != 0x0003:
            out["note"] = "not binary XML"
            return out
        strings, roots, stack = [], [], []
        pos = hsize or 8
        end = min(len(data), total or len(data))
        while pos + 8 <= end:
            ct, hs, cs = struct.unpack_from("<HHI", data, pos)
            if cs < 8 or pos + cs > end:
                break
            if ct == 0x0001:
                strings = _axml_strings(data, pos, cs)
            elif ct == 0x0102:
                try:
                    _line, _comment, ns_idx, name_idx = struct.unpack_from("<IIII", data, pos + 8)
                    a_start, a_size, a_count = struct.unpack_from("<HHH", data, pos + 24)
                    base = pos + 16 + (a_start or 20)
                    attrs = {}
                    for i in range(min(a_count, 128)):
                        ap = base + i * max(a_size or 20, 20)
                        if ap + 20 > pos + cs:
                            break
                        ans, aname, raw, vsize, res0, dtype, vdata = struct.unpack_from("<IIIHBBI", data, ap)
                        key = strings[aname] if aname < len(strings) else f"@{aname}"
                        key = key.rsplit(":", 1)[-1].rsplit("}", 1)[-1]
                        if dtype == _TYPE_STR:
                            val = strings[vdata] if vdata < len(strings) else f"@str/{vdata}"
                        elif dtype == _TYPE_BOOL:
                            val = bool(vdata)
                        elif dtype == _TYPE_INT_DEC:
                            val = vdata if vdata < 0x80000000 else vdata - 0x100000000
                        elif dtype == _TYPE_INT_HEX:
                            val = hex(vdata)
                        elif dtype == _TYPE_REF:
                            val = f"@res/0x{vdata:08x}"
                        elif dtype == _TYPE_FLOAT:
                            val = struct.unpack("<f", struct.pack("<I", vdata))[0]
                        elif raw != 0xFFFFFFFF and raw < len(strings):
                            val = strings[raw]
                        else:
                            val = vdata
                        attrs[key] = val
                    tag = strings[name_idx] if name_idx < len(strings) else f"@{name_idx}"
                    tag = tag.rsplit(":", 1)[-1].rsplit("}", 1)[-1]
                    node = {"tag": tag, "attrs": attrs, "children": []}
                    (stack[-1]["children"] if stack else roots).append(node)
                    stack.append(node)
                except Exception:
                    pass
            elif ct == 0x0103:
                if stack:
                    stack.pop()
            pos += cs
        out["strings"] = strings
        out["nodes"] = roots
        out["ok"] = bool(roots)
    except Exception as e:  # noqa: BLE001
        out["note"] = f"{type(e).__name__}: {_clip(e, 100)}"
    return out


def _walk_nodes(nodes):
    for n in nodes or []:
        yield n
        yield from _walk_nodes(n.get("children") or [])


def _xml_manifest_fallback(data):
    """Plain-text AndroidManifest.xml (some samples ship it unencoded)."""
    try:
        txt = data.decode("utf-8", "replace")
    except Exception:
        return {"ok": False}
    roots = []
    for m in re.finditer(r"<([A-Za-z0-9_.:-]+)\b([^>]*?)(/?)>", txt):
        tag = m.group(1).split(":")[-1]
        attrs = {}
        for am in re.finditer(r'([A-Za-z0-9_:.-]+)\s*=\s*"([^"]*)"', m.group(2)):
            attrs[am.group(1).split(":")[-1]] = am.group(2)
        roots.append({"tag": tag, "attrs": attrs, "children": []})
    return {"ok": bool(roots), "nodes": roots}


_DANGEROUS_PERMS = (
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG", "CALL_PHONE",
    "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "GET_ACCOUNTS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "REQUEST_INSTALL_PACKAGES",
    "SYSTEM_ALERT_WINDOW", "WRITE_SETTINGS", "READ_CALENDAR", "QUERY_ALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE", "SCHEDULE_EXACT_ALARM", "FOREGROUND_SERVICE",
)


def _manifest_summary(parsed):
    nodes = parsed.get("nodes") or []
    flat = list(_walk_nodes(nodes))
    out = {"package": "", "version_name": "", "version_code": None, "min_sdk": None, "target_sdk": None,
           "permissions": [], "dangerous_permissions": [], "components": [], "app": {},
           "indicators": [], "exported_no_permission": []}
    manifest = next((n for n in nodes if n.get("tag") == "manifest"), None)
    if manifest:
        a = manifest.get("attrs") or {}
        out["package"] = a.get("package", "")
        out["version_name"] = a.get("versionName", "")
        out["version_code"] = a.get("versionCode")
    for n in flat:
        tag = n.get("tag")
        a = n.get("attrs") or {}
        if tag == "uses-sdk":
            out["min_sdk"] = a.get("minSdkVersion", out["min_sdk"])
            out["target_sdk"] = a.get("targetSdkVersion", out["target_sdk"])
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            nm = str(a.get("name") or "")
            if nm and nm not in out["permissions"]:
                out["permissions"].append(nm)
        elif tag == "application":
            for k in ("debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig",
                      "name", "label", "extractNativeLibs", "requestLegacyExternalStorage"):
                if k in a:
                    out["app"][k] = a[k]

    def _bool(v):
        return v is True or str(v).lower() in ("true", "1")

    perms_short = [p.rsplit(".", 1)[-1] for p in out["permissions"]]
    out["dangerous_permissions"] = [p for p in perms_short if p in _DANGEROUS_PERMS]

    for n in flat:
        if n.get("tag") not in ("activity", "activity-alias", "service", "receiver", "provider"):
            continue
        a = n.get("attrs") or {}
        actions, categories, data_elems = [], [], []
        for ch in _walk_nodes(n.get("children") or []):
            ct = ch.get("tag")
            ca = ch.get("attrs") or {}
            if ct == "action" and ca.get("name"):
                actions.append(str(ca["name"]))
            elif ct == "category" and ca.get("name"):
                categories.append(str(ca["name"]))
            elif ct == "data":
                data_elems.append({k: str(v) for k, v in ca.items() if k in ("scheme", "host", "path", "pathPrefix", "mimeType")})
        has_if = bool(actions or categories or data_elems)
        exp = a.get("exported")
        if exp is None:
            exported_effective = has_if and n.get("tag") != "provider"
            exported_src = "default"
        else:
            exported_effective = _bool(exp)
            exported_src = "declared"
        perm = str(a.get("permission") or "")
        comp = {"type": n["tag"], "name": str(a.get("name") or ""), "exported": exported_effective,
                "exported_src": exported_src, "permission": perm,
                "actions": actions[:10], "categories": categories[:5],
                "authorities": str(a.get("authorities") or "")}
        out["components"].append(comp)
        if exported_effective and not perm:
            out["exported_no_permission"].append(f"{comp['type']}:{comp['name']}"
                                                 + (" -> " + comp["actions"][0] if comp["actions"] else ""))
        if perm.endswith("BIND_ACCESSIBILITY_SERVICE") or any("accessibilityservice.AccessibilityService" in x for x in actions):
            out["indicators"].append(f"accessibility service: {comp['name']}")
        if perm.endswith("BIND_DEVICE_ADMIN") or any("DEVICE_ADMIN_ENABLED" in x for x in actions):
            out["indicators"].append(f"device admin receiver: {comp['name']}")

    app = out["app"]
    if _bool(app.get("debuggable")):
        out["indicators"].append("application is debuggable (android:debuggable=true)")
    if _bool(app.get("allowBackup")):
        out["indicators"].append("allowBackup=true (adb backup can pull app data unless disabled)")
    cleartext = app.get("usesCleartextTraffic")
    target = out.get("target_sdk")
    try:
        target_i = int(target) if target is not None and not isinstance(target, str) or (isinstance(target, str) and target.isdigit()) else None
    except Exception:
        target_i = None
    if cleartext is None and target_i is not None and target_i < 28:
        out["indicators"].append(f"cleartext traffic allowed by default (targetSdk {target_i} < 28)")
    elif _bool(cleartext):
        out["indicators"].append("usesCleartextTraffic=true")
    if out["exported_no_permission"]:
        out["indicators"].append(f"{len(out['exported_no_permission'])} exported component(s) with no permission")
    if out["dangerous_permissions"]:
        out["indicators"].append("dangerous permissions: " + ", ".join(out["dangerous_permissions"][:10]))
    for p in ("REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW"):
        if p in perms_short:
            out["indicators"].append(f"powerful permission requested: {p}")
    if len(out["permissions"]) > 40:
        out["indicators"].append(f"high permission count ({len(out['permissions'])})")
    return out


def dex_info(data):
    """DEX metadata: version, string table, class names. Static, bounded."""
    out = {"available": False, "note": "", "version": "", "strings": [], "classes": [],
           "counts": {}, "suspicious_strings": []}
    try:
        if len(data) < 0x70 or data[:4] != b"dex\n":
            out["note"] = "not a DEX file"
            return out
        out["available"] = True
        out["version"] = data[4:7].decode("ascii", "replace")
        n_str = _u32(data, 0x38)
        off_str = _u32(data, 0x3C)
        n_type = _u32(data, 0x40)
        off_type = _u32(data, 0x44)
        n_method = _u32(data, 0x58)
        n_class = _u32(data, 0x60)
        off_class = _u32(data, 0x64)
        out["counts"] = {"strings": n_str, "types": n_type, "methods": n_method, "classes": n_class}
        strings = []
        for i in range(min(n_str, 12000)):
            so = _u32(data, off_str + 4 * i)
            if so <= 0 or so >= len(data):
                continue
            _n, p = _uleb128(data, so)
            end = data.find(b"\x00", p, min(len(data), p + 2048))
            if end < 0:
                end = min(len(data), p + 200)
            s = data[p:end].decode("utf-8", "replace")
            if s:
                strings.append(s)
        out["strings"] = strings[:600]
        classes = []
        for i in range(min(n_type, 4000)):
            idx = _u32(data, off_type + 4 * i)
            if idx < len(strings):
                nm = strings[idx]
                if nm.startswith("L") and nm.endswith(";"):
                    classes.append(nm[1:-1].replace("/", "."))
        if off_class:
            for i in range(min(n_class, 2000)):
                cidx = _u32(data, off_class + 32 * i)
                if cidx < len(strings):
                    nm = strings[cidx]
                    if nm.startswith("L") and nm.endswith(";"):
                        nm = nm[1:-1].replace("/", ".")
                    if nm not in classes:
                        classes.append(nm)
        out["classes"] = classes[:300]
        sus = []
        for s in strings:
            ls = s.lower()
            if any(k in ls for k in ("http://", "https://", "socket", "exec", "su", "accessibility",
                                     "keylog", "screenshot", "sms", "dexclassloader", "loadclass")):
                if s not in sus:
                    sus.append(s[:200])
            if len(sus) >= 40:
                break
        out["suspicious_strings"] = sus
    except Exception as e:  # noqa: BLE001
        out["note"] = f"DEX parse stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


def _zip_open(data):
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return None


def _zip_read(z, name, cap=4 * 1024 * 1024):
    """At most `cap` uncompressed bytes from one zip entry.

    Never trusts the entry's declared size and never calls z.read() unbounded: a 1 MB zip bomb can
    inflate to gigabytes and would otherwise exhaust the chat process while analysing a hostile APK
    or Office document.  ZipExtFile.read(n) stops after n decompressed bytes.
    """
    try:
        with z.open(name) as fh:
            return fh.read(cap + 1)[:cap]
    except Exception:
        return b""


def _scan_blob(blob):
    """Tiny embedded-payload scan used by Office/APK/PDF."""
    out = {"pe": False, "zip": False, "ole": False, "pdf": False, "elf": False, "urls": []}
    try:
        out["pe"] = b"MZ" in blob[:65536] and b"PE\x00\x00" in blob[:262144]
        out["zip"] = b"PK\x03\x04" in blob[:4096]
        out["ole"] = blob[:4] == b"\xd0\xcf\x11\xe0"
        out["pdf"] = b"%PDF-" in blob[:4096]
        out["elf"] = blob[:4] == b"\x7fELF"
        for m in re.finditer(r"https?://[^\s\"'<>)\]]{4,200}", blob[:1024 * 1024].decode("latin-1", "ignore")):
            if m.group(0) not in out["urls"]:
                out["urls"].append(m.group(0))
            if len(out["urls"]) >= 12:
                break
    except Exception:
        pass
    return out


def apk(data):
    """APK analysis: binary manifest, DEX, native libs, assets, signer blobs, zip anomalies."""
    out = {"available": False, "note": "", "manifest": {}, "dex": [], "native_libs": [],
           "assets": [], "signatures": [], "zip": {}, "indicators": []}
    z = _zip_open(data)
    if z is None:
        out["note"] = "not a zip/APK"
        return out
    try:
        infos = z.infolist()
        names = [i.filename for i in infos]
        if "AndroidManifest.xml" not in names:
            out["note"] = "no AndroidManifest.xml (not an APK)"
            return out
        out["available"] = True
        total_uncomp = sum(max(0, i.file_size) for i in infos[:5000])
        # names.count(n) per unique name is O(entries^2): a 64 MB zip of ~800k tiny entries hung the
        # chat. Counter is one linear pass.
        name_counts = Counter(names)
        out["zip"] = {"entries": len(names), "uncompressed": total_uncomp,
                      "traversal": [n for n, _ in name_counts.items() if ".." in n.split("/")][:10],
                      "duplicates": [n for n, c in name_counts.items() if c > 1][:10],
                      "high_ratio": [f"{i.filename} ({i.compress_size}:{i.file_size})" for i in infos[:5000]
                                     if i.compress_size and i.file_size > 100000 and i.file_size / i.compress_size > 100][:10]}
        # manifest
        man = _zip_read(z, "AndroidManifest.xml", 4 * 1024 * 1024)
        if man[:1] == b"<":
            parsed = _xml_manifest_fallback(man)
        else:
            parsed = axml_parse(man)
        if parsed.get("ok"):
            out["manifest"] = _manifest_summary(parsed)
            out["indicators"] += out["manifest"].get("indicators", [])
        else:
            out["note"] = "AndroidManifest.xml did not parse"
        # DEX
        for nm in names:
            if nm.startswith("classes") and nm.endswith(".dex") or nm.endswith("/classes.dex"):
                try:
                    d = dex_info(_zip_read(z, nm, 16 * 1024 * 1024))
                    if d.get("available"):
                        d["name"] = nm
                        out["dex"].append(d)
                except Exception:
                    continue
        for d in out["dex"]:
            if d.get("suspicious_strings"):
                out["indicators"].append(f"{d.get('name', 'dex')}: suspicious strings ({len(d['suspicious_strings'])})")
        # native libs
        for nm in names:
            if nm.startswith("lib/") and nm.endswith(".so"):
                try:
                    info = z.getinfo(nm)
                    out["native_libs"].append({"name": nm, "size": info.file_size,
                                               "sha256": _sha256(_zip_read(z, nm, 2 * 1024 * 1024), 16)})
                except Exception:
                    continue
        # assets (flag embedded dex/elf/zip payloads)
        for nm in names:
            if nm.startswith("assets/") and not nm.endswith("/"):
                try:
                    info = z.getinfo(nm)
                    if info.file_size <= 8 * 1024 * 1024 and len(out["assets"]) < 60:
                        head = _zip_read(z, nm, 4096)
                        kind = ("dex" if head[:4] == b"dex\n" else "elf" if head[:4] == b"\x7fELF"
                                else "zip" if head[:4] == b"PK\x03\x04" else "")
                        rec = {"name": nm, "size": info.file_size, "magic": kind}
                        out["assets"].append(rec)
                        if kind in ("dex", "elf", "zip"):
                            out["indicators"].append(f"asset carries an embedded {kind}: {nm}")
                except Exception:
                    continue
        # signing blobs
        for nm in names:
            if nm.upper().startswith("META-INF/") and nm.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
                try:
                    blob = _zip_read(z, nm, 1024 * 1024)
                    out["signatures"].append({"name": nm, "size": len(blob), "sha256": _sha256(blob, 32),
                                              "strings": [s for _, s in _ascii_runs(blob, 6, 8)]})
                except Exception:
                    continue
        if not out["signatures"]:
            out["indicators"].append("no v1 JAR signature blobs in META-INF (unsigned or v2+ only)")
        for k in ("traversal", "duplicates", "high_ratio"):
            if out["zip"].get(k):
                out["indicators"].append(f"zip anomaly {k}: {out['zip'][k][0]}")
        out["indicators"] = list(dict.fromkeys(out["indicators"]))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"APK parse stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


# ------------------------------------------------------------------ Office (OOXML / OLE / RTF)
_OLE_INTERESTING = ("VBA", "Macro", "Equation.3", "Ole10Native", "Package", "ObjectPool",
                    "_VBA_PROJECT", "EncryptedPackage", "EncryptedInfo", "PROJECT", "WordDocument")


def office(data):
    """Office document static analysis: OOXML parts, OLE streams and RTF objects."""
    out = {"available": False, "kind": "", "note": "", "indicators": [], "external_rels": [],
           "dde": [], "fields": [], "embedded": [], "macros": [], "ole_streams": []}
    try:
        if data[:2] == b"PK":
            z = _zip_open(data)
            if z is None:
                out["note"] = "bad zip"
                return out
            names = [i.filename for i in z.infolist()]
            if not any(n.startswith(("word/", "xl/", "ppt/")) or n == "[Content_Types].xml" for n in names):
                out["note"] = "zip is not an OOXML document"
                return out
            out["available"] = True
            out["kind"] = "ooxml"
            out["parts"] = len(names)
            # relationships
            for nm in names:
                if not nm.lower().endswith(".rels"):
                    continue
                try:
                    raw = _zip_read(z, nm, 2 * 1024 * 1024).decode("utf-8", "replace")
                except Exception:
                    continue
                for m in re.finditer(r"<Relationship\b[^>]*>", raw, re.I):
                    tag = m.group(0)
                    attrs = {k.lower(): v for k, v in re.findall(r'([A-Za-z:]+)\s*=\s*"([^"]*)"', tag)}
                    target = attrs.get("target", "")
                    mode = attrs.get("targetmode", "")
                    ext = mode.lower() == "external" or bool(re.match(r"(?i)^(?:https?|ftp|file|smb):|^\\\\", target))
                    if ext:
                        rec = {"part": nm, "id": attrs.get("id", ""), "type": attrs.get("type", "").rsplit("/", 1)[-1],
                               "target": target}
                        out["external_rels"].append(rec)
                if len(out["external_rels"]) >= 60:
                    break
            # settings: attached template
            try:
                if "word/settings.xml" in names:
                    st = _zip_read(z, "word/settings.xml", 2 * 1024 * 1024).decode("utf-8", "replace")
                    if "attachedTemplate" in st:
                        m = re.search(r"attachedTemplate[^>]*r:id\s*=\s*\"([^\"]+)\"", st, re.I)
                        rid = m.group(1) if m else ""
                        partner = next((r for r in out["external_rels"] if r["id"] == rid), None)
                        out["attached_template"] = {"rid": rid, "target": partner["target"] if partner else ""}
                        out["indicators"].append("attachedTemplate set in settings.xml" + (": " + partner["target"] if partner and partner["target"] else ""))
            except Exception:
                pass
            # document bodies: DDE / fields / altChunk
            seen_dde = set()
            for nm in names:
                low = nm.lower()
                if not (low.startswith(("word/", "xl/", "ppt/")) and low.endswith(".xml")):
                    continue
                if low.endswith(".rels"):
                    continue
                try:
                    raw = _zip_read(z, nm, 4 * 1024 * 1024).decode("utf-8", "replace")
                except Exception:
                    continue
                instrs = re.findall(r"<(?:w:)?instrText[^>]*>(.*?)</(?:w:)?instrText>", raw, re.I | re.S)
                instrs += re.findall(r'<(?:w:)?fldSimple[^>]*w:instr\s*=\s*"([^"]*)"', raw, re.I)
                for ins in instrs:
                    ins_t = re.sub(r"<[^>]+>", "", ins).strip()[:300]
                    if not ins_t:
                        continue
                    if len(out["fields"]) < 40 and ins_t not in out["fields"]:
                        out["fields"].append(ins_t)
                    if re.search(r"\bDDE(?:AUTO)?\b", ins_t, re.I) and ins_t not in seen_dde:
                        seen_dde.add(ins_t)
                        out["dde"].append({"part": nm, "instruction": ins_t})
                if "altchunk" in low or "<w:altChunk" in raw:
                    out["indicators"].append(f"altChunk reference in {nm}")
            if out["dde"]:
                out["indicators"].append(f"{len(out['dde'])} DDE/DDEAUTO field instruction(s) (no macro needed)")
            if out["external_rels"]:
                out["indicators"].append(f"{len(out['external_rels'])} external relationship(s)")
            # macros
            for nm in names:
                if nm.lower().endswith("vbaproject.bin"):
                    try:
                        blob = _zip_read(z, nm, 4 * 1024 * 1024)
                        out["macros"].append({"part": nm, "size": len(blob), "sha256": _sha256(blob, 32)})
                    except Exception:
                        continue
            if out["macros"]:
                out["indicators"].append(f"VBA project present ({out['macros'][0]['part']})")
            # embedded objects / data connections
            for nm in names:
                low = nm.lower()
                if ("embeddings/" in low or "activex/" in low or low.endswith((".bin", ".exe", ".dll", ".scr"))
                        and not low.endswith("vbaproject.bin")):
                    try:
                        blob = _zip_read(z, nm, 4 * 1024 * 1024)
                        rec = {"part": nm, "size": len(blob), "sha256": _sha256(blob, 32)}
                        rec.update(_scan_blob(blob))
                        out["embedded"].append(rec)
                        if rec.get("pe"):
                            out["indicators"].append(f"embedded PE object: {nm}")
                    except Exception:
                        continue
            for nm in names:
                if nm.lower() in ("xl/connections.xml", "xl/externalLinks/externalLink1.xml") or "externallinks/" in nm.lower():
                    out["indicators"].append(f"external data connection/link part: {nm}")
            if any(n.lower().startswith("xl/macrosheets/") for n in names):
                out["indicators"].append("XLM macro sheet present (xl/macrosheets)")
            # zip anomalies
            if any(".." in n.split("/") for n in names):
                out["indicators"].append("zip path traversal entry")
            out["indicators"] = list(dict.fromkeys(out["indicators"]))
            return out

        if data[:4] == b"\xd0\xcf\x11\xe0":
            try:
                import olefile
            except Exception as e:  # noqa: BLE001
                out["note"] = f"olefile not installed ({type(e).__name__})"
                return out
            try:
                ole = olefile.OleFileIO(io.BytesIO(data))
            except Exception as e:  # noqa: BLE001
                out["note"] = f"OLE parse failed: {type(e).__name__}"
                return out
            try:
                out["available"] = True
                out["kind"] = "ole"
                for entry in ole.listdir()[:300]:
                    name = "/".join(entry)
                    try:
                        size = ole.get_size(entry)
                    except Exception:
                        size = 0
                    rec = {"name": name, "size": size}
                    blob = b""
                    if size and size <= 8 * 1024 * 1024:
                        try:
                            blob = ole.openstream(entry).read()
                        except Exception:
                            blob = b""
                    if blob:
                        rec["entropy"] = round(entropy(blob[:2 * 1024 * 1024]), 2)
                        scan = _scan_blob(blob)
                        rec.update({k: v for k, v in scan.items() if v})
                        if scan.get("pe"):
                            out["indicators"].append(f"embedded PE inside OLE stream {name}")
                        if scan.get("urls"):
                            rec["urls"] = scan["urls"][:6]
                    out["ole_streams"].append(rec)
                    low = name.lower()
                    if "equation.3" in low:
                        out["indicators"].append("Equation.3 object stream (CVE-2017-11882 / CVE-2018-0802 vector)")
                    if "ole10native" in low and blob:
                        out["indicators"].append("Ole10Native stream (embedded executable/package object)")
                        rec["strings"] = [s for _, s in _ascii_runs(blob, 5, 20)]
                    if "encryptedpackage" in low:
                        out["indicators"].append("EncryptedPackage stream (password-protected Office file)")
                    if "vba" in low or "macro" in low:
                        out["macros"].append({"part": name, "size": size})
                    if "objectpool" in low or low.endswith("/package"):
                        out["indicators"].append(f"embedded object stream: {name}")
                if out["macros"]:
                    out["indicators"].append("macro-capable OLE streams present")
                out["indicators"] = list(dict.fromkeys(out["indicators"]))
            finally:
                try:
                    ole.close()
                except Exception:
                    pass
            return out

        head = data[:16].lstrip(b"\xef\xbb\xbf \r\n\t")
        if head[:5].lower() == b"{\\rtf":
            out["available"] = True
            out["kind"] = "rtf"
            for key in ("objdata", "objupdate", "objclass", "objautlink", "objemb", "objlink"):
                n = len(re.findall(rb"\\" + key.encode(), data[:4 * 1024 * 1024]))
                if n:
                    out.setdefault("rtf_counts", {})[key] = n
            if out.get("rtf_counts", {}).get("objdata"):
                out["indicators"].append("RTF embeds object data (\\objdata)")
            if out.get("rtf_counts", {}).get("objupdate"):
                out["indicators"].append("RTF \\objupdate forces the embedded object to render")
            for m in list(re.finditer(rb"\\objdata\b", data[:4 * 1024 * 1024]))[:4]:
                seg = data[m.end():m.end() + 400000]
                hx = bytearray()
                for b in seg:
                    if b in b"0123456789abcdefABCDEF":
                        hx.append(b)
                    elif b in b" \r\n\t":
                        continue
                    elif b == ord("}"):
                        break
                    else:
                        break
                if len(hx) >= 32:
                    try:
                        blob = bytes.fromhex(hx[:len(hx) // 2 * 2].decode("ascii"))
                    except Exception:
                        continue
                    rec = {"offset": m.start(), "size": len(blob), "sha256": _sha256(blob, 32)}
                    rec.update(_scan_blob(blob))
                    out["embedded"].append(rec)
                    if rec.get("pe"):
                        out["indicators"].append("RTF object data decodes to a PE (dropper)")
            out["indicators"] = list(dict.fromkeys(out["indicators"]))
            return out
        out["note"] = "not an Office document"
    except Exception as e:  # noqa: BLE001
        out["note"] = f"office parse stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


# ------------------------------------------------------------------ PDF
def _pdf_decode_stream(head, blob):
    """Undo the common PDF stream filters (bounded). Returns bytes or b''."""
    out = b""
    try:
        if b"/FlateDecode" in head:
            d = zlib.decompressobj()
            out = d.decompress(blob[:8 * 1024 * 1024], MAX_TEXT)
        elif b"/ASCIIHexDecode" in head:
            cleaned = re.sub(rb"[^0-9A-Fa-f]", b"", blob[:2 * 1024 * 1024])
            if len(cleaned) % 2:
                cleaned = cleaned[:-1]
            out = bytes.fromhex(cleaned.decode("ascii"))
        elif b"/ASCII85Decode" in head:
            try:
                out = base64.a85decode(blob[:2 * 1024 * 1024], adobe=False)
            except Exception:
                out = b""
    except Exception:
        return b""
    return out


def pdf_deep(data):
    """PDF static analysis with bounded stream decoding."""
    out = {"available": False, "note": "", "objects": 0, "streams": 0, "decoded_streams": 0,
           "markers": {}, "javascript": [], "urls": [], "indicators": [], "embedded": []}
    try:
        off = data.find(b"%PDF-", 0, 1024)
        if off < 0:
            out["note"] = "not a PDF"
            return out
        out["available"] = True
        out["version"] = data[off + 5:off + 8].decode("ascii", "replace")
        out["objects"] = len(re.findall(rb"\d+\s+\d+\s+obj\b", data[:8 * 1024 * 1024]))
        markers = {"JavaScript": rb"/JavaScript\b", "JS": rb"/JS\b", "OpenAction": rb"/OpenAction\b",
                   "AA": rb"/AA\b", "Launch": rb"/Launch\b", "EmbeddedFile": rb"/EmbeddedFile\b",
                   "Filespec": rb"/Filespec\b", "URI": rb"/URI\b", "RichMedia": rb"/RichMedia\b",
                   "XFA": rb"/XFA\b", "AcroForm": rb"/AcroForm\b", "Encrypt": rb"/Encrypt\b",
                   "ObjStm": rb"/ObjStm\b", "Names": rb"/Names\b", "AcroJS": rb"/AcroJS\b"}
        for k, rx in markers.items():
            out["markers"][k] = len(re.findall(rx, data[:8 * 1024 * 1024]))
        if out["markers"]["ObjStm"]:
            out["indicators"].append(f"{out['markers']['ObjStm']} object stream(s) - objects may be compressed")

        # raw /JS strings
        for m in re.finditer(rb"/JS\s*\(", data[:8 * 1024 * 1024]):
            seg = data[m.end():m.end() + 600]
            txt = seg.decode("latin-1", "replace")
            if txt and txt not in out["javascript"] and len(out["javascript"]) < 20:
                out["javascript"].append(_clip(txt, 400))
        # streams
        pos = 0
        decode_budget = MAX_TEXT
        while pos < len(data) and out["streams"] < 200 and decode_budget > 0:
            # (?<!end) matters: after one stream, the tail "ndstream\n" must not be read as a new
            # "stream\n" header and swallow the next object (measured while wiring the PDF parser)
            m = re.search(rb"(?<!end)stream\r?\n", data[pos:min(len(data), pos + 8 * 1024 * 1024)])
            if not m:
                break
            s_start = pos + m.end()
            e = data.find(b"endstream", s_start)
            if e < 0:
                break
            blob = data[s_start:min(e, s_start + 8 * 1024 * 1024)]
            head = data[max(0, pos + m.start() - 1500):pos + m.start()]
            out["streams"] += 1
            if b"/FlateDecode" in head or b"/ASCIIHexDecode" in head or b"/ASCII85Decode" in head:
                dec = _pdf_decode_stream(head, blob)
                if dec:
                    out["decoded_streams"] += 1
                    decode_budget -= len(dec)
                    low = dec[:512 * 1024].lower()
                    interesting = any(k in low for k in (b"eval", b"app.alert", b"unescape", b"function",
                                                         b"getfield", b"launchurl", b"exportdataobject",
                                                         b"string.fromcharcode", b"this.", b"mz", b"pk\x03\x04"))
                    scan = _scan_blob(dec[:2 * 1024 * 1024])
                    if scan.get("pe") or scan.get("zip") or scan.get("elf"):
                        rec = {"stream": out["streams"], "size": len(dec), "sha256": _sha256(dec, 32)}
                        rec.update({k: v for k, v in scan.items() if v})
                        out["embedded"].append(rec)
                        out["indicators"].append("stream decodes to an embedded executable/archive")
                    if interesting or any(k in low for k in (b"javascript", b"/js", b"app.", b"this.")):
                        txt = dec[:4096].decode("latin-1", "replace")
                        if len(out["javascript"]) < 24:
                            out["javascript"].append(_clip(txt, 600))
                    for murl in re.finditer(rb"https?://[^\s\"'<>)\]]{4,200}", dec[:1024 * 1024]):
                        u = murl.group(0).decode("latin-1", "replace")
                        if u not in out["urls"] and len(out["urls"]) < 30:
                            out["urls"].append(u)
            pos = max(e + len(b"endstream"), s_start + 1)
        # raw URLs
        for m in re.finditer(rb"https?://[^\s\"'<>)\]\x00]{4,200}", data[:4 * 1024 * 1024]):
            u = m.group(0).decode("latin-1", "replace")
            if u not in out["urls"] and len(out["urls"]) < 30:
                out["urls"].append(u)
        # indicators
        if out["markers"]["JavaScript"] or out["markers"]["JS"] or out["javascript"]:
            out["indicators"].append("JavaScript present")
        if (out["markers"]["OpenAction"] or out["markers"]["AA"]) and (out["markers"]["JavaScript"] or out["javascript"]):
            out["indicators"].append("auto-executing JavaScript (/OpenAction or /AA)")
        if out["markers"]["Launch"]:
            out["indicators"].append("/Launch action present")
        if out["markers"]["EmbeddedFile"]:
            out["indicators"].append("/EmbeddedFile present (payload carrier)")
        if out["markers"]["XFA"]:
            out["indicators"].append("/XFA form present")
        if out["markers"]["Encrypt"]:
            out["indicators"].append("PDF is encrypted")
        js_blob = "\n".join(out["javascript"]).lower()
        if ("eval(" in js_blob or "unescape(" in js_blob or "string.fromcharcode" in js_blob
                or "app.alert" in js_blob or "exportdataobject" in js_blob or "launchurl" in js_blob):
            out["indicators"].append("PDF JavaScript uses eval/unescape/exportDataObject/launchURL")
        out["indicators"] = list(dict.fromkeys(out["indicators"]))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"PDF parse stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


# ------------------------------------------------------------------ script analysis
_SCRIPT_FEATURES = (
    ("encoded-command", r"(?:^|\s|['\"])[-/](?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
     "powershell -enc / encoded command"),
    ("base64-decode", r"FromBase64String|b64decode|base64\.b64decode|atob\s*\(|\[Convert\]::FromBase64String",
     "base64 decode call"),
    ("dynamic-eval", r"\b(?:IEX|Invoke-Expression)\b|\beval\s*\(|\bExecute\s*\(|\bExecuteGlobal\b",
     "dynamic evaluation"),
    ("download", r"DownloadString|DownloadFile|Net\.WebClient|URLDownloadToFile|WinHttp|Invoke-WebRequest|"
                 r"Start-BitsTransfer|certutil\s+-urlcache|bitsadmin|curl\s|wget\s",
     "download cradle"),
    ("hidden-window", r"-w(?:indowstyle)?\s+hidden|-ExecutionPolicy\s+Bypass|-nop\b|-NonInteractive",
     "hidden/evasive PowerShell flags"),
    ("js-packer", r"function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)",
     "Dean Edwards p,a,c,k,e,d packer"),
    ("char-obfuscation", r"\[char\]\s*\d|String\.fromCharCode|unescape\s*\(%|\\x[0-9a-fA-F]{2}",
     "char-code / escape obfuscation"),
    ("reverse-string", r"StrReverse|\.reverse\(\)\.join|\[::-1\]", "string reversal"),
    ("shell-exec", r"WScript\.Shell|ShellExecute|os\.system\s*\(|subprocess\.(?:run|call|Popen)|"
                   r"cmd(?:\.exe)?\s+/c|/bin/(?:ba)?sh",
     "shell / process execution"),
    ("credential-access", r"lsass|mimikatz|sekurlsa|Login Data|keychain|\bdpapi\b|\bSAM\b",
     "credential access"),
    ("persistence", r"HKCU:|HKLM:|CurrentVersion\\Run|RunOnce|schtasks|Startup\\|crontab|LaunchAgent|systemd",
     "persistence"),
    ("reverse-shell", r"nc\s+-e|bash\s+-i|/dev/tcp/|mkfifo|socat\s+exec", "reverse shell"),
    ("pipe-to-shell", r"(?:curl|wget)\s+[^|;\n]+\|\s*(?:sudo\s+)?(?:ba)?sh|base64\s+-d\s*\|\s*(?:ba)?sh",
     "download-and-execute pipe"),
    ("defense-evasion", r"Set-MpPreference|Add-MpPreference|amsi|AmsiScanBuffer|wevtutil\s+cl|"
                        r"Clear-EventLog|netsh\s+advfirewall|DisableRealtimeMonitoring",
     "defense evasion"),
)


def script_deep(data):
    """Language guess + obfuscation/behaviour feature map for scripts and text samples."""
    out = {"available": False, "language": "", "features": [], "urls": [], "note": ""}
    try:
        blob = data[:MAX_TEXT]
        if not blob:
            out["note"] = "empty"
            return out
        if blob[:2] == b"MZ" or blob[:4] in (b"\x7fELF", b"PK\x03\x04", b"%PDF") or blob[:4] == b"\xd0\xcf\x11\xe0":
            out["note"] = "binary container, not a script"
            return out
        text = blob.decode("utf-8", "replace")
        if _printable_ratio(blob[:4096]) < 0.75 and b"\x00" in blob[:4096]:
            out["note"] = "not text"
            return out
        out["available"] = True
        low = text.lower()
        # language guess
        lang = ""
        if re.search(r"-enc\b|FromBase64String|Invoke-Expression|\$PSVersionTable|Get-\w+", text, re.I) \
                or low.endswith(".ps1") or "powershell" in low[:400]:
            lang = "powershell"
        elif "<?php" in low or "eval($_" in low:
            lang = "php"
        elif re.search(r"^\s*#!.*\b(?:ba|z|k)?sh\b", text) or "#!/bin/sh" in low[:80]:
            lang = "shell"
        elif re.search(r"WScript\.|CreateObject\(|End Sub|Dim\s+\w+|ExecuteGlobal", text, re.I):
            lang = "vbs"
        elif re.search(r"\bfunction\s*\(|\bvar\s+\w+\s*=|document\.|atob\s*\(|unescape\s*\(|\.split\(", text):
            lang = "javascript"
        elif re.search(r"^\s*(?:@echo\s+off|set\s+\w+=|cmd(?:\.exe)?\s)", text, re.I | re.M):
            lang = "batch"
        elif re.search(r"^\s*(?:import\s+\w+|def\s+\w+\s*\(|from\s+\w+\s+import)", text, re.M):
            lang = "python"
        out["language"] = lang or "text"
        for name, rx, desc in _SCRIPT_FEATURES:
            try:
                hits = list(re.finditer(rx, text, re.I))
            except re.error:
                continue
            if hits:
                out["features"].append({"name": name, "count": len(hits), "desc": desc,
                                        "sample": _clip(hits[0].group(0), 100)})
        for m in re.finditer(r"https?://[^\s\"'<>)\]]{4,200}", text):
            if m.group(0) not in out["urls"] and len(out["urls"]) < 20:
                out["urls"].append(m.group(0))
    except Exception as e:  # noqa: BLE001
        out["note"] = f"script parse stopped: {type(e).__name__}: {_clip(e, 100)}"
    return out


# ------------------------------------------------------------------ carving: embedded, base64, compressed, XOR
_XOR_NEEDLES = (b"http://", b"https://", b"VirtualAlloc", b"kernel32", b"powershell", b"This program",
                b"cmd.exe", b"/bin/sh", b"PE\x00\x00", b"MZ\x90\x00")


def _find_embedded_pe(data, limit=8):
    out = []
    start = 0
    while len(out) < limit:
        off = data.find(b"MZ", start)
        if off < 0 or off + 0x40 > len(data):
            break
        ef = int.from_bytes(data[off + 0x3C:off + 0x40], "little")
        if 0x40 <= ef <= 0x10000 and off + ef + 6 <= len(data) and data[off + ef:off + ef + 4] == b"PE\x00\x00":
            machine = int.from_bytes(data[off + ef + 4:off + ef + 6], "little")
            if machine in (0x14C, 0x8664, 0xAA64, 0x1C0, 0x1C4, 0x200):
                out.append({"offset": off, "machine": hex(machine)})
                start = off + ef + 6
                continue
        start = off + 2
    return out


def _xor_candidates(data, limit=5):
    """Recover single-byte XOR keys by searching for known plaintext needles under each key."""
    parts = [(0, data[:512 * 1024])]
    if len(data) > 1024 * 1024:
        mid = len(data) // 2
        parts.append((mid, data[mid:mid + 256 * 1024]))
    scores = {}
    for key in range(1, 256):
        hits = []
        score = 0
        for needle in _XOR_NEEDLES:
            x = bytes(b ^ key for b in needle)
            found_any = False
            for base, part in parts:
                pos = part.find(x)
                if pos < 0:
                    continue
                n = part.count(x[:min(8, len(x))]) if len(x) >= 8 else 1
                score += (len(needle) - 2) + min(n, 5)
                hits.append({"needle": needle.decode("latin-1"), "offset": base + pos})
                found_any = True
                break
            if found_any:
                continue
        if score >= 5 and hits:
            scores[key] = (score, hits)
    out = []
    for key, (score, hits) in sorted(scores.items(), key=lambda kv: -kv[1][0])[:limit]:
        off = hits[0]["offset"]
        seg = data[max(0, off - 32):off + 200]
        dec = bytes(b ^ key for b in seg)
        runs = _ascii_runs(dec, 4, 40)
        preview = max((s for _, s in runs), key=len) if runs else ""
        out.append({"key": hex(key), "score": score, "evidence": hits[:4], "preview": _clip(preview, 160)})
    return out


def carve(data):
    """Carve embedded objects, decode base64/zlib/gzip, and recover single-byte XOR keys."""
    out = {"embedded": [], "base64": [], "compressed": [], "xor": [], "deflated_pe": []}
    try:
        for rec in _find_embedded_pe(data):
            rec["type"] = "pe"
            out["embedded"].append(rec)
        for typ, sig, skip0 in (("elf", b"\x7fELF", True), ("zip", b"PK\x03\x04", True),
                                ("pdf", b"%PDF-", True)):
            start = 1 if skip0 else 0
            while len(out["embedded"]) < 20:
                off = data.find(sig, start)
                if off < 0:
                    break
                if not (off == 0 and skip0):
                    out["embedded"].append({"type": typ, "offset": off})
                start = off + max(1, len(sig))
        # compressed payloads
        for sig, kind in ((b"\x1f\x8b\x08", "gzip"), (b"\x78\x9c", "zlib"), (b"\x78\xda", "zlib")):
            start = 0
            found = 0
            while found < 4:
                off = data.find(sig, start)
                if off < 0:
                    break
                try:
                    if kind == "gzip":
                        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    else:
                        d = zlib.decompressobj()
                    blob = d.decompress(data[off:off + 2 * 1024 * 1024], 2 * 1024 * 1024)
                    if len(blob) >= 32:
                        rec = {"offset": off, "type": kind, "size": len(blob), "sha256": _sha256(blob, 32),
                               "printable": round(_printable_ratio(blob[:4096]), 2),
                               "magic": "pe" if blob[:2] == b"MZ" else ("elf" if blob[:4] == b"\x7fELF" else "")}
                        out["compressed"].append(rec)
                        if rec["magic"] == "pe":
                            out["deflated_pe"].append(rec)
                        found += 1
                except Exception:
                    pass
                start = off + 2
        # base64 literals
        seen = set()
        for m in re.finditer(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])", data[:4 * 1024 * 1024]):
            tok = m.group(1)
            if len(tok) > 200000 or tok in seen:
                continue
            seen.add(tok)
            pad = tok + b"=" * (-len(tok) % 4)
            try:
                raw = base64.b64decode(pad, validate=False)
            except (binascii.Error, ValueError):
                continue
            if len(raw) < 16:
                continue
            magic = ("pe" if raw[:2] == b"MZ" else "elf" if raw[:4] == b"\x7fELF"
                     else "zip" if raw[:4] == b"PK\x03\x04" else "")
            pr = _printable_ratio(raw[:4096])
            if not magic and pr < 0.85:
                continue
            head = (raw[:120].decode("utf-8", "replace") if pr >= 0.6
                    else (raw[:24].hex() if magic else ""))
            out["base64"].append({"offset": m.start(), "decoded": len(raw), "magic": magic,
                                  "sha256": _sha256(raw, 32), "head": _clip(head, 120)})
            if len(out["base64"]) >= 12:
                break
        out["xor"] = _xor_candidates(data)
    except Exception:
        pass
    return out


# ------------------------------------------------------------------ MITRE ATT&CK mapping
_ATTACK = (
    ("T1055", "Process Injection",
     ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC",
      "SetThreadContext", "NtMapViewOfSection", "RtlCreateUserThread", "NtWriteVirtualMemory",
      "VirtualAlloc", "VirtualProtect")),
    ("T1059", "Command and Scripting Interpreter",
     ("powershell", "cmd.exe", "wscript", "cscript", "cmd /c", "/bin/sh", "bash -i", "os.system",
      "subprocess", "CreateProcess", "WinExec", "ShellExecute", "WScript.Shell", "-enc")),
    ("T1059.001", "PowerShell",
     ("powershell", "-enc", "FromBase64String", "Invoke-Expression", "IEX", "DownloadString")),
    ("T1547", "Boot or Logon Autostart Execution",
     ("CurrentVersion\\Run", "RunOnce", "Startup\\", "LaunchAgent", "crontab", ".bashrc", "systemd")),
    ("T1053", "Scheduled Task/Job", ("schtasks", "at.exe", "crontab", "systemd-timer", "schtasks /create")),
    ("T1543", "Create or Modify System Process",
     ("CreateService", "sc create", "systemctl enable", "OpenSCManager")),
    ("T1112", "Modify Registry", ("RegSetValue", "reg add", "HKLM\\", "HKCU\\")),
    ("T1071", "Application Layer Protocol",
     ("http://", "https://", "WinHttp", "InternetOpen", "URLDownloadToFile", "HttpSendRequest",
      "WinHttpSendRequest")),
    ("T1105", "Ingress Tool Transfer",
     ("URLDownloadToFile", "DownloadString", "DownloadFile", "certutil -urlcache", "bitsadmin",
      "Invoke-WebRequest", "wget ", "curl ")),
    ("T1003", "OS Credential Dumping",
     ("lsass", "mimikatz", "sekurlsa", "Login Data", "dpapi", "SAM\\", "keychain", "vault")),
    ("T1486", "Data Encrypted for Impact",
     ("CryptEncrypt", "AES", "ChaCha", "vssadmin", ".locked", "README.txt", "your files", "bitcoin")),
    ("T1056", "Input Capture",
     ("GetAsyncKeyState", "SetWindowsHookEx", "keylog", "clipboard", "screenshot", "BitBlt")),
    ("T1115", "Clipboard Data", ("GetClipboardData", "OpenClipboard", "SetClipboardData")),
    ("T1497", "Virtualization/Sandbox Evasion",
     ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "vmware",
      "virtualbox", "vbox", "qemu", "sbiedll", "cpuid", "rdtsc", "GetTickCount", "sleep(")),
    ("T1027", "Obfuscated Files or Information",
     ("-enc", "FromBase64String", "base64", "eval(", "p,a,c,k,e,d", "StrReverse", "[char]",
      "packed", "obfuscated", "high entropy")),
    ("T1140", "Deobfuscate/Decode Files or Information",
     ("FromBase64String", "base64 decode", "FromBase64", "unpacked", "decoded")),
    ("T1082", "System Information Discovery",
     ("GetComputerName", "GetUserName", "GetSystemInfo", "whoami", "ipconfig", "uname", "hostname")),
    ("T1021", "Remote Services", ("PsExec", "net use", "Win32_Process", "SMB", "admin$")),
    ("T1057", "Process Discovery",
     ("CreateToolhelp32Snapshot", "Process32First", "EnumProcesses", "tasklist", "ps ") ),
    ("T1012", "Query Registry",
     ("RegOpenKey", "RegQueryValue", "RegQueryValueEx")),
    ("T1222", "File and Directory Permissions Modification",
     ("chmod", "attrib", "icacls", "chmod +x")),
    ("T1204", "User Execution",
     ("AutoOpen", "Document_Open", "Workbook_Open", "Auto_Open", "macro", "docm", "xlsm", "lnk")),
    ("T1106", "Native API",
     ("LoadLibrary", "GetProcAddress", "LdrLoadDll", "NtCreateSection")),
    ("T1562", "Impair Defenses",
     ("AmsiScanBuffer", "amsi.dll", "Set-MpPreference", "netsh advfirewall", "wevtutil cl",
      "Clear-EventLog")),
    ("T1070", "Indicator Removal",
     ("wevtutil cl", "Clear-EventLog", "del /f", "self-delete", "unlink")),
    ("T1134", "Access Token Manipulation",
     ("AdjustTokenPrivileges", "OpenProcessToken", "DuplicateToken", "ImpersonateLoggedOnUser")),
    ("T1087", "Account Discovery", ("net user", "/etc/passwd", "GetUserName", "whoami")),
    ("T1620", "Reflective Code Loading",
     ("VirtualAlloc", "VirtualProtect", "CreateThread", "reflective", "ReflectiveLoader")),
)


def attack_map(capabilities=None, imports=None, text="", extra=None, kind=""):
    """Map observed evidence to MITRE ATT&CK techniques. Indicator-based, not a verdict."""
    chunks = []
    for cap in capabilities or []:
        if isinstance(cap, dict):
            chunks.append(str(cap.get("behaviour", "")))
            chunks.extend(str(x) for x in (cap.get("evidence") or []))
    for entry in imports or []:
        if isinstance(entry, dict):
            chunks.extend(str(x) for x in (entry.get("functions") or []))
            chunks.append(str(entry.get("dll", "")))
        elif isinstance(entry, str):
            chunks.append(entry)
    chunks.extend(str(x) for x in (extra or []))
    chunks.append(str(text or "")[:2 * 1024 * 1024])
    hay = "\n".join(chunks).lower()
    out = []
    for tid, name, needles in _ATTACK:
        hits = []
        for n in needles:
            if n.lower() in hay and n not in hits:
                hits.append(n)
        if hits:
            out.append({"id": tid, "name": name, "evidence": hits[:6],
                        "confidence": "high" if len(hits) >= 3 else ("medium" if len(hits) == 2 else "low")})
    return out[:24]


# ------------------------------------------------------------------ risk score (a lead, not a verdict)
def _deep_indicators(detail):
    out = []
    for key in ("pe_deep", "elf_deep", "apk", "office", "pdf", "macho"):
        obj = detail.get(key) or {}
        if isinstance(obj, dict):
            out.extend(str(x) for x in (obj.get("indicators") or []))
            if key == "macho":
                for sl in obj.get("slices") or []:
                    out.extend(str(x) for x in (sl.get("indicators") or []))
    return out


def risk_assess(detail, identify=None, attack=None, yara=None):
    """Deterministic 0-100 indicator score with reasons. NOT a malware verdict."""
    score = 0
    reasons = []

    def add(points, why):
        nonlocal score
        if points:
            score += points
            reasons.append({"points": points, "why": why})

    ident = identify or {}
    kind = ident.get("kind", "")
    caps = detail.get("capabilities") or []
    import_names = set()
    for entry in ((detail.get("pe") or {}).get("imports") or (detail.get("pe_deep") or {}).get("imports") or []):
        if isinstance(entry, dict):
            for fn in entry.get("functions") or []:
                import_names.add(str(fn).lower())
    weights = {"defence-evasion": 8, "c2": 8, "persistence": 8, "credential-access": 10,
               "ransomware": 12, "loader": 6, "execution": 4, "lateral": 6, "collection": 6,
               "discovery": 2}
    for cap in caps:
        nm = cap.get("behaviour") if isinstance(cap, dict) else str(cap)
        ev = [str(x) for x in ((cap.get("evidence") or []) if isinstance(cap, dict) else [])]
        if kind in ("text", "script", "data"):
            strength = 1.0
        elif any(e.lower() in import_names or e.lower().rstrip("aw") in {n.rstrip("aw") for n in import_names}
                 for e in ev):
            strength = 1.0
        elif len(ev) >= 2:
            strength = 0.5
        else:
            strength = 0.25
        add(int(round(weights.get(nm, 2) * strength)), f"behaviour evidence: {nm}"
            + (f" ({', '.join(ev[:3])})" if ev else ""))
    unpacked = detail.get("unpacked") or []
    if unpacked:
        add(min(12, 6 + 2 * len(unpacked)), f"{len(unpacked)} decoded obfuscation layer(s)")
    atk = attack if attack is not None else (detail.get("attack") or [])
    if atk:
        add(min(10, len(atk) * 2), f"{len(atk)} ATT&CK technique(s) matched")
    pe = detail.get("pe_deep") or {}
    if pe.get("available"):
        if pe.get("packed_hints"):
            add(8, "PE packing hints: " + "; ".join(pe["packed_hints"][:2]))
        if pe.get("overlay"):
            ov = pe["overlay"]
            add(8 if ov.get("magic") in ("pe", "zip", "elf") else 3, "PE overlay: " + str(ov.get("size")) + " bytes")
        if pe.get("tls", {}).get("callback_count"):
            add(4, "TLS callbacks")
        if pe.get("resources_summary", {}).get("has_embedded_pe"):
            add(10, "embedded PE in PE resources")
        if pe.get("certificates", {}).get("present"):
            add(-3, "Authenticode certificate table present")
        for ind in pe.get("indicators") or []:
            if ("writable AND executable" in ind or "entry point" in ind or "embedded" in ind
                    or "checksum" in ind or "uiAccess" in ind or "requireAdministrator" in ind
                    or "uiAccess" in ind):
                add(4, "PE: " + ind)
        if pe.get("imports") and sum(x.get("count", 0) for x in pe["imports"]) < 6 and len(ident.get("size", 0) or "") >= 0:
            add(3, "very few imports")
    el = detail.get("elf_deep") or {}
    if el.get("available"):
        add(len(el.get("packed_hints") or []) * 5, "ELF packing hints")
        for ind in el.get("indicators") or []:
            if "W+X" in ind or "executable stack" in ind or "suspicious imported" in ind:
                add(4, "ELF: " + ind)
    apk = detail.get("apk") or {}
    if apk.get("available"):
        for ind in apk.get("indicators") or []:
            if "accessibility" in ind or "device admin" in ind:
                add(10, "APK: " + ind)
            elif "exported component" in ind:
                add(6, "APK: " + ind)
            elif "debuggable" in ind:
                add(5, "APK: " + ind)
            elif "powerful permission" in ind or "embedded" in ind:
                add(5, "APK: " + ind)
            elif "allowBackup" in ind or "cleartext" in ind or "dangerous permissions" in ind:
                add(3, "APK: " + ind)
    off = detail.get("office") or {}
    if off.get("available"):
        if off.get("dde"):
            add(12, "Office DDE/DDEAUTO field instruction")
        if off.get("macros"):
            add(6, "Office VBA project present")
        if off.get("external_rels"):
            add(5, f"{len(off['external_rels'])} external Office relationship(s)")
        for rec in off.get("embedded") or []:
            if rec.get("pe"):
                add(10, "embedded PE in Office object")
        if off.get("attached_template"):
            add(5, "Office attachedTemplate")
        for ind in off.get("indicators") or []:
            if "Equation.3" in ind or "Ole10Native" in ind or "altChunk" in ind or "RTF object" in ind:
                add(5, "Office: " + ind)
    pdf = detail.get("pdf") or {}
    if pdf.get("available"):
        inds = " | ".join(pdf.get("indicators") or [])
        if "auto-executing" in inds:
            add(10, "PDF auto-executing JavaScript")
        elif "JavaScript present" in inds:
            add(5, "PDF JavaScript")
        if "eval/unescape" in inds:
            add(5, "PDF JavaScript obfuscation")
        if "/Launch" in inds:
            add(6, "PDF /Launch action")
        if "EmbeddedFile" in inds:
            add(5, "PDF embedded file")
        if "encrypted" in inds:
            add(2, "PDF encrypted")
    sc = detail.get("script") or {}
    if sc.get("available"):
        fnames = {f["name"] for f in sc.get("features") or []}
        if "reverse-shell" in fnames:
            add(10, "script: reverse shell")
        if "credential-access" in fnames:
            add(8, "script: credential access")
        if "download" in fnames or "pipe-to-shell" in fnames:
            add(6, "script: download cradle")
        if "shell-exec" in fnames:
            add(4, "script: shell execution")
        if "persistence" in fnames:
            add(5, "script: persistence")
        if "encoded-command" in fnames or "base64-decode" in fnames:
            add(4, "script: encoded command/base64")
        for f in sc.get("features") or []:
            if f["name"] in ("js-packer", "char-obfuscation", "reverse-string", "defense-evasion"):
                add(3, "script obfuscation: " + f["name"])
    car = detail.get("carve") or {}
    if car.get("xor"):
        add(6, "single-byte XOR key recovered: " + ", ".join(x["key"] for x in car["xor"][:2]))
    if car.get("embedded"):
        if any(e.get("type") == "pe" for e in car["embedded"]):
            add(6, "embedded PE carved from the file")
        add(2, f"{len(car['embedded'])} embedded object(s) carved")
    if car.get("deflated_pe"):
        add(8, "compressed stream inflates to a PE")
    io = detail.get("iocs") or {}
    if io.get("btc") or io.get("eth"):
        add(3, "crypto-wallet indicators present")
    if io.get("ips"):
        add(2, "IP indicators present")
    if io.get("urls"):
        add(1, "URL indicators present")
    y = yara if yara is not None else (detail.get("yara") or {})
    matches = [m for m in (y.get("matches") or []) if not m.startswith("gnoc_crypto")]
    if matches:
        add(min(12, len(matches) * 4), f"YARA matches: {', '.join(matches[:4])}")
    score = max(0, min(100, score))
    level = ("likely-malicious" if score >= 70 else "suspicious" if score >= 40 else
             "unusual" if score >= 15 else "no strong malicious indicators")
    # strongest reasons first
    reasons.sort(key=lambda r: -r["points"])
    return {"score": score, "level": level, "reasons": reasons[:12],
            "note": "static indicator score, not a verdict; every item is a lead to verify"}


# ------------------------------------------------------------------ builtin YARA rules
def default_yara_rules():
    """Curated small rule set, run when the caller supplies none. Matches are leads, not verdicts."""
    return r'''
rule gnoc_encoded_powershell
{
    strings:
        $a = "-enc" nocase
        $b = "-encodedcommand" nocase
        $c = "/enc" nocase
        $d = "FromBase64String" nocase
        $e = "Invoke-Expression" nocase
    condition:
        any of them
}

rule gnoc_upx_packer
{
    strings:
        $a = "UPX!"
        $b = "UPX0"
        $c = "UPX1"
    condition:
        2 of them
}

rule gnoc_process_injection
{
    strings:
        $a = "VirtualAllocEx"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
        $d = "NtUnmapViewOfSection"
    condition:
        any of them
}

rule gnoc_credential_dump
{
    strings:
        $a = "lsass" nocase
        $b = "sekurlsa" nocase
        $c = "mimikatz" nocase
        $d = "CryptUnprotectData"
    condition:
        any of them
}

rule gnoc_ransomware_note
{
    strings:
        $a = "your files" nocase
        $b = "bitcoin" nocase
        $c = "README.txt"
        $d = ".locked"
        $e = "vssadmin" nocase
    condition:
        2 of them
}

rule gnoc_reverse_shell
{
    strings:
        $a = "/bin/sh"
        $b = "nc -e"
        $c = "bash -i"
        $d = "/dev/tcp/"
        $e = "mkfifo"
    condition:
        2 of them
}

rule gnoc_office_autoexec
{
    strings:
        $a = "AutoOpen"
        $b = "Document_Open"
        $c = "Workbook_Open"
        $d = "CreateObject"
        $e = "DDEAUTO" nocase
    condition:
        any of them
}

rule gnoc_download_cradle
{
    strings:
        $a = "URLDownloadToFile"
        $b = "DownloadString"
        $c = "DownloadFile"
        $d = "WinHttpSendRequest"
        $e = "certutil" nocase
    condition:
        any of them
}

rule gnoc_anti_debug
{
    strings:
        $a = "IsDebuggerPresent"
        $b = "CheckRemoteDebuggerPresent"
        $c = "NtQueryInformationProcess"
        $d = "SbieDll.dll" nocase
    condition:
        2 of them
}

rule gnoc_linux_dropper
{
    strings:
        $a = "chmod +x"
        $b = "/tmp/"
        $c = "curl "
        $d = "wget "
        $e = "/dev/shm/"
    condition:
        3 of them
}

rule gnoc_web_shell
{
    strings:
        $a = "eval($_POST"
        $b = "eval($_GET"
        $c = "base64_decode($_"
        $d = "eval($_REQUEST"
    condition:
        any of them
}
'''


# ------------------------------------------------------------------ recursive disassembly overview
def _op_mem_va(op_str, next_ip, is64):
    """Memory address referenced by a capstone Intel-syntax operand, when it is static."""
    if not op_str:
        return None
    m = re.search(r"\[rip\s*(?:([+-])\s*0x([0-9a-fA-F]+))?\s*\]", op_str)
    if m:
        disp = 0
        if m.group(1) and m.group(2):
            disp = int(m.group(2), 16)
            if m.group(1) == "-":
                disp = -disp
        return next_ip + disp
    m = re.search(r"\[(0x[0-9a-fA-F]+)\]", op_str)
    if m:
        return int(m.group(1), 16)
    return None


def _direct_target(op_str, mnemonic):
    s = (op_str or "").strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return int(s, 16)
    if re.fullmatch(r"-?0x[0-9a-fA-F]+", s):
        return int(s, 16) & 0xFFFFFFFFFFFFFFFF
    m = re.match(r"^(0x[0-9a-fA-F]+)\b", s)
    if m and mnemonic.lower() not in ("lea", "mov", "pop"):
        return int(m.group(1), 16)
    return None


def _extract_string_at(read, va, cap=160):
    try:
        blob = read(va, cap)
        if not blob:
            return ""
        # UTF-16LE detection: every second byte is NUL for ASCII content
        if len(blob) >= 8 and blob[1:8:2] == b"\x00\x00\x00\x00" and blob[0] != 0:
            txt = blob.decode("utf-16-le", "ignore").split("\x00", 1)[0]
        else:
            end = blob.find(b"\x00")
            if end >= 0:
                blob = blob[:end]
            txt = blob.decode("ascii", "replace")
        if len(txt) < 4:
            return ""
        if sum(1 for c in txt if 32 <= ord(c) < 127 or c in "\t\r\n") < len(txt) * 0.9:
            return ""
        return txt
    except Exception:
        return ""


def code_overview(data, kind, pe=None, elf=None, max_ins=8000, max_blocks=400, timeout=4.0):
    """Bounded recursive disassembly from the entry point: blocks, calls, APIs, string refs."""
    out = {"available": False, "note": "", "insns": 0, "blocks": 0, "functions": 0,
           "calls": [], "api_calls": [], "strings": [], "suspicious": [], "syscalls": [],
           "indirect_calls": 0, "indirect_jumps": 0, "arch": "", "entry": "", "truncated": False}
    try:
        import capstone
    except Exception:
        out["note"] = "capstone not installed"
        return out
    try:
        image_base, entry, arch, is64, read, is_exec, iat_map = 0, 0, "", True, None, None, {}
        if kind == "pe":
            try:
                import pefile
            except Exception:
                out["note"] = "pefile not installed"
                return out
            try:
                p = pefile.PE(data=data, fast_load=False)
            except Exception as e:  # noqa: BLE001
                out["note"] = f"PE parse failed ({type(e).__name__})"
                return out
            image_base = int(p.OPTIONAL_HEADER.ImageBase or 0)
            entry = image_base + int(p.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
            machine = int(p.FILE_HEADER.Machine or 0)
            arch = "x86-64" if machine == 0x8664 else "x86" if machine == 0x14C else "arm64" if machine == 0xAA64 else ""
            is64 = machine in (0x8664, 0xAA64)
            secs = []
            for s in getattr(p, "sections", []) or []:
                va = int(s.VirtualAddress or 0)
                size = max(int(s.Misc_VirtualSize or 0), int(s.SizeOfRawData or 0), 1)
                secs.append((va, size, int(s.PointerToRawData or 0), bool(int(s.Characteristics or 0) & 0x20000000)))

            def _read(va, n):
                rva = va - image_base
                if rva < 0:
                    return b""
                for sva, ssize, ptr, _x in secs:
                    if sva <= rva < sva + ssize:
                        off = ptr + (rva - sva)
                        return data[off:off + n]
                if rva < 0x1000:
                    return data[rva:rva + n]
                return b""

            def _is_exec(va):
                rva = va - image_base
                for sva, ssize, _ptr, ex in secs:
                    if sva <= rva < sva + ssize:
                        return ex
                return False

            read, is_exec = _read, _is_exec
            try:
                for entry_imp in getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []:
                    dll = entry_imp.dll.decode("ascii", "replace") if isinstance(entry_imp.dll, bytes) else str(entry_imp.dll)
                    for imp in entry_imp.imports or []:
                        nm = (imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name or f"ord_{imp.ordinal}"))
                        iat_map[int(imp.address or 0)] = f"{dll}!{nm}"
            except Exception:
                pass
        elif kind == "elf":
            try:
                from elftools.elf.elffile import ELFFile
                e = ELFFile(io.BytesIO(data))
            except Exception as ex:  # noqa: BLE001
                out["note"] = f"ELF parse failed ({type(ex).__name__})"
                return out
            entry = int(e.header.get("e_entry", 0) or 0)
            em = str(e.header.get("e_machine", ""))
            arch = {"EM_X86_64": "x86-64", "EM_386": "x86", "EM_AARCH64": "arm64", "EM_ARM": "arm"}.get(em, "")
            is64 = e.elfclass == 64
            segs = []
            for seg in e.iter_segments():
                if seg.header.p_type == "PT_LOAD":
                    segs.append((int(seg.header.p_vaddr), int(seg.header.p_memsz),
                                 int(seg.header.p_offset), bool(int(seg.header.p_flags or 0) & 1)))

            def _read(va, n):
                for sva, ssize, ptr, _x in segs:
                    if sva <= va < sva + ssize:
                        off = ptr + (va - sva)
                        return data[off:off + n]
                return b""

            def _is_exec(va):
                for sva, ssize, _ptr, ex in segs:
                    if sva <= va < sva + ssize:
                        return ex
                return False

            read, is_exec = _read, _is_exec
        else:
            out["note"] = "code overview supports PE and ELF"
            return out
        if not arch or not entry:
            out["note"] = "architecture not supported or no entry point"
            return out

        if arch in ("x86-64", "x86"):
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if arch == "x86-64" else capstone.CS_MODE_32)
        else:
            if not hasattr(capstone, "CS_ARCH_ARM64"):
                out["note"] = "capstone has no ARM64 support in this build"
                return out
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        md.detail = False
        out["available"] = True
        out["arch"] = arch
        out["entry"] = hex(entry)

        seen = set()
        work = [(entry, 0)]
        functions = {entry}
        t0 = time.time()
        insns = blocks = 0
        calls, api_counts, str_refs, susp, syscalls = [], {}, [], [], []
        indirect_calls = indirect_jumps = 0
        while work and insns < max_ins and blocks < max_blocks:
            if time.time() - t0 > timeout:
                out["truncated"] = True
                break
            va, depth = work.pop(0)
            if depth > 10:
                continue
            blocks += 1
            steps = 0
            while steps < 160 and insns < max_ins:
                if va in seen:
                    break
                buf = read(va, 16)
                if not buf:
                    break
                try:
                    ins = next(md.disasm(buf, va, count=1), None)
                except Exception:
                    ins = None
                if ins is None:
                    break
                seen.add(va)
                insns += 1
                steps += 1
                mn = ins.mnemonic.lower()
                op = ins.op_str or ""
                nxt = va + ins.size
                if mn in ("cpuid", "rdtsc", "rdtscp", "int", "int3", "into", "syscall", "sysenter",
                          "icebp", "in", "out", "winexec"):
                    susp.append({"addr": hex(va), "mnemonic": mn, "op": _clip(op, 60)})
                    if mn in ("syscall", "sysenter", "int"):
                        syscalls.append({"addr": hex(va), "mnemonic": mn, "op": op})
                mem_va = _op_mem_va(op, nxt, is64) if arch in ("x86-64", "x86") else None
                if mem_va is not None:
                    api = iat_map.get(mem_va)
                    if api and mn in ("call", "jmp"):
                        api_counts[api] = api_counts.get(api, 0) + 1
                        calls.append({"from": hex(va), "to": hex(mem_va), "api": api})
                    elif mn in ("lea", "mov", "push", "cmp"):
                        s = _extract_string_at(read, mem_va)
                        if s and len(s) >= 4 and not any(r["target"] == hex(mem_va) for r in str_refs):
                            if len(str_refs) < 120:
                                str_refs.append({"addr": hex(va), "target": hex(mem_va), "string": s[:160]})
                is_branch = False
                if mn in ("call", "bl") or mn.startswith("call"):
                    tgt = _direct_target(op, mn)
                    if tgt is not None and tgt != 0:
                        calls.append({"from": hex(va), "to": hex(tgt)})
                        if is_exec(tgt):
                            functions.add(tgt)
                            if len(work) < 500:
                                work.append((tgt, depth + 1))
                    elif mem_va is not None and mem_va in iat_map:
                        pass
                    else:
                        indirect_calls += 1
                elif mn in ("jmp", "b", "br") or mn.startswith("jmp"):
                    tgt = _direct_target(op, mn)
                    if tgt is not None and is_exec(tgt):
                        if len(work) < 500:
                            work.append((tgt, depth))
                    else:
                        indirect_jumps += 1
                    is_branch = True
                elif mn.startswith("j") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                    tgt = _direct_target(op, mn)
                    if tgt is not None and is_exec(tgt) and len(work) < 500:
                        work.append((tgt, depth))
                elif mn in ("ret", "retq", "bx", "blr", "hlt") or mn.startswith(("ud2", "int3")):
                    is_branch = True
                if is_branch:
                    break
                va = nxt
            if steps >= 160 and va not in seen and is_exec(va) and len(work) < 500:
                work.append((va, depth))
        elapsed = round(time.time() - t0, 2)
        out.update({"insns": insns, "blocks": blocks, "functions": len(functions),
                    "calls": calls[:200], "api_calls": [{"api": k, "count": v} for k, v in
                                                        sorted(api_counts.items(), key=lambda kv: -kv[1])][:60],
                    "strings": str_refs[:80], "suspicious": susp[:30], "syscalls": syscalls[:20],
                    "indirect_calls": indirect_calls, "indirect_jumps": indirect_jumps,
                    "seconds": elapsed})
        if insns >= max_ins or blocks >= max_blocks:
            out["truncated"] = True
    except Exception as e:  # noqa: BLE001
        out["note"] = f"code overview stopped: {type(e).__name__}: {_clip(e, 120)}"
    return out


# ------------------------------------------------------------------ rendering
def _fmt_list(items, cap=8, sep=", "):
    items = [str(x) for x in (items or [])]
    return sep.join(items[:cap]) + (" …" if len(items) > cap else "")


def summary_lines(detail, identify=None):
    """Short lines for the /re terminal display and tool output."""
    lines = []
    risk = detail.get("risk") or {}
    if risk:
        top = "; ".join(r["why"] for r in (risk.get("reasons") or [])[:3])
        lines.append(f"risk: {risk.get('level')} {risk.get('score')}/100" + (f" ({_clip(top, 140)})" if top else ""))
    atk = detail.get("attack") or []
    if atk:
        lines.append("ATT&CK: " + ", ".join(f"{a['id']} {a['name']}" for a in atk[:6])
                     + (f" (+{len(atk) - 6})" if len(atk) > 6 else ""))
    pe = detail.get("pe_deep") or {}
    if pe.get("available"):
        bits = []
        if pe.get("pdb"):
            bits.append(f"pdb {_clip(pe['pdb'], 80)}")
        if pe.get("tls", {}).get("callback_count"):
            bits.append(f"tls callbacks {pe['tls']['callback_count']}")
        if pe.get("overlay"):
            bits.append(f"overlay {pe['overlay'].get('size')}b")
        if pe.get("resources_summary", {}).get("has_embedded_pe"):
            bits.append("embedded PE in resource")
        if pe.get("packed_hints"):
            bits.append("packing: " + pe["packed_hints"][0])
        if bits:
            lines.append("PE deep: " + "; ".join(bits))
    el = detail.get("elf_deep") or {}
    if el.get("available"):
        h = el.get("hardening") or {}
        lines.append("ELF deep: " + ", ".join(f"{k}={v}" for k, v in h.items())
                     + (f"; {len(el.get('suspicious_imports') or [])} suspicious imports" if el.get("suspicious_imports") else ""))
    mo = detail.get("macho") or {}
    if mo.get("available"):
        lines.append(f"Mach-O: {len(mo.get('slices', []))} slice(s)"
                     + (f", {mo['slices'][0].get('cpu')}" if mo.get("slices") else ""))
    ap = detail.get("apk") or {}
    if ap.get("available"):
        man = ap.get("manifest") or {}
        comps = man.get("components") or []
        lines.append(f"APK: {man.get('package') or '?'} v{man.get('version_name') or man.get('version_code') or '?'} "
                     f"({len(comps)} components, {len(man.get('exported_no_permission') or [])} exported no-perm"
                     + (", debuggable" if any('debuggable' in i for i in ap.get('indicators') or []) else "") + ")")
    of = detail.get("office") or {}
    if of.get("available"):
        bits = [f"{of.get('kind')}"]
        if of.get("external_rels"):
            bits.append(f"{len(of['external_rels'])} external rel")
        if of.get("dde"):
            bits.append(f"{len(of['dde'])} DDE")
        if of.get("macros"):
            bits.append(f"{len(of['macros'])} macro part")
        if of.get("embedded"):
            bits.append(f"{len(of['embedded'])} embedded object")
        lines.append("Office: " + ", ".join(bits))
    pdf = detail.get("pdf") or {}
    if pdf.get("available"):
        bits = [f"{pdf.get('objects', 0)} objects", f"{pdf.get('decoded_streams', 0)} decoded stream(s)"]
        if pdf.get("javascript"):
            bits.append(f"{len(pdf['javascript'])} JS block(s)")
        if (pdf.get("markers") or {}).get("Launch"):
            bits.append("/Launch")
        if (pdf.get("markers") or {}).get("EmbeddedFile"):
            bits.append("/EmbeddedFile")
        lines.append("PDF: " + ", ".join(bits))
    sc = detail.get("script") or {}
    if sc.get("available"):
        feats = sc.get("features") or []
        lines.append(f"script: {sc.get('language')}" + (f", {len(feats)} behaviour feature(s): "
                                                       + _fmt_list([f['name'] for f in feats], 6) if feats else ""))
    car = detail.get("carve") or {}
    cbits = []
    if car.get("embedded"):
        cbits.append(f"{len(car['embedded'])} embedded object(s)")
    if car.get("compressed"):
        cbits.append(f"{len(car['compressed'])} compressed stream(s)")
    if car.get("base64"):
        cbits.append(f"{len(car['base64'])} base64 blob(s)")
    if car.get("xor"):
        cbits.append("xor key(s) " + _fmt_list([x["key"] for x in car["xor"]], 3))
    if cbits:
        lines.append("carve: " + "; ".join(cbits))
    co = detail.get("code") or {}
    if co.get("available"):
        lines.append(f"code: {co.get('insns')} insns, {co.get('blocks')} blocks, "
                     f"{len(co.get('api_calls') or [])} imported API call(s), "
                     f"{len(co.get('strings') or [])} string reference(s)")
    return lines


def sections_md(detail):
    """Markdown sections for the deep evidence, appended to report_md()."""
    L = []
    risk = detail.get("risk") or {}
    if risk:
        L += ["", "## risk (indicator score, not a verdict)",
              f"- **{risk.get('level')}** — {risk.get('score')}/100",
              f"- {risk.get('note')}"]
        for r in risk.get("reasons") or []:
            L.append(f"  - +{r['points']}: {r['why']}")
    atk = detail.get("attack") or []
    if atk:
        L += ["", "## MITRE ATT&CK (evidence-based)", "| technique | name | evidence | confidence |",
              "|---|---|---|---|"]
        for a in atk:
            L.append(f"| {a['id']} | {a['name']} | {_clip(', '.join(a['evidence']), 120)} | {a['confidence']} |")

    pe = detail.get("pe_deep") or {}
    if pe.get("available"):
        L += ["", "## pe deep",
              f"- machine: {pe.get('machine')} ({pe.get('machine_hex')})  dll: {pe.get('is_dll')}",
              f"- compile time: {pe.get('timestamp_iso')}",
              f"- characteristics: {_fmt_list(pe.get('dll_characteristics'), 12)}",
              f"- checksum: {pe.get('checksum', {}).get('stored')} (computed {pe.get('checksum', {}).get('computed')})",
              f"- imphash: {pe.get('imphash')}  authenticode table: {pe.get('authenticode')}"]
        if pe.get("pdb"):
            L.append(f"- PDB: `{pe['pdb']}`")
        if pe.get("tls", {}).get("callbacks"):
            L.append(f"- TLS callbacks: {_fmt_list(pe['tls']['callbacks'], 8)}")
        if pe.get("version_info"):
            L.append("- version: " + "; ".join(f"{k}={v}" for k, v in list(pe["version_info"].items())[:8]))
        if pe.get("manifest"):
            L.append("- manifest: " + "; ".join(f"{k}={v}" for k, v in pe["manifest"].items()))
        if pe.get("sections"):
            L += ["", "| section | va | vsize | raw | flags | entropy |", "|---|---|---|---|---|---|"]
            for s in pe["sections"]:
                L.append(f"| {s['name']} | {s['va']} | {s['vsize']} | {s['raw_size']} | "
                         f"{','.join(s['flags'])} | {s['entropy']} |")
        if pe.get("api_categories"):
            L += ["", "API categories: " + "; ".join(f"{k}: {', '.join(v[:6])}" for k, v in pe["api_categories"].items())]
        if pe.get("delay_imports"):
            L.append("delay imports: " + "; ".join(f"{d['dll']}: {', '.join(d['functions'][:8])}"
                                                   for d in pe["delay_imports"][:10]))
        if pe.get("exports"):
            L.append("exports: " + _fmt_list([e.get("name") or f"ord{e.get('ordinal')}" for e in pe["exports"]], 20))
        if pe.get("resources_summary", {}).get("count"):
            rs = pe["resources_summary"]
            L.append(f"resources: {rs.get('count')} leaf(s), types {rs.get('types')}"
                     + (f", embedded PE x{len(rs.get('embedded') or [])}" if rs.get("has_embedded_pe") else ""))
            if rs.get("embedded"):
                L.append("  embedded: " + "; ".join(f"{e['type']}:{e['name']} ({e['size']}b sha256 {e['sha256']})"
                                                    for e in rs["embedded"][:6]))
        if pe.get("debug"):
            L.append("debug entries: " + "; ".join(f"type {d['type']}" + (f" pdb {d.get('pdb')}" if d.get("pdb") else "")
                                                   for d in pe["debug"][:6]))
        if pe.get("load_config"):
            L.append("load config: " + "; ".join(f"{k}={v}" for k, v in list(pe["load_config"].items())[:8]))
        if pe.get("clr", {}).get("managed"):
            c = pe["clr"]
            L.append(f"CLR: runtime {c.get('runtime')} flags {_fmt_list(c.get('flags'), 8)} entry token {c.get('entry_token')}")
        if pe.get("certificates", {}).get("present"):
            for c in pe["certificates"].get("entries", [])[:4]:
                L.append(f"certificate: offset {c.get('offset')} size {c.get('size')} sha256 {c.get('sha256')}"
                         + (f" strings {_fmt_list(c.get('strings'), 4)}" if c.get("strings") else ""))
        if pe.get("overlay"):
            o = pe["overlay"]
            L.append(f"overlay: {o['size']} bytes at {o['offset']}, entropy {o['entropy']}, magic {o['magic'] or 'data'}, sha256 {o['sha256']}")
        if pe.get("packed_hints"):
            L.append("packing hints: " + "; ".join(pe["packed_hints"][:8]))
        if pe.get("indicators"):
            L.append("PE indicators: " + "; ".join(pe["indicators"][:12]))

    el = detail.get("elf_deep") or {}
    if el.get("available"):
        h = el.get("hardening") or {}
        L += ["", "## elf deep",
              f"- {el.get('class')} {el.get('machine')} {el.get('type')} entry {el.get('entry')} interp {el.get('interp') or '-'}",
              f"- hardening: NX={h.get('nx')} PIE={h.get('pie')} RELRO={h.get('relro')} canary={h.get('canary')} "
              f"FORTIFY={h.get('fortify')} stripped={h.get('stripped')} static={h.get('static')}",
              f"- needed: {_fmt_list(el.get('needed'), 12)}"]
        if el.get("rpath") or el.get("runpath"):
            L.append(f"- RPATH/RUNPATH: {_fmt_list((el.get('rpath') or []) + (el.get('runpath') or []), 6)}")
        if el.get("suspicious_imports"):
            L.append("- suspicious imports: " + _fmt_list(el["suspicious_imports"], 20))
        if (el.get("notes") or {}).get("build_id"):
            L.append("- build-id: " + el["notes"]["build_id"])
        if el.get("runtime_markers"):
            L.append("- compiler/runtime markers: " + ", ".join(el["runtime_markers"]))
        if el.get("packed_hints"):
            L.append("- packing hints: " + "; ".join(el["packed_hints"][:6]))
        if el.get("indicators"):
            L.append("- ELF indicators: " + "; ".join(el["indicators"][:10]))

    mo = detail.get("macho") or {}
    if mo.get("available"):
        L += ["", "## macho"]
        for i, sl in enumerate(mo.get("slices") or []):
            L.append(f"- slice {i}: {sl.get('bits')}-bit {sl.get('cpu')} {sl.get('filetype')} "
                     f"entry {sl.get('entry')} uuid {sl.get('uuid')} encrypted {sl.get('encrypted')}")
            if sl.get("dylibs"):
                L.append("  dylibs: " + _fmt_list(sl["dylibs"], 12))
            if sl.get("segments"):
                L.append("  segments: " + ", ".join(f"{s['name']}[{s['prot']}]" for s in sl["segments"][:10]))
            sym = sl.get("symbols") or {}
            if sym.get("imported"):
                L.append("  imports: " + _fmt_list(sym["imported"], 14))
            if sym.get("objc_classes"):
                L.append("  objc classes: " + _fmt_list(sym["objc_classes"], 14))
            if sl.get("code_signature"):
                L.append(f"  code signature: {sl['code_signature']}")
            if sl.get("indicators"):
                L.append("  indicators: " + "; ".join(sl["indicators"][:8]))

    ap = detail.get("apk") or {}
    if ap.get("available"):
        man = ap.get("manifest") or {}
        L += ["", "## apk",
              f"- package: {man.get('package') or '?'} version {man.get('version_name') or '?'} ({man.get('version_code')})",
              f"- sdk: min {man.get('min_sdk')} target {man.get('target_sdk')}",
              f"- permissions ({len(man.get('permissions') or [])}): {_fmt_list(man.get('permissions'), 16)}",
              f"- dangerous: {_fmt_list(man.get('dangerous_permissions'), 12)}"]
        comps = man.get("components") or []
        if comps:
            L += ["", "| component | exported | permission | actions |", "|---|---|---|---|"]
            for c in comps[:40]:
                L.append(f"| {c['type']} {c['name']} | {c['exported']} ({c['exported_src']}) | "
                         f"{c.get('permission') or '-'} | {_clip(', '.join(c.get('actions') or []), 80)} |")
        if ap.get("zip"):
            L.append(f"- zip: {ap['zip']}")
        if ap.get("dex"):
            for d in ap["dex"][:4]:
                L.append(f"- dex {d.get('name')}: {d.get('counts')} classes {_fmt_list((d.get('classes') or [])[:12], 12)}")
        if ap.get("native_libs"):
            L.append(f"- native libs ({len(ap['native_libs'])}): " + _fmt_list([n["name"] for n in ap["native_libs"]], 10))
        if ap.get("assets"):
            L.append("- assets: " + _fmt_list([f"{a['name']}({a.get('magic') or 'data'})" for a in ap["assets"]], 10))
        if ap.get("signatures"):
            L.append("- signatures: " + _fmt_list([f"{s['name']} {s['sha256'][:16]}" for s in ap["signatures"]], 6))
        if ap.get("indicators"):
            L.append("- APK indicators: " + "; ".join(ap["indicators"][:12]))

    of = detail.get("office") or {}
    if of.get("available"):
        L += ["", f"## office ({of.get('kind')})"]
        if of.get("external_rels"):
            L.append("- external relationships: " + "; ".join(f"{r['part']} -> {r['target']}"
                                                              for r in of["external_rels"][:10]))
        if of.get("attached_template"):
            L.append(f"- attachedTemplate: {of['attached_template']}")
        if of.get("dde"):
            L.append("- DDE instructions: " + "; ".join(f"{d['part']}: {d['instruction']}" for d in of["dde"][:6]))
        if of.get("fields"):
            L.append("- field instructions: " + _fmt_list(of["fields"], 8))
        if of.get("macros"):
            L.append("- macro parts: " + _fmt_list([m.get("part") for m in of["macros"]], 6))
        if of.get("embedded"):
            L.append("- embedded objects: " + _fmt_list([f"{e.get('part') or 'rtf'} {e.get('size')}b "
                                                        + ",".join(k for k in ("pe", "zip", "ole", "urls") if e.get(k))
                                                        for e in of["embedded"]], 8))
        if of.get("ole_streams"):
            L.append("- OLE streams: " + _fmt_list([f"{s['name']}({s['size']})" for s in of["ole_streams"]], 12))
        if of.get("rtf_counts"):
            L.append(f"- RTF counts: {of['rtf_counts']}")
        if of.get("indicators"):
            L.append("- Office indicators: " + "; ".join(of["indicators"][:12]))

    pdf = detail.get("pdf") or {}
    if pdf.get("available"):
        L += ["", "## pdf",
              f"- version {pdf.get('version')}, {pdf.get('objects')} objects, {pdf.get('streams')} streams "
              f"({pdf.get('decoded_streams')} decoded)",
              f"- markers: { {k: v for k, v in (pdf.get('markers') or {}).items() if v} }"]
        if pdf.get("urls"):
            L.append("- urls: " + _fmt_list(pdf["urls"], 12))
        for i, js in enumerate((pdf.get("javascript") or [])[:4]):
            L += [f"- javascript[{i}]:", "```", _clip(js, 500), "```"]
        if pdf.get("embedded"):
            L.append("- embedded: " + _fmt_list([f"{e['size']}b {e.get('sha256')}" for e in pdf["embedded"]], 6))
        if pdf.get("indicators"):
            L.append("- PDF indicators: " + "; ".join(pdf["indicators"][:12]))

    sc = detail.get("script") or {}
    if sc.get("available"):
        L += ["", f"## script ({sc.get('language')})"]
        for f in sc.get("features") or []:
            L.append(f"- {f['name']} x{f['count']} ({f['desc']}): `{f['sample']}`")
        if sc.get("urls"):
            L.append("- urls: " + _fmt_list(sc["urls"], 12))

    car = detail.get("carve") or {}
    if any(car.get(k) for k in ("embedded", "base64", "compressed", "xor")):
        L += ["", "## carve"]
        if car.get("embedded"):
            L.append("- embedded: " + "; ".join(f"{e['type']} at {e['offset']}" + (f" ({e['machine']})" if e.get("machine") else "")
                                                for e in car["embedded"][:12]))
        if car.get("compressed"):
            L.append("- compressed streams: " + "; ".join(f"{c['type']} at {c['offset']} -> {c['size']}b"
                                                           + (f" [{c['magic']}]" if c.get("magic") else "")
                                                           for c in car["compressed"][:8]))
        if car.get("base64"):
            L.append("- base64 literals: " + "; ".join(f"at {b['offset']} -> {b['decoded']}b"
                                                       + (f" [{b['magic']}]" if b.get("magic") else "")
                                                       for b in car["base64"][:8]))
        if car.get("xor"):
            for x in car["xor"][:5]:
                L.append(f"- xor key {x['key']} (score {x['score']}): "
                         + "; ".join(f"{e['needle']}@{e['offset']}" for e in x.get("evidence", [])[:3])
                         + (f" preview `{_clip(x.get('preview'), 80)}`" if x.get("preview") else ""))

    co = detail.get("code") or {}
    if co.get("available"):
        L += ["", f"## code overview ({co.get('arch')} @ {co.get('entry')})",
              f"- {co.get('insns')} instructions in {co.get('blocks')} block(s); {co.get('functions')} function(s); "
              f"{co.get('indirect_calls')} indirect call(s), {co.get('indirect_jumps')} indirect jump(s)"
              + (" [truncated]" if co.get("truncated") else "")]
        if co.get("api_calls"):
            L.append("- imported API calls: " + "; ".join(f"{a['api']} x{a['count']}" for a in co["api_calls"][:20]))
        if co.get("strings"):
            L.append("- string references: " + "; ".join(f"{s['string']}" for s in co["strings"][:12]))
        if co.get("suspicious"):
            L.append("- anti-analysis/system instructions: "
                     + "; ".join(f"{s['mnemonic']}@{s['addr']}" for s in co["suspicious"][:12]))
        if co.get("syscalls"):
            L.append("- syscall instructions: " + "; ".join(f"{s['mnemonic']}@{s['addr']}" for s in co["syscalls"][:8]))
    elif co.get("note"):
        L += ["", "## code overview", f"- {co['note']}"]
    return L


def deep_text(detail, identify=None):
    """Plain/markdown text of the deep evidence (used by gnoc_malware actions)."""
    lines = summary_lines(detail, identify)
    body = sections_md(detail)
    return "\n".join(lines + ([""] if lines and body else []) + body).strip()


def yara_summary(yara):
    """Compact text for a yara result dict (matches + offsets)."""
    if not yara:
        return ""
    if not yara.get("ran"):
        return yara.get("note") or ""
    names = yara.get("matches") or []
    return ", ".join(names) if names else "no match"


def yara_details(yara):
    """Return list of match details with rule, tags and string offsets."""
    out = []
    for m in (yara or {}).get("details") or []:
        out.append(m)
    return out
