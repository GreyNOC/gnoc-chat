#!/usr/bin/env python3
"""gnoc_re_dyn.py - DYNAMIC analysis that cannot infect the machine: emulation, and a hard sandbox.

Two ways to watch a sample DO something without ever letting it run natively here:

  emulate()   unicorn executes the sample's instructions in a CPU model. No syscall is real: every
              syscall (x86-64 `syscall`, x86 `int 0x80`) is intercepted and recorded with its names
              and strings, so "it calls execve('/bin/sh')" is a FACT from the trace, not a guess from
              a string. Memory faults, an instruction budget and a timeout end the run.
  sandbox()   when a sample genuinely needs to run, it runs INSIDE a container with no network, a
              read-only root, dropped capabilities, no-new-privileges, memory and pid limits, the
              sample mounted read-only, and one writable /out to collect what it drops. It refuses
              unless a runtime (docker/podman) and a local image exist, and unless a consent line is
              given. The exact argv is returned so the report can show the isolation that was used.

Neither path executes a sample on this host. That is the entire design constraint.

CLI:  python3 scripts/gnoc_re_dyn.py emulate <path> [--max-ins N]
      python3 scripts/gnoc_re_dyn.py sandbox <path> --image <img> --consent "..." --yes
      python3 scripts/gnoc_re_dyn.py images
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time

MAX_OUT = 20_000
MAX_BYTES = 64 * 1024 * 1024
BLOCK = 0x1000


# ------------------------------------------------------------------ sandbox
def runtime():
    """(runtime, note): docker, else podman, else ("", why)."""
    for name in ("docker", "podman"):
        if shutil.which(name):
            return name, ""
    return "", "no docker or podman on PATH - a sample is not executed on this host, ever"


def images(rt=None):
    """The images already on this machine. Nothing is pulled: a sandbox run never downloads."""
    rt = rt or runtime()[0]
    if not rt:
        return []
    try:
        out = subprocess.run([rt, "images", "--format", "{{.Repository}}:{{.Tag}}"],
                             capture_output=True, timeout=60)  # noqa: S603 - fixed argv
    except (OSError, subprocess.SubprocessError):
        return []
    names = []
    for line in (out.stdout or b"").decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and "<none>" not in line and line not in names:
            names.append(line)
    return names


def resolve_image(image, catalog):
    """The local image this name means, or "".

    docker lists `docker.io/searxng/searxng:latest` while a person types `searxng/searxng:latest`;
    refusing that read as "not on this machine" for an image that plainly was (measured 2026-12-13
    on the first real sandbox run). A short name matches a local tag that ends with "/<name>".
    """
    name = str(image or "").strip()
    if not name:
        return ""
    if name in catalog:
        return name
    for c in catalog:
        if c.endswith("/" + name):
            return c
    return ""


def _sandbox_argv(rt, image, sample, out_dir, timeout=60):
    """The isolation, spelled out. A test asserts every one of these flags is present."""
    return [
        rt, "run", "--rm",
        "--network", "none",                       # no C2, no exfil
        "--read-only",                             # the image's root is immutable
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--memory", "256m", "--memory-swap", "256m",
        "--pids-limit", "128",
        "--ipc", "none",                          # no shared memory with the host
        "--ulimit", "nofile=1024:1024",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "-w", "/out",
        "-e", "TMPDIR=/out",
        "-e", "HOME=/out",
        "-v", f"{sample}:/sample:ro",
        "-v", f"{out_dir}:/out:rw",
        # the SAMPLE must be the process: without this the image's own ENTRYPOINT runs and the
        # argument is merely appended to it (measured 2026-12-13: searxng's entrypoint started
        # instead of the fixture)
        "--entrypoint", "/sample",
        image,
    ]


def sandbox(path, image=None, consent="", timeout=60, out_dir=None, rt=None):
    """Run one sample INSIDE a container and collect what it does. Refuses rather than falling back.

    Returns {"ok", "argv", "returncode", "stdout", "stderr", "seconds", "artifacts", "note"}.
    """
    rt = rt or runtime()[0]
    if not rt:
        return {"ok": False, "note": runtime()[1]}
    p = os.path.abspath(os.path.expanduser(str(path or "")))
    if not os.path.isfile(p):
        return {"ok": False, "note": f"no such sample: {p}"}
    if os.path.getsize(p) > MAX_BYTES:
        return {"ok": False, "note": f"sample larger than {MAX_BYTES} bytes"}
    if not str(consent or "").strip():
        return {"ok": False, "note": "refused: pass a consent line - running a sample is a decision, "
                                     "even in a container"}
    cat = images(rt)
    image = image or (os.environ.get("GNOC_SANDBOX_IMAGE") or "")
    if not image:
        return {"ok": False, "note": "refused: no image given and GNOC_SANDBOX_IMAGE is unset. Local "
                                     f"images: {', '.join(cat[:8]) or '(none)'} - nothing is pulled "
                                     "automatically"}
    resolved = resolve_image(image, cat)
    if not resolved:
        return {"ok": False, "note": f"refused: image {image!r} is not on this machine (no pulls). "
                                     f"Local images: {', '.join(cat[:8]) or '(none)'}"}
    image = resolved
    out = os.path.abspath(out_dir or os.path.join(os.path.dirname(p), "sandbox-out"))
    os.makedirs(out, exist_ok=True)
    before = {f: os.path.getsize(os.path.join(out, f)) for f in os.listdir(out)
              if os.path.isfile(os.path.join(out, f))}
    argv = _sandbox_argv(rt, image, p, out)
    t0 = time.time()
    try:
        r = subprocess.run(argv, capture_output=True, timeout=max(5, int(timeout)))  # noqa: S603
    except subprocess.TimeoutExpired as e:
        return {"ok": False, "argv": argv, "note": f"timed out after {timeout}s",
                "stdout": _clip(e.stdout), "stderr": _clip(e.stderr), "seconds": round(time.time() - t0, 1)}
    except (OSError, subprocess.SubprocessError) as e:
        return {"ok": False, "argv": argv, "note": f"{type(e).__name__}: {e}"}
    arts = []
    for f in sorted(os.listdir(out)):
        fp = os.path.join(out, f)
        if os.path.isfile(fp):
            size = os.path.getsize(fp)
            if before.get(f) == size:
                continue
            with open(fp, "rb") as fh:
                arts.append({"name": f, "size": size, "sha256": hashlib.sha256(fh.read()).hexdigest()})
    return {"ok": True, "argv": argv, "returncode": r.returncode, "stdout": _clip(r.stdout),
            "stderr": _clip(r.stderr), "seconds": round(time.time() - t0, 1), "artifacts": arts,
            "consent": consent, "image": image, "runtime": rt,
            "note": "no network (--network none), read-only root, caps dropped, limits applied"}


def _clip(b, cap=MAX_OUT):
    if isinstance(b, (bytes, bytearray)):
        b = bytes(b)
        out = b[:cap].decode("utf-8", "replace")
        return out + ("\n...[truncated]" if len(b) > cap else "")
    return str(b or "")[:cap]


# ------------------------------------------------------------------ emulation
#: x86-64 syscalls worth naming, and which argument is a C string.
SYSCALLS_64 = {
    0: ("read", (1,)), 1: ("write", (1,)), 2: ("open", (0,)), 3: ("close", ()), 9: ("mmap", ()),
    10: ("mprotect", ()), 16: ("ioctl", ()), 21: ("access", (0,)), 22: ("pipe", ()),
    23: ("select", ()), 24: ("sched_yield", ()), 32: ("dup", ()), 33: ("dup2", ()),
    41: ("socket", ()), 42: ("connect", (1,)), 43: ("accept", ()), 44: ("sendto", (1,)),
    49: ("bind", (1,)), 50: ("listen", ()), 56: ("clone", ()), 57: ("fork", ()), 58: ("vfork", ()),
    59: ("execve", (0, 1)), 60: ("exit", ()), 62: ("kill", ()), 72: ("fcntl", ()),
    76: ("truncate", (0,)), 80: ("chdir", (0,)), 82: ("rename", (0, 1)), 87: ("unlink", (0,)),
    90: ("chmod", (0,)), 92: ("chown", (0,)), 95: ("umask", ()), 101: ("ptrace", ()),
    105: ("setuid", ()), 106: ("setgid", ()), 157: ("prctl", ()), 231: ("exit_group", ()),
    257: ("openat", (1,)), 258: ("mkdirat", (1,)), 263: ("unlinkat", (1,)),
    268: ("fchmodat", (1,)), 269: ("faccessat", (1,)), 288: ("accept4", ()), 322: ("execveat", (1,)),
}
SYSCALLS_32 = {
    1: ("exit", ()), 2: ("fork", ()), 3: ("read", (1,)), 4: ("write", (1,)), 5: ("open", (0,)),
    6: ("close", ()), 9: ("link", (0, 1)), 10: ("unlink", (0,)), 11: ("execve", (0, 1)),
    15: ("chmod", (0,)), 20: ("getpid", ()), 38: ("rename", (0, 1)), 39: ("mkdir", (0,)),
    41: ("dup", ()), 54: ("ioctl", ()), 90: ("mmap", ()), 102: ("socketcall", ()),
    125: ("mprotect", ()), 190: ("vfork", ()), 252: ("exit_group", ()),
    295: ("openat", (1,)), 296: ("mkdirat", (1,)), 301: ("unlinkat", (1,)),
}
#: Windows API names, so a PE trace reads like a report
WIN_API_INTERESTING = ("VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
                       "LoadLibrary", "GetProcAddress", "WinExec", "CreateProcess", "ShellExecute",
                       "URLDownloadToFile", "InternetOpen", "WinHttpOpen", "RegSetValue",
                       "CreateService", "IsDebuggerPresent", "Sleep", "GetComputerName", "CryptEncrypt")


def _cstr(uc, addr, cap=200):
    try:
        out = []
        for i in range(cap):
            b = uc.mem_read(addr + i, 1)
            if not b or b[0] == 0:
                break
            out.append(bytes(b))
        return b"".join(out).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - an unmapped pointer is just "no string"
        return ""


def emulate_code(code, base=0x10000, stack=0x20000, stack_size=0x10000, max_ins=200_000,
                 timeout=10, arch="x86-64"):
    """EMULATE raw code with unicorn and return the syscalls it would make. Nothing is executed.

    x86-64: `syscall` (rax = number). x86: `int 0x80` (eax = number). Every string argument is read
    out of the emulated memory, so the trace names files and programs by value.
    """
    try:
        from unicorn import (Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_MEM_UNMAPPED,
                             UC_MODE_32, UC_MODE_64)
        from unicorn.x86_const import (UC_X86_INS_INT, UC_X86_INS_SYSCALL, UC_X86_REG_EAX, UC_X86_REG_EBX,
                                       UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_R10, UC_X86_REG_R8,
                                       UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI,
                                       UC_X86_REG_RDX, UC_X86_REG_RSP)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "note": f"unicorn not installed ({e})"}
    is64 = "64" in str(arch)
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)
    size = max(BLOCK, (len(code) + BLOCK - 1) // BLOCK * BLOCK)
    uc.mem_map(base, size)
    uc.mem_write(base, bytes(code))
    uc.mem_map(stack, stack_size)
    sp = stack + stack_size - 0x100
    # a fake return address at the top of the stack, and a mapped page there, so `ret` ends the run
    # cleanly: the code hook sees 0xdead0000 and stops before anything on that page is executed
    return_at = 0xdead0000
    uc.mem_map(return_at & ~(BLOCK - 1), BLOCK)
    uc.mem_write(return_at, b"\x00" * 16)
    uc.mem_write(sp, return_at.to_bytes(8 if is64 else 4, "little"))
    uc.reg_write(UC_X86_REG_RSP, sp)
    state = {"insn": 0, "syscalls": [], "stop": "ran off the end", "unmapped": []}
    table = SYSCALLS_64 if is64 else SYSCALLS_32

    def on_syscall(uc_, _ud=None):
        nr = uc_.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)
        if is64:
            args = [uc_.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                                              UC_X86_REG_R10, UC_X86_REG_R8, UC_X86_REG_R9)]
        else:
            args = [uc_.reg_read(r) for r in (UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX)]
        name, str_args = table.get(nr, (f"syscall_{nr}", ()))
        rec = {"nr": nr, "name": name, "args": [hex(a) for a in args]}
        strings = [_cstr(uc_, args[i]) for i in str_args if i < len(args)]
        if strings:
            rec["strings"] = strings
        state["syscalls"].append(rec)
        state["stop"] = f"{name} (the run would stop here)"
        uc_.emu_stop()

    def on_code(uc_, address, size_, _ud=None):
        state["insn"] += 1
        if state["insn"] > max_ins:
            state["stop"] = f"instruction budget ({max_ins})"
            uc_.emu_stop()
        elif address == 0xdead0000:
            state["stop"] = "returned"
            uc_.emu_stop()

    def on_unmapped(uc_, access, address, size_, value, _ud=None):
        state["unmapped"].append({"access": access, "address": hex(address), "size": size_,
                                  "value": value})
        state["stop"] = f"unmapped memory access at {hex(address)}"
        return False

    uc.hook_add(UC_HOOK_INSN, on_syscall, None, 1, 0, UC_X86_INS_SYSCALL if is64 else UC_X86_INS_INT)
    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    try:
        uc.emu_start(base, 0, timeout=max(1, int(timeout)) * 1_000_000, count=max_ins + 1)
    except UcError as e:
        if "invalid instruction" in str(e).lower():
            state["stop"] = f"invalid instruction ({e})"
        elif not state["syscalls"] and not state["unmapped"]:
            state["stop"] = f"{type(e).__name__}: {e}"
    return {"ok": True, "arch": "x86-64" if is64 else "x86", "base": hex(base), "insns": state["insn"],
            "syscalls": state["syscalls"], "stop": state["stop"], "unmapped": state["unmapped"]}


def _uc_cstr(uc, addr, cap=200):
    """Read a NUL-terminated ASCII string out of emulated memory (never a host read)."""
    try:
        raw = bytes(uc.mem_read(addr, cap))
    except Exception:  # noqa: BLE001
        return ""
    z = raw.find(b"\x00")
    if z >= 0:
        raw = raw[:z]
    if len(raw) < 3:
        return ""
    s = raw.decode("ascii", "replace")
    if sum(1 for c in s if 32 <= ord(c) < 127) < len(s) * 0.8:
        return ""
    return s


def _uc_wstr(uc, addr, cap=200):
    """Read a NUL-terminated UTF-16LE string out of emulated memory."""
    try:
        raw = bytes(uc.mem_read(addr, cap * 2))
    except Exception:  # noqa: BLE001
        return ""
    txt = raw.decode("utf-16-le", "ignore")
    z = txt.find("\x00")
    if z >= 0:
        txt = txt[:z]
    if len(txt) < 3 or sum(1 for c in txt if c.isprintable()) < len(txt) * 0.8:
        return ""
    return txt


def _api_base(low):
    if low.endswith(("a", "w")) and len(low) > 5:
        return low[:-1]
    return low


def emulate_pe(data=None, path=None, max_ins=50_000, timeout=10):
    """Emulate a PE entry point with its imports replaced by named API stubs.

    No host call is made: every imported function is a stub whose hit is recorded with its arguments
    and strings, a few common APIs get a modelled return (VirtualAlloc maps emulated memory,
    GetProcAddress returns another stub, IsDebuggerPresent returns 0), and the CPU continues.
    Syscalls are intercepted and stop the run (never issued).  Bounded by max_ins and timeout.
    """
    if data is None:
        if not path:
            return {"ok": False, "note": "no sample"}
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES)
    try:
        import pefile
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "note": f"pefile not installed ({e})"}
    try:
        p = pefile.PE(data=data, fast_load=False)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "note": f"not a parseable PE ({type(e).__name__})"}
    arch = {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "arm64"}.get(int(p.FILE_HEADER.Machine or 0), "x86-64")
    if arch not in ("x86", "x86-64"):
        return {"ok": False, "note": f"{arch} PE emulation is not modelled (x86/x86-64 only)"}
    is64 = arch == "x86-64"
    ptr = 8 if is64 else 4
    try:
        from unicorn import (Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_MEM_UNMAPPED,
                             UC_MODE_32, UC_MODE_64)
        from unicorn.x86_const import (UC_X86_INS_INT, UC_X86_INS_SYSCALL,
                                       UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                                       UC_X86_REG_ESP, UC_X86_REG_EIP, UC_X86_REG_FS_BASE,
                                       UC_X86_REG_GS_BASE, UC_X86_REG_R10, UC_X86_REG_R8, UC_X86_REG_R9,
                                       UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RDI,
                                       UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "note": f"unicorn not installed ({e})"}

    base = int(p.OPTIONAL_HEADER.ImageBase or 0)
    entry_rva = int(p.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
    entry = base + entry_rva
    size_of_image = int(p.OPTIONAL_HEADER.SizeOfImage or 0) or len(data)
    map_base = base & ~(BLOCK - 1)
    delta = base - map_base
    map_size = ((delta + size_of_image) + BLOCK - 1) // BLOCK * BLOCK
    if map_size <= 0 or map_size > 256 * 1024 * 1024:
        return {"ok": False, "note": f"PE image too large or empty to map ({map_size} bytes)"}
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)
    try:
        uc.mem_map(map_base, map_size)
    except UcError as e:
        return {"ok": False, "note": f"could not map image at {hex(map_base)}: {e}"}
    hdr_len = min(int(getattr(p.OPTIONAL_HEADER, "SizeOfHeaders", 0) or 0x400), len(data), 0x10000)
    uc.mem_write(base, data[:hdr_len])
    for s in getattr(p, "sections", []) or []:
        try:
            rptr, rsize = int(s.PointerToRawData or 0), int(s.SizeOfRawData or 0)
            if rsize <= 0 or rptr >= len(data):
                continue
            chunk = data[rptr:min(len(data), rptr + rsize)]
            dest = base + int(s.VirtualAddress or 0)
            if dest < map_base or dest + len(chunk) > map_base + map_size:
                chunk = chunk[:max(0, map_base + map_size - dest)]
            if chunk:
                uc.mem_write(dest, chunk)
        except Exception:  # noqa: BLE001
            continue

    # stack + sentinel + minimal TEB/PEB (GS/FS based) + stub region
    occupied = [(map_base, map_base + map_size)]
    stack_addr = 0x7FFF00000000 if is64 else 0x0FF00000
    stack_size = 0x20000
    uc.mem_map(stack_addr, stack_size)
    occupied.append((stack_addr, stack_addr + stack_size))
    sp = stack_addr + stack_size - 0x200
    sentinel = 0xDEAD0000
    try:
        uc.mem_map(sentinel, BLOCK)
    except UcError:
        sentinel = 0xDEAD1000
        uc.mem_map(sentinel, BLOCK)
    uc.mem_write(sp, sentinel.to_bytes(ptr, "little"))
    if is64:
        uc.reg_write(UC_X86_REG_RSP, sp)
    else:
        uc.reg_write(UC_X86_REG_ESP, sp)

    teb, peb = 0x7FFF0000, 0x7FFF1000
    uc.mem_map(teb, 0x2000)
    uc.mem_write(teb + (0x60 if is64 else 0x30), peb.to_bytes(ptr, "little"))
    uc.mem_write(peb + (0x10 if is64 else 0x8), base.to_bytes(ptr, "little"))
    try:
        if is64:
            uc.reg_write(UC_X86_REG_GS_BASE, teb)
        else:
            uc.reg_write(UC_X86_REG_FS_BASE, teb)
    except Exception:  # noqa: BLE001 - older unicorn may lack the base register
        pass

    stub_base, stub_size = 0x70000000, 0x10000
    for start, end in occupied:
        if not (stub_base + stub_size <= start or stub_base >= end):
            stub_base = ((end + BLOCK - 1) // BLOCK) * BLOCK + 0x100000
    alloc_next = [max(0x50000000, ((map_base + map_size + 0x100000 + BLOCK - 1) // BLOCK) * BLOCK)]
    # A hostile sample can loop VirtualAlloc: cap the TOTAL emulated memory a run may map (a real
    # process would eventually fail the allocation too). Without this, 50 calls of 16 MB each mapped
    # 800 MB into the host process while the instruction/clock budget was still far from spent.
    ALLOC_TOTAL = 128 * 1024 * 1024
    alloc_budget = [ALLOC_TOTAL]
    uc.mem_map(stub_base, stub_size)
    uc.mem_write(stub_base, b"\xC3" * stub_size)
    next_stub = [stub_base]
    stubs = {}
    by_pair = {}
    by_name = {}

    def add_stub(name, dll=""):
        key = (str(dll).lower(), str(name).lower())
        if key in by_pair:
            return by_pair[key]
        if next_stub[0] + 16 > stub_base + stub_size:
            return 0
        addr = next_stub[0]
        next_stub[0] += 16
        stubs[addr] = {"dll": dll, "name": name}
        by_pair[key] = addr
        by_name.setdefault(str(name).lower(), addr)
        return addr

    iat_written = 0
    try:
        for ent in getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = ent.dll.decode("ascii", "replace") if isinstance(ent.dll, bytes) else str(ent.dll)
            for imp in ent.imports or []:
                nm = (imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name)) \
                    if imp.name else f"ord_{imp.ordinal}"
                addr = add_stub(nm, dll)
                slot = int(imp.address or 0)
                if addr and slot:
                    try:
                        uc.mem_write(slot, addr.to_bytes(ptr, "little"))
                        iat_written += 1
                    except Exception:  # noqa: BLE001
                        pass
    except Exception:  # noqa: BLE001
        pass

    state = {"insn": 0, "api_calls": [], "api_counts": {}, "syscalls": [], "unmapped": [],
             "stop": "ran off the end"}

    def emu_alloc(size):
        try:
            size = int(size or 0)
        except Exception:
            size = 0
        size = max(BLOCK, min(size, 16 * 1024 * 1024))
        size = (size + BLOCK - 1) // BLOCK * BLOCK
        if size > alloc_budget[0]:
            return 0
        addr = alloc_next[0]
        try:
            uc.mem_map(addr, size)
        except UcError:
            return 0
        alloc_budget[0] -= size
        alloc_next[0] += size + BLOCK * 4
        return addr

    def read_args(uc_):
        if is64:
            return [uc_.reg_read(r) for r in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)]
        sp_ = uc_.reg_read(UC_X86_REG_ESP)
        vals = []
        for i in range(4):
            try:
                vals.append(int.from_bytes(bytes(uc_.mem_read(sp_ + 4 + 4 * i, 4)), "little"))
            except Exception:  # noqa: BLE001
                vals.append(0)
        return vals

    def model_call(uc_, name, args):
        low = name.split("!")[-1].lower()
        b = _api_base(low)
        try:
            if b == "virtualalloc" and len(args) > 1:
                return emu_alloc(args[1])
            if b == "virtualallocex" and len(args) > 2:
                return emu_alloc(args[2])
            if b in ("virtualprotect", "virtualprotectex", "writeprocessmemory", "createremotethread",
                     "createremotethreadEx".lower(), "createthread", "createremoteprocess", "createfile",
                     "writefile", "createprocess", "openprocess", "createprocessinternal"):
                return 1
            if b == "getmodulehandle":
                return base
            if b in ("loadlibrary", "loadlibraryex"):
                return 0x60000000
            if b == "getprocaddress" and len(args) > 1:
                nm = _uc_cstr(uc_, args[1]) or (f"ord_{args[1]}" if args[1] < 0x10000 else f"ptr_{args[1]:x}")
                st = add_stub(nm, f"module_{args[0]:x}")
                return st or 1
            if b == "isdebuggerpresent":
                return 0
            if b == "checkremotedebuggerpresent" and len(args) > 1:
                try:
                    uc_.mem_write(args[1], (0).to_bytes(4, "little"))
                except Exception:  # noqa: BLE001
                    pass
                return 1
            if b == "ntqueryinformationprocess" and len(args) > 2:
                try:
                    uc_.mem_write(args[2], b"\x00" * 8)
                except Exception:  # noqa: BLE001
                    pass
                return 0
            if b in ("lstrlen", "strlen") and args:
                return len(_uc_cstr(uc_, args[0]) or _uc_wstr(uc_, args[0]))
            if b in ("gettickcount", "timegettime", "getcurrentprocessid", "getcurrentthreadid"):
                return 1234567
            if b == "queryperformancecounter" and args:
                try:
                    uc_.mem_write(args[0], (1234567).to_bytes(8, "little"))
                except Exception:  # noqa: BLE001
                    pass
                return 1
            if b in ("sleep", "switchtothread", "exitprocess", "terminateprocess"):
                return 0
            if b in ("heapalloc",) and len(args) > 2:
                return emu_alloc(args[2])
            if b in ("malloc", "localalloc", "globalalloc") and len(args) > (1 if b != "malloc" else 0):
                return emu_alloc(args[0] if b == "malloc" else args[1])
            if b in ("getprocessheap",):
                return 0x40000000
            if b in ("getcurrentprocess",):
                return 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
        except Exception:  # noqa: BLE001
            pass
        return 1

    def handle_api(uc_, address, info):
        args = read_args(uc_)
        strings = []
        for a in args:
            if 0x1000 <= a < 0x800000000000:
                s = _uc_cstr(uc_, a)
                if not s:
                    s = _uc_wstr(uc_, a)
                if s and s not in strings:
                    strings.append(s)
        name = f"{info['dll']}!{info['name']}" if info.get("dll") else info["name"]
        ret = model_call(uc_, name, args)
        rec = {"api": name, "args": [hex(a) for a in args], "return": hex(ret & (2 ** 64 - 1))}
        if strings:
            rec["strings"] = strings[:4]
        state["api_calls"].append(rec)
        state["api_counts"][info["name"]] = state["api_counts"].get(info["name"], 0) + 1
        if is64:
            uc_.reg_write(UC_X86_REG_RAX, ret & (2 ** 64 - 1))
        else:
            uc_.reg_write(UC_X86_REG_EAX, ret & 0xFFFFFFFF)
        # the stub byte is `ret` (0xC3), so unicorn returns to the caller naturally

    table = SYSCALLS_64 if is64 else SYSCALLS_32

    def on_syscall(uc_, _u=None):
        nr = uc_.reg_read(UC_X86_REG_RAX if is64 else UC_X86_REG_EAX)
        if is64:
            args = [uc_.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                                              UC_X86_REG_R10, UC_X86_REG_R8, UC_X86_REG_R9)]
        else:
            args = [uc_.reg_read(r) for r in (UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX)]
        nm, str_args = table.get(nr, (f"syscall_{nr}", ()))
        rec = {"nr": nr, "name": nm, "args": [hex(a) for a in args]}
        strings = [_cstr(uc_, args[i]) for i in str_args if i < len(args)]
        if strings:
            rec["strings"] = strings
        state["syscalls"].append(rec)
        state["stop"] = f"{nm} (syscall intercepted, never issued)"
        uc_.emu_stop()

    def on_code(uc_, address, _size, _ud=None):
        if address == sentinel:
            state["stop"] = "returned"
            uc_.emu_stop()
            return
        info = stubs.get(address)
        if info is not None:
            handle_api(uc_, address, info)
            return
        state["insn"] += 1
        if state["insn"] > max_ins:
            state["stop"] = f"instruction budget ({max_ins})"
            uc_.emu_stop()

    def on_unmapped(uc_, access, address, size_, value, _ud=None):
        state["unmapped"].append({"access": access, "address": hex(address), "size": size_, "value": value})
        state["stop"] = f"unmapped memory access at {hex(address)}"
        return False

    try:
        uc.hook_add(UC_HOOK_INSN, on_syscall, None, 1, 0, UC_X86_INS_SYSCALL if is64 else UC_X86_INS_INT)
    except Exception:  # noqa: BLE001
        pass
    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    try:
        uc.emu_start(entry, 0, timeout=max(1, int(timeout)) * 1_000_000, count=max_ins + 1)
    except UcError as e:  # noqa: PERF203
        if not state["unmapped"] and not state["syscalls"] and state["stop"] == "ran off the end":
            state["stop"] = f"{type(e).__name__}: {e}"
    return {"ok": True, "arch": arch, "entry": hex(entry), "image_base": hex(base),
            "insns": state["insn"], "api_calls": state["api_calls"][:300],
            "api_counts": state["api_counts"], "syscalls": state["syscalls"],
            "unmapped": state["unmapped"], "stop": state["stop"], "iat_written": iat_written,
            "alloc_limit": ALLOC_TOTAL, "alloc_used": ALLOC_TOTAL - alloc_budget[0],
            "note": "PE entry emulated with API stubs; no host call or syscall issued "
                    "(x86 stdcall argument cleanup is not modelled)"}


def emulate(path=None, data=None, max_ins=200_000, timeout=10):
    """Emulate a sample's ENTRY. ELF via its PT_LOAD segments; PE with API stubs; else raw code."""
    if data is None:
        if not path:
            return {"ok": False, "note": "no sample"}
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES)
    if data[:4] == b"\x7fELF":
        try:
            from io import BytesIO
            from elftools.elf.elffile import ELFFile
            from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_INSN, UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_INS_SYSCALL, UC_X86_REG_RSP
            elf = ELFFile(BytesIO(data))
            is64 = elf.elfclass == 64
            uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                va, memsz = seg["p_vaddr"], max(seg["p_memsz"], BLOCK)
                start = va // BLOCK * BLOCK
                span = ((va + memsz - start) + BLOCK - 1) // BLOCK * BLOCK
                try:
                    uc.mem_map(start, span)
                except Exception:  # noqa: BLE001 - an already-mapped page is fine
                    pass
                uc.mem_write(va, seg.data())
            stack = 0x7FFF_0000_0000 if is64 else 0x7FF0_0000
            uc.mem_map(stack, 0x10000)
            uc.reg_write(UC_X86_REG_RSP, stack + 0xFF00)
            state = {"insn": 0, "syscalls": [], "stop": "ran off the end"}
            table = SYSCALLS_64 if is64 else SYSCALLS_32
            from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                                           UC_X86_REG_R10, UC_X86_REG_R8, UC_X86_REG_R9)

            def on_syscall(uc_, _u=None):
                nr = uc_.reg_read(UC_X86_REG_RAX)
                args = [uc_.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                                                  UC_X86_REG_R10, UC_X86_REG_R8, UC_X86_REG_R9)]
                name, str_args = table.get(nr, (f"syscall_{nr}", ()))
                rec = {"nr": nr, "name": name, "args": [hex(a) for a in args]}
                strings = [_cstr(uc_, args[i]) for i in str_args]
                if strings:
                    rec["strings"] = strings
                state["syscalls"].append(rec)
                state["stop"] = f"{name} (the run would stop here)"
                uc_.emu_stop()

            def on_code(uc_, _a, _s, _u=None):
                state["insn"] += 1
                if state["insn"] > max_ins:
                    state["stop"] = f"instruction budget ({max_ins})"
                    uc_.emu_stop()

            uc.hook_add(UC_HOOK_INSN, on_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
            uc.hook_add(UC_HOOK_CODE, on_code)
            uc.emu_start(elf.header["e_entry"], 0, timeout=max(1, int(timeout)) * 1_000_000,
                         count=max_ins + 1)
            return {"ok": True, "arch": "x86-64" if is64 else "x86", "entry": hex(elf.header["e_entry"]),
                    "insns": state["insn"], "syscalls": state["syscalls"], "stop": state["stop"],
                    "note": "ELF entry emulated; syscalls recorded, never issued"}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "note": f"ELF emulation failed: {type(e).__name__}: {e}"}
    if data[:2] == b"MZ":
        return emulate_pe(data=data, max_ins=max_ins, timeout=timeout)
    return emulate_code(data, max_ins=max_ins, timeout=timeout, arch="x86-64")


# ------------------------------------------------------------------ CLI
def summary_text(res):
    if not res.get("ok"):
        return f"emulation: {res.get('note')}"
    lines = [f"emulated {res.get('arch')} from {res.get('entry') or res.get('base')}: "
             f"{res['insns']} instruction(s), stop: {res['stop']}"]
    for s in res.get("syscalls") or []:
        lines.append(f"  syscall {s['nr']} {s['name']}({', '.join(s.get('strings') or s['args'])})")
    for a in res.get("api_calls") or []:
        bits = ", ".join(a.get("strings") or a.get("args") or [])
        lines.append(f"  api {a['api']}({bits}) -> {a.get('return')}")
    if res.get("unmapped"):
        lines.append(f"  unmapped: {res['unmapped'][0]}")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="emulate or container-sandbox a sample (never native here)")
    ap.add_argument("cmd", choices=("emulate", "sandbox", "images"))
    ap.add_argument("path", nargs="?")
    ap.add_argument("--max-ins", type=int, default=200_000)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--image")
    ap.add_argument("--consent", default="")
    ap.add_argument("--out")
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "images":
        rt, why = runtime()
        print(f"runtime: {rt or '(none) - ' + why}")
        for i in images():
            print("  " + i)
        return 0
    if not a.path:
        raise SystemExit(f"{a.cmd} needs a sample path")
    if a.cmd == "emulate":
        print(summary_text(emulate(a.path, max_ins=a.max_ins, timeout=a.timeout)))
        return 0
    if not a.yes:
        raise SystemExit("sandbox runs the sample inside a container: pass --yes and --consent \"...\"")
    res = sandbox(a.path, image=a.image, consent=a.consent, timeout=a.timeout, out_dir=a.out)
    if not res.get("ok"):
        raise SystemExit(f"sandbox refused: {res.get('note')}")
    print(f"exit {res['returncode']} in {res['seconds']}s  ({res['note']})")
    if res.get("stdout"):
        print("--- stdout ---")
        print(res["stdout"])
    for art in res.get("artifacts") or []:
        print(f"  artifact: {art['name']} {art['size']} bytes sha256 {art['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
