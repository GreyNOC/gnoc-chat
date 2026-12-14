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


def emulate(path=None, data=None, max_ins=200_000, timeout=10):
    """Emulate a sample's ENTRY. ELF via its PT_LOAD segments; anything else via the raw bytes as code."""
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
    arch = "x86-64"
    if data[:2] == b"MZ":
        try:
            import pefile
            arch = {0x14c: "x86", 0x8664: "x86-64"}.get(pefile.PE(data=data, fast_load=True)
                                                      .FILE_HEADER.Machine, "x86-64")
        except Exception:  # noqa: BLE001
            arch = "x86-64"
    return emulate_code(data, max_ins=max_ins, timeout=timeout, arch=arch)


# ------------------------------------------------------------------ CLI
def summary_text(res):
    if not res.get("ok"):
        return f"emulation: {res.get('note')}"
    lines = [f"emulated {res.get('arch')} from {res.get('entry') or res.get('base')}: "
             f"{res['insns']} instruction(s), stop: {res['stop']}"]
    for s in res.get("syscalls") or []:
        lines.append(f"  syscall {s['nr']} {s['name']}({', '.join(s.get('strings') or s['args'])})")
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
