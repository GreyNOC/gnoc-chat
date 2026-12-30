"""gnoc_compat.py - what gnoc needs from the operating system, on native Windows too.

gnoc chat was written for Linux and macOS. On Windows it used to run inside WSL; it now runs natively (PowerShell,
cmd, Windows Terminal). This module is the one place that knows the difference. `install()` runs before anything
else imports (scripts/gnoc and gnoc_agent call it first) and does nothing at all on Linux or macOS.

On Windows it:
  - provides an `fcntl` module whose flock() is msvcrt.locking on byte 0 of the lock file (every gnoc lock is a
    dedicated lock file, so locking one byte of it is the whole lock), with LOCK_NB raising BlockingIOError exactly
    as fcntl does. ioctl() raises OSError (only the Linux desktop-input driver uses it, and that is off here).
  - gives `signal` the termination signals Windows lacks (SIGKILL, SIGHUP, SIGQUIT) as SIGTERM, which on Windows
    already means TerminateProcess. Stop/continue signals are NOT faked: code that pauses a process must check.
  - provides os.killpg / os.getpgid: a "process group" is the process and its children, ended with
    `taskkill /T /F` (subprocess ignores start_new_session on Windows, so the group id is the leader's pid).
  - turns on ANSI colour handling in the console (VT processing) and makes stdout/stderr UTF-8 with replacement,
    so a box-drawing character never crashes a turn on a code-page console or a pipe.
  - provides a `termios` module backed by the console mode (ECHO / ICANON / ISIG map to the console's echo, line
    and processed-input flags), so the stdlib `tty` module, tty.setcbreak() and termios.tcsetattr() work unchanged.
    Leaving canonical mode also turns on virtual-terminal INPUT, so arrow keys arrive as the same ESC [ A sequences
    a POSIX terminal sends, and puts the fd in binary mode so Enter reads as one "\r".
  - teaches select.select() to wait on the console and on pipes (Windows' own select takes only sockets): every
    "is a key waiting?" loop in gnoc (type-ahead, Esc-to-interrupt, pickers, approval timeouts) works as written.
  - provides `readline`: pyreadline3 when it is installed (the Windows requirements pull it in), else a small
    stand-in that keeps the history API (the console's own line editing and arrow-key history still work).

Helpers everyone may use, on every platform: IS_WINDOWS, shell_argv(command) (the shell the agent's commands run
in: bash on Linux/macOS, PowerShell on Windows), shell_name(), kill_tree(pid).
"""
from __future__ import annotations

import os
import subprocess
import sys
import types

IS_WINDOWS = os.name == "nt"
_INSTALLED = [False]


# ------------------------------------------------------------------ the shell the agent runs commands in
def powershell():
    """pwsh (PowerShell 7) when installed, else Windows PowerShell 5.1, which every Windows 10/11 has."""
    import shutil
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"


def shell_name():
    return "PowerShell" if IS_WINDOWS else "bash"


# Run before every Windows command. With its output captured, Windows PowerShell writes progress records ("Preparing
# modules for first use.", which a fresh process shows for almost any cmdlet) to stderr as a #< CLIXML block, and
# writes stdout in the OEM code page. The model then saw a working New-Item followed by "[stderr] #< CLIXML <Objs..."
# and ran it again and again (gnoc code on Windows, 2026-12-11). The encoding line is wrapped in try: a process with
# no console cannot set it, and that must never fail the command itself.
PS_PREAMBLE = ("$ProgressPreference='SilentlyContinue'; "
               "try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }; ")


def shell_argv(command, login=False):
    """argv that runs `command` in the agent's shell: bash on Linux/macOS (-lc for a login shell when asked),
    PowerShell on Windows (no profile, non-interactive, so a user's profile can never hang or change a command;
    PS_PREAMBLE keeps progress noise off stderr and makes the output UTF-8)."""
    if IS_WINDOWS:
        return [powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-Command", PS_PREAMBLE + command]
    return ["bash", "-lc" if login else "-c", command]


def clean_stderr(text):
    """PowerShell's stderr as a person would read it. A `#< CLIXML` block is serialized stream records: progress
    records are dropped, error records keep their message (with the _x000D__x000A_ escapes decoded), and anything
    else in the block is dropped. Text that is not CLIXML comes back unchanged, on every platform."""
    import html
    import re
    s = str(text or "")
    if "#< CLIXML" not in s:
        return s
    out = []
    for part in re.split(r"#< CLIXML\s*", s):
        if not part.lstrip().startswith("<Objs"):
            out.append(part)
            continue
        end = part.find("</Objs>")
        rest = part[end + len("</Objs>"):] if end >= 0 else ""
        lines = [re.sub(r"_x([0-9A-Fa-f]{4})_", lambda x: chr(int(x.group(1), 16)), html.unescape(m.group(1)))
                 for m in re.finditer(r'<S S="Error">(.*?)</S>', part, re.S)]
        out.append("".join(lines) + rest)
    return "".join(out)


def _find_bash(name):
    """The POSIX shell gnoc's bash-scripted features (hunt workers, hooks, ship gates) run under. On Windows that is
    Git for Windows' bash/sh, never C:\\Windows\\System32\\bash.exe, which is WSL's and would run the script in a
    different machine. Without Git for Windows the name stays bare and those features fail with a clear message."""
    if not IS_WINDOWS:
        return name
    import shutil
    roots = [os.environ.get("GNOC_GIT_BASH_DIR", "")]
    for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(var)
        if base:
            roots += [os.path.join(base, "Git", "bin"), os.path.join(base, "Programs", "Git", "bin")]
    for root in roots:
        exe = os.path.join(root, name + ".exe") if root else ""
        if exe and os.path.isfile(exe):
            return exe
    found = shutil.which(name)
    if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
        return found
    return name + "-needs-git-for-windows"


BASH = _find_bash("bash")
SH = _find_bash("sh")


def script_argv(argv):
    """argv as this system can start it: Windows runs no `#!` line, so a script gets its interpreter in front."""
    if not IS_WINDOWS or isinstance(argv, str) or not argv:
        return argv
    if not os.path.dirname(argv[0]):
        # npm, npx and tsc are .cmd files there, which start only by full path. Never one from the current folder: a
        # repository could bring its own npm.cmd.
        import shutil
        found = shutil.which(argv[0])
        if found and os.path.dirname(os.path.abspath(found)) != os.getcwd():
            argv = [found, *argv[1:]]
    try:
        with open(argv[0], "rb") as fh:
            first = fh.readline(200)
    except OSError:
        return argv
    if not first.startswith(b"#!"):
        return argv
    return [sys.executable if b"python" in first else BASH, *argv]


def kill_tree(pid):
    """End a process and everything it started. POSIX: its process group (it was started in a new session);
    Windows: taskkill /T /F."""
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(int(pid))], capture_output=True)
        return
    import signal
    try:
        os.killpg(int(pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def pid_alive(pid):
    """True while process `pid` runs. Linux: /proc, where a zombie (exited, not yet reaped) counts as gone. macOS:
    signal 0. Windows: the process handle's exit code, because os.kill(pid, 0) there is CTRL_C_EVENT, a real
    signal to the process."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if IS_WINDOWS:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
        h = k32.OpenProcess(0x1000, False, pid)                 # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ctypes.get_last_error() == 5                 # access denied: it exists, owned by someone else
        try:
            code = ctypes.c_ulong()
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259   # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
    except FileNotFoundError:
        if os.path.isdir("/proc/self"):
            return False                                        # Linux, and no such process
    except (OSError, IndexError):
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


# ------------------------------------------------------------------ Windows stand-ins
def _fcntl_module():
    m = types.ModuleType("fcntl")
    m.LOCK_SH, m.LOCK_EX, m.LOCK_NB, m.LOCK_UN = 1, 2, 4, 8
    m.F_GETFL, m.F_SETFL, m.F_GETFD, m.F_SETFD = 3, 4, 1, 2

    def _fd(f):
        return f if isinstance(f, int) else f.fileno()

    far = 0x7ffffff0     # a Windows lock also stops others READING what it covers; at byte 0 nobody could read who holds it

    def flock(f, op):
        import msvcrt
        import time
        fd = _fd(f)
        pos = os.lseek(fd, 0, os.SEEK_CUR)
        try:
            os.lseek(fd, far, os.SEEK_SET)
            if op & m.LOCK_UN:
                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass   # unlocking a region that is not locked is not an error for flock
                return
            if op & m.LOCK_NB:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError as e:
                    raise BlockingIOError(11, "Resource temporarily unavailable") from e
                return
            while True:   # LK_LOCK gives up after ~10 s; flock waits as long as it takes
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    return
                except OSError:
                    time.sleep(0.05)
        finally:
            os.lseek(fd, pos, os.SEEK_SET)

    def lockf(f, op, *_a):
        return flock(f, op)

    def ioctl(*_a, **_k):
        raise OSError("ioctl is not available on Windows")

    def fcntl(*_a, **_k):
        return 0

    m.flock, m.lockf, m.ioctl, m.fcntl = flock, lockf, ioctl, fcntl
    return m


def _ttyname(fd):
    """POSIX's os.ttyname for a Windows console: a name per console WINDOW, OSError for anything else (a pipe,
    a file), exactly where os.ttyname raises on Linux."""
    if not os.isatty(fd):
        raise OSError(25, "Inappropriate ioctl for device")
    try:
        import ctypes
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
    except Exception:  # noqa: BLE001
        hwnd = 0
    if not hwnd:
        raise OSError(25, "Inappropriate ioctl for device")
    return f"con{int(hwnd)}"


def _console_vt():
    """ANSI escape handling for the classic console (Windows Terminal has it already)."""
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        for std in (-11, -12):   # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            h = k32.GetStdHandle(std)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(h, ctypes.byref(mode)):
                k32.SetConsoleMode(h, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        k32.SetConsoleOutputCP(65001)
        k32.SetConsoleCP(65001)   # keys typed in a single-key read decode as UTF-8 too
    except Exception:  # noqa: BLE001 - colours are a nicety, never a reason to fail
        pass


# termios stand-in: the attribute list is [iflag, oflag, cflag, lflag, ispeed, ospeed, cc, <raw console mode>]
_ENABLE_PROCESSED_INPUT, _ENABLE_LINE_INPUT, _ENABLE_ECHO_INPUT = 0x1, 0x2, 0x4
_ENABLE_VIRTUAL_TERMINAL_INPUT = 0x200
_TERMIOS_NAMES = {
    # local flags gnoc and tty.py use; only ISIG, ICANON and ECHO mean anything on a console
    "ISIG": 0x1, "ICANON": 0x2, "ECHO": 0x8, "ECHOE": 0x10, "ECHOK": 0x20, "ECHONL": 0x40, "NOFLSH": 0x80,
    "TOSTOP": 0x100, "IEXTEN": 0x8000,
    # input / output / control flags tty.cfmakeraw clears; accepted and ignored
    "IGNBRK": 0x1, "BRKINT": 0x2, "IGNPAR": 0x4, "PARMRK": 0x8, "INPCK": 0x10, "ISTRIP": 0x20, "INLCR": 0x40,
    "IGNCR": 0x80, "ICRNL": 0x100, "IXON": 0x400, "IXANY": 0x800, "IXOFF": 0x1000, "OPOST": 0x1,
    "CSIZE": 0x30, "CS8": 0x30, "PARENB": 0x100,
    "VMIN": 6, "VTIME": 5, "NCCS": 32,
    "TCSANOW": 0, "TCSADRAIN": 1, "TCSAFLUSH": 2, "TCIFLUSH": 0, "TCOFLUSH": 1, "TCIOFLUSH": 2,
}


def _kernel32():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.GetNumberOfConsoleInputEvents.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.FlushConsoleInputBuffer.argtypes = [wintypes.HANDLE]
    k.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    k.GetFileType.argtypes = [wintypes.HANDLE]
    return k


def _handle(fd):
    import msvcrt
    return msvcrt.get_osfhandle(fd if isinstance(fd, int) else fd.fileno())


def _console_mode(fd):
    import ctypes
    from ctypes import wintypes
    mode = wintypes.DWORD()
    try:
        h = _handle(fd)
    except OSError:
        return None
    return mode.value if _kernel32().GetConsoleMode(h, ctypes.byref(mode)) else None


def _termios_module():
    m = types.ModuleType("termios")
    for k, v in _TERMIOS_NAMES.items():
        setattr(m, k, v)

    class error(OSError):  # noqa: N801 - the name termios uses
        pass
    m.error = error

    def tcgetattr(fd):
        mode = _console_mode(fd)
        if mode is None:
            raise error(25, "Inappropriate ioctl for device")   # not a console: what termios says for a pipe
        lflag = ((m.ECHO if mode & _ENABLE_ECHO_INPUT else 0) | (m.ICANON if mode & _ENABLE_LINE_INPUT else 0)
                 | (m.ISIG if mode & _ENABLE_PROCESSED_INPUT else 0))
        return [0, 0, 0, lflag, 0, 0, [0] * m.NCCS, mode]

    def tcsetattr(fd, when, attrs):
        import msvcrt
        cur = _console_mode(fd)
        if cur is None:
            raise error(25, "Inappropriate ioctl for device")
        base = attrs[7] if len(attrs) > 7 and isinstance(attrs[7], int) else cur
        lflag = attrs[3]
        new = base & ~(_ENABLE_ECHO_INPUT | _ENABLE_LINE_INPUT | _ENABLE_PROCESSED_INPUT
                       | _ENABLE_VIRTUAL_TERMINAL_INPUT)
        if lflag & m.ECHO and lflag & m.ICANON:   # the console echoes only in line mode
            new |= _ENABLE_ECHO_INPUT
        if lflag & m.ICANON:
            new |= _ENABLE_LINE_INPUT
        else:
            new |= _ENABLE_VIRTUAL_TERMINAL_INPUT   # arrows and PgUp/PgDn arrive as ESC sequences, as on POSIX
        if lflag & m.ISIG:
            new |= _ENABLE_PROCESSED_INPUT
        if new == base and len(attrs) > 7:
            new = base   # restoring a saved state: exactly the mode that was there
        if when == m.TCSAFLUSH:
            _kernel32().FlushConsoleInputBuffer(_handle(fd))
        _kernel32().SetConsoleMode(_handle(fd), new)
        try:   # binary while keys are read one at a time (text mode holds a lone \r back), text again after
            msvcrt.setmode(fd if isinstance(fd, int) else fd.fileno(),
                           os.O_TEXT if lflag & m.ICANON else os.O_BINARY)
        except OSError:
            pass

    def tcflush(fd, queue):
        if _console_mode(fd) is not None:
            _kernel32().FlushConsoleInputBuffer(_handle(fd))

    def tcdrain(fd):
        return None

    def tcgetwinsize(fd):
        import shutil
        size = shutil.get_terminal_size()
        return (size.lines, size.columns)

    m.tcgetattr, m.tcsetattr, m.tcflush, m.tcdrain, m.tcgetwinsize = tcgetattr, tcsetattr, tcflush, tcdrain, \
        tcgetwinsize
    m.__all__ = [n for n in dir(m) if not n.startswith("_")]
    return m


def _key_waiting(h):
    """True when the console input buffer holds a keystroke that a read will return. Events a read never
    returns (key releases, bare Shift/Ctrl, focus, mouse, resize) are taken off the buffer so they cannot make a
    reader block."""
    import ctypes
    from ctypes import wintypes

    class KEY_EVENT_RECORD(ctypes.Structure):  # noqa: N801
        _fields_ = [("bKeyDown", wintypes.BOOL), ("wRepeatCount", wintypes.WORD),
                    ("wVirtualKeyCode", wintypes.WORD), ("wVirtualScanCode", wintypes.WORD),
                    ("uChar", wintypes.WCHAR), ("dwControlKeyState", wintypes.DWORD)]

    class _EVENT(ctypes.Union):
        _fields_ = [("KeyEvent", KEY_EVENT_RECORD), ("_pad", ctypes.c_byte * 16)]

    class INPUT_RECORD(ctypes.Structure):  # noqa: N801
        _fields_ = [("EventType", wintypes.WORD), ("Event", _EVENT)]

    k = _kernel32()
    k.PeekConsoleInputW.argtypes = [wintypes.HANDLE, ctypes.POINTER(INPUT_RECORD), wintypes.DWORD,
                                    ctypes.POINTER(wintypes.DWORD)]
    k.ReadConsoleInputW.argtypes = k.PeekConsoleInputW.argtypes
    rec = INPUT_RECORD()
    n = wintypes.DWORD()
    while True:
        if not k.PeekConsoleInputW(h, ctypes.byref(rec), 1, ctypes.byref(n)) or n.value == 0:
            return False
        if rec.EventType == 1 and rec.Event.KeyEvent.bKeyDown and rec.Event.KeyEvent.uChar != "\x00":
            return True
        k.ReadConsoleInputW(h, ctypes.byref(rec), 1, ctypes.byref(n))   # drop the event no read would return


def _fd_ready(f):
    """Readable without blocking? Console: a key is waiting. Pipe: bytes are buffered (or the writer closed).
    Anything else (a file, NUL): always."""
    import ctypes
    from ctypes import wintypes
    try:
        h = _handle(f)
    except (OSError, ValueError):
        return True   # closed: a read returns at once (EOF or an error), exactly like select on POSIX
    k = _kernel32()
    kind = k.GetFileType(h)
    if kind == 2:   # FILE_TYPE_CHAR: the console (or NUL)
        if _console_mode(f) is None:
            return True
        return _key_waiting(h)
    if kind == 3:   # FILE_TYPE_PIPE
        avail = wintypes.DWORD()
        if not k.PeekNamedPipe(h, None, 0, None, ctypes.byref(avail), None):
            return True   # broken pipe: the read will return EOF
        return avail.value > 0
    return True


def _is_socket(obj):
    import socket
    if isinstance(obj, socket.socket):
        return True
    if hasattr(obj, "fileno") and not hasattr(obj, "read") and not hasattr(obj, "readline"):
        return True   # a socket-like wrapper (ssl, websocket) that exposes only fileno()
    if isinstance(obj, int):
        try:
            _handle(obj)
            return False   # a C runtime file descriptor (stdin, a pipe end), not a socket handle
        except OSError:
            return True
    return False


def _patch_select():
    import select as _select
    if getattr(_select.select, "_gnoc", False):
        return
    orig = _select.select

    def select(rlist, wlist, xlist, timeout=None):
        rlist, wlist, xlist = list(rlist), list(wlist), list(xlist)
        others = [f for f in rlist if not _is_socket(f)]
        if not others:
            return orig(rlist, wlist, xlist, timeout) if (rlist or wlist or xlist) else ([], [], [])
        import time
        socks = [f for f in rlist if f not in others]
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            ready = [f for f in others if _fd_ready(f)]
            sr, sw, sx = (orig(socks, [s for s in wlist if _is_socket(s)], xlist, 0)
                          if (socks or wlist or xlist) else ([], [], []))
            if ready or sr or sw or sx:
                return ready + list(sr), list(sw), list(sx)
            if deadline is not None and time.monotonic() >= deadline:
                return [], [], []
            time.sleep(0.01 if deadline is None else min(0.01, max(0.0, deadline - time.monotonic())))

    select._gnoc = True
    _select.select = select


def _readline_module():
    """The readline API gnoc calls, for a Python without GNU readline or pyreadline3. input() keeps the console's
    own line editing (arrows, Home/End, F7 history); this keeps gnoc's history list and makes every other call a
    harmless no-op."""
    m = types.ModuleType("readline")
    hist = []
    m._gnoc_stub = True

    def add_history(line):
        hist.append(str(line))

    def get_current_history_length():
        return len(hist)

    def get_history_item(i):
        return hist[i - 1] if 1 <= i <= len(hist) else None

    def remove_history_item(i):
        if 0 <= i < len(hist):
            del hist[i]

    def replace_history_item(i, line):
        if 0 <= i < len(hist):
            hist[i] = line

    def clear_history():
        hist.clear()

    def read_history_file(path=None):
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                hist.extend(x.rstrip("\n") for x in f if x.strip())

    def write_history_file(path=None):
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(x + "\n" for x in hist[-get_history_length():])

    _len = [1000]

    def get_history_length():
        return _len[0]

    def set_history_length(n):
        _len[0] = 1000 if n is None or n < 0 else int(n)

    def get_line_buffer():
        return ""

    def get_endidx():
        return 0

    def get_begidx():
        return 0

    def _noop(*_a, **_k):
        return None

    for name, fn in dict(locals()).items():
        if callable(fn) and not name.startswith("_") and name != "m":
            setattr(m, name, fn)
    for name in ("parse_and_bind", "set_completer", "set_completer_delims", "set_pre_input_hook",
                 "set_startup_hook", "set_completion_display_matches_hook", "insert_text", "redisplay",
                 "read_init_file", "set_auto_history", "append_history_file"):
        setattr(m, name, _noop)
    m.get_completer = lambda: None   # noqa: E731
    m.get_completer_delims = lambda: " \t\n"   # noqa: E731
    return m


_NO_WINDOW, _OWN_WINDOW = 0x08000000, 0x00000008 | 0x00000010   # CREATE_NO_WINDOW; DETACHED_PROCESS|NEW_CONSOLE


def hide_child_consoles():
    """In a process with no console (pythonw: the gnoc window, a logon task), start console programs with a hidden
    console. Otherwise Windows gives every one of them (git, bash, nvidia-smi, llama-server...) a new visible
    terminal window that flashes up and closes. A caller asking for a console of its own still gets one."""
    if not IS_WINDOWS or getattr(subprocess.Popen, "_gnoc_hidden", False):
        return
    try:
        import ctypes
        if ctypes.windll.kernel32.GetConsoleWindow():
            return   # a terminal: children share it, as they should
    except (AttributeError, OSError):
        return
    orig = subprocess.Popen.__init__

    def __init__(self, *args, **kw):
        flags = kw.get("creationflags", 0) or 0
        if len(args) <= 12 and not flags & (_NO_WINDOW | _OWN_WINDOW):
            kw["creationflags"] = flags | _NO_WINDOW
        orig(self, *args, **kw)

    subprocess.Popen.__init__ = __init__
    subprocess.Popen._gnoc_hidden = True


def _patch_replace(wait_s=0.5):
    """os.replace on Windows fails while ANOTHER process or thread has the target open, even only to read it; POSIX
    just swaps the name. Every state file here is saved with os.replace and read by other chats, so a save that met
    a reader raised PermissionError and was lost. Retry for a moment; a refusal that lasts is still raised."""
    import time
    real = os.replace

    def replace(src, dst, **kw):
        end = time.monotonic() + wait_s
        while True:
            try:
                return real(src, dst, **kw)
            except PermissionError:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.01)
    os.replace = replace


def _patch_kill():
    """os.kill(pid, 0) asks "is it running?" everywhere else. On Windows signal 0 IS CTRL_C_EVENT, so the question
    failed for a live process or interrupted it: a live chat looked dead, and with it every gate that asks for one.
    An explicit signal.CTRL_C_EVENT (an enum, not a plain 0) still goes through."""
    real = os.kill

    def _probe(pid):
        if not pid_alive(pid):
            raise ProcessLookupError(3, "No such process")

    def kill(pid, sig):
        if type(sig) is int and sig == 0:
            return _probe(pid)
        return real(pid, sig)

    def killpg(pgid, sig):   # every gnoc "group" is a process tree
        if type(sig) is int and sig == 0:
            return _probe(pgid)
        return kill_tree(pgid)
    os.kill = kill
    if not hasattr(os, "killpg"):
        os.killpg = killpg


def is_console(stream):
    """True when `stream` is a real console. Windows' isatty() also says yes to NUL, which is what a tool's
    subprocess gets as stdin, so a line nobody typed counted as typed."""
    if not stream or not stream.isatty():
        return False
    if not IS_WINDOWS:
        return True
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return True   # not a file at all: a window's own stream, whose isatty() is its word
    import ctypes
    import msvcrt
    mode = ctypes.c_ulong()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(fd))   # type: ignore[attr-defined]
    return bool(k32.GetConsoleMode(handle, ctypes.byref(mode)))


def install():
    """Make the Windows process look enough like POSIX for gnoc. A no-op anywhere else, and idempotent."""
    if not IS_WINDOWS or _INSTALLED[0]:
        return
    _INSTALLED[0] = True
    sys.modules.setdefault("fcntl", _fcntl_module())
    sys.modules.setdefault("termios", _termios_module())   # before anything imports tty, which imports termios
    try:
        import readline  # noqa: F401 - pyreadline3 when installed
    except ImportError:
        sys.modules["readline"] = _readline_module()
    _patch_select()
    _patch_replace()
    import signal
    for name in ("SIGKILL", "SIGHUP", "SIGQUIT"):
        if not hasattr(signal, name):
            setattr(signal, name, signal.SIGTERM)
    _patch_kill()
    if not hasattr(os, "getpgid"):
        os.getpgid = lambda pid: pid   # noqa: E731
    if not hasattr(os, "getuid"):
        os.getuid = lambda: 1000   # noqa: E731 - "not root": nothing on Windows runs as uid 0
    if not hasattr(os, "geteuid"):
        os.geteuid = os.getuid
    if not hasattr(os, "ttyname"):
        os.ttyname = _ttyname   # one console window = one "terminal": per-window chat settings work as on POSIX
    os.environ.setdefault("PYTHONUTF8", "1")      # children (hooks, tests) print UTF-8 too
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    _console_vt()
    hide_child_consoles()
