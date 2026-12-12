#!/usr/bin/env python3
"""gnoc launcher for native Windows (the Python twin of the POSIX `gnoc-launcher` script).

The Windows installer (install-windows.ps1) copies the release into %LOCALAPPDATA%\\gnoc-chat\\app\\<version> and
writes a `gnoc.cmd` that runs this file with the Python it found. This file:
  1. builds gnoc's private Python environment on first run (or when requirements.txt changed), in
     %LOCALAPPDATA%\\gnoc-chat\\venv, with the same hash-pinned requirements as Linux and macOS,
  2. makes sure the workspace (%USERPROFILE%\\.gnoc, or GNOC_WORKSPACE) exists,
  3. once a day asks gnoc_update.py whether a newer release is out (and hands over to its launcher),
  4. runs scripts/gnoc with the private environment's Python and every argument it was given.

In the bundled Windows build (setup.exe / the portable .exe), gnoc.exe and gnoc-chat.exe run this file with the
Python that ships beside them and set GNOC_BUNDLED=1: step 1 is skipped, the packages are already installed.

It runs on every platform (the test suite checks it on Linux) but only Windows uses it. `gnoc gui` opens the
desktop window (scripts/gnoc_gui.py) instead of the terminal chat.
"""
import os
import subprocess
import sys
import zlib

APP = os.path.dirname(os.path.abspath(__file__))
WIN = os.name == "nt"
DATA = (os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "gnoc-chat") if WIN
        else os.path.join(os.path.expanduser("~"), ".local", "share", "gnoc-chat"))


def _say(msg):
    if sys.stderr is not None:   # pythonw (the Start menu window) has no console to write to
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()


def venv_python(venv):
    return os.path.join(venv, "Scripts", "python.exe") if WIN else os.path.join(venv, "bin", "python")


def _want():
    with open(os.path.join(APP, "requirements.txt"), "rb") as f:
        return str(zlib.crc32(f.read()))


def ensure_venv(venv):
    """The private environment, built once and rebuilt when requirements.txt changes. Returns its python."""
    py = venv_python(venv)
    want = _want()
    stamp = os.path.join(venv, ".gnoc-requirements")
    try:
        with open(stamp) as f:
            have = f.read().strip()
    except OSError:
        have = ""
    if os.path.isfile(py) and have == want:
        return py
    _say(f"gnoc: setting up its Python environment in {venv} (one time, about a minute)...")
    if not os.path.isfile(py):
        r = subprocess.run([sys.executable, "-m", "venv", venv], capture_output=True, text=True)
        if r.returncode != 0 or not os.path.isfile(py):
            _say("gnoc: could not create a Python virtual environment.\n"
                 "      Reinstall Python 3.10+ from python.org (tick 'Add python.exe to PATH') and try again.\n"
                 + (r.stderr or "").strip()[-400:])
            sys.exit(1)
    r = subprocess.run([py, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--require-hashes",
                        "-r", os.path.join(APP, "requirements.txt")])
    if r.returncode != 0:
        _say("gnoc: installing gnoc's Python packages failed (see above). Check the internet connection and run "
             "gnoc again.")
        sys.exit(1)
    with open(stamp, "w") as f:
        f.write(want)
    return py


def _is_link(path):
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)   # Python 3.12+
    if isjunction is not None:
        return isjunction(path)
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)   # FILE_ATTRIBUTE_REPARSE_POINT
    except (OSError, AttributeError):
        return False


def _junction(link, target):
    """Point `link` at the folder `target`: a directory junction on Windows (no admin or developer mode needed, and
    every program follows it like a folder), a symlink elsewhere. A real folder at `link` is the user's: kept."""
    if os.path.exists(link) and not _is_link(link):
        return
    if _is_link(link) and os.path.realpath(link) == os.path.realpath(target):
        return
    try:
        if _is_link(link):
            if WIN:
                os.rmdir(link)   # a junction is removed like an empty folder; its target is untouched
            else:
                os.remove(link)
        if WIN:
            _make_junction(target, link)
        else:
            os.symlink(target, link)
    except OSError:
        pass


def _make_junction(target, link):
    """A directory junction without a shell. `cmd /c mklink /J <link> <target>` let cmd re-read both paths, so a
    profile folder with `&`, `|` or `^` in its name (C:\\Users\\a&b) ran the rest as a command. The stdlib's
    _winapi.CreateJunction makes the same junction with no command line at all; mklink stays only as the fallback
    for a Python without it, with the characters cmd would act on refused."""
    try:
        import _winapi
        _winapi.CreateJunction(target, link)
        return
    except (ImportError, AttributeError):
        pass
    if any(c in link + target for c in '&|<>^%!"\r\n'):
        return
    subprocess.run(["cmd", "/c", "mklink", "/J", link, target], capture_output=True)


def ensure_workspace(py, ws):
    os.makedirs(ws, exist_ok=True)
    # The workspace's scripts/ and docs/ point back at the program files, as on Linux. A normal Windows user may not
    # make symlinks, but may make a directory junction, which every program follows the same way.
    for d in ("scripts", "docs"):
        _junction(os.path.join(ws, d), os.path.join(APP, d))
    need = not (os.path.isdir(os.path.join(ws, ".claude", "state", "hunt-loop"))
                and os.path.isdir(os.path.join(ws, "reports", "drafts")))
    if need:
        subprocess.run([py, os.path.join(APP, "scripts", "gnoc_setup.py"), "--workspace"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def maybe_update(py, argv):
    if os.environ.get("GNOC_NO_UPDATE_CHECK", "0") == "1" or os.environ.get("GNOC_JUST_UPDATED"):
        return
    if sys.stdin is None or sys.stderr is None or not (sys.stdin.isatty() and sys.stderr.isatty()):
        return
    upd = os.path.join(APP, "scripts", "gnoc_update.py")
    if not os.path.isfile(upd):
        return
    try:
        new = subprocess.run([py, upd, "notice"], stdout=subprocess.PIPE, text=True).stdout.strip()
    except OSError:
        return
    here = os.path.abspath(__file__)
    if new and os.path.isfile(new) and os.path.abspath(new) != here:
        os.environ["GNOC_JUST_UPDATED"] = "1"
        sys.exit(subprocess.call([sys.executable, new] + argv))


def choose_workspace():
    """GNOC_WORKSPACE if set, else the folder chosen in the chat with /workspace (scripts/gnoc_wspointer.py writes it
    into DATA), else ~/.gnoc. GNOC_WORKSPACE_FROM tells the chat which, so it can say when the environment wins."""
    if os.environ.get("GNOC_WORKSPACE"):
        os.environ["GNOC_WORKSPACE_FROM"] = "env"
    else:
        saved = ""
        try:
            with open(os.path.join(DATA, "workspace"), encoding="utf-8") as fh:
                saved = fh.readline().strip()
        except OSError:
            pass
        ok = bool(saved) and os.path.isdir(saved)
        os.environ["GNOC_WORKSPACE_FROM"] = "saved" if ok else "default"
        os.environ["GNOC_WORKSPACE"] = saved if ok else os.path.join(os.path.expanduser("~"), ".gnoc")
    return os.environ["GNOC_WORKSPACE"]


def main(argv):
    if argv[:1] == ["__prepare"]:   # the installer's last step: workspace and first-run files, start nothing
        os.environ["GNOC_LAUNCHER_PREPARE"] = "1"
        argv = argv[1:]
    if argv[:1] == ["update"]:
        return subprocess.call([sys.executable, os.path.join(APP, "scripts", "gnoc_update.py"), "update"] + argv[1:])
    venv = os.environ.get("GNOC_VENV") or os.path.join(DATA, "venv")
    ws = choose_workspace()
    os.environ["GNOC_WS"] = ws
    os.environ.setdefault("GNOC_ALLOW_STOCK", "1")
    # UTF-8 mode for gnoc itself: on Windows open() defaults to the code page (cp1252) and gnoc reads and writes
    # UTF-8 everywhere; a page with an arrow in it failed every web_fetch (2026-12-11). It has to be set before
    # the interpreter starts, so it is set here, for the child.
    os.environ.setdefault("PYTHONUTF8", "1")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    # The bundled build (gnoc.exe / gnoc-chat.exe, the installer and the portable .exe) carries its own Python with
    # every package already installed: use it as it is, no private environment to build.
    py = sys.executable if os.environ.get("GNOC_BUNDLED") == "1" else ensure_venv(venv)
    ensure_workspace(py, ws)
    if os.environ.get("GNOC_LAUNCHER_PREPARE") == "1":   # the installer: build everything now, start nothing
        return 0
    os.environ["PATH"] = os.path.dirname(py) + os.pathsep + os.environ.get("PATH", "")
    if argv[:1] != ["gui"]:
        maybe_update(py, argv)
    if argv[:1] == ["gui"]:
        gui_py = py
        if WIN:   # the window needs no console: pythonw.exe, so no black box opens behind it
            w = os.path.join(os.path.dirname(py), "pythonw.exe")
            gui_py = w if os.path.isfile(w) else py
            subprocess.Popen([gui_py, os.path.join(APP, "scripts", "gnoc_gui.py")] + argv[1:])
            return 0   # the window runs on its own; the terminal that typed `gnoc gui` is free again
        target = [gui_py, os.path.join(APP, "scripts", "gnoc_gui.py")] + argv[1:]
    else:
        target = [py, os.path.join(APP, "scripts", "gnoc")] + argv
    # Windows has no exec(): run gnoc as a child that shares this console, and pass Ctrl-C to it alone.
    if WIN:
        import signal
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        return subprocess.call(target)
    os.execv(py, target)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
