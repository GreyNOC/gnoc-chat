#!/usr/bin/env python3
"""gnoc_wspointer.py - which folder is the hunt workspace, remembered from one launch to the next.

The hunt workspace (targets/, reports/, the hunt state) is GNOC_WORKSPACE, and without it ~/.gnoc
(%USERPROFILE%\\.gnoc on Windows). Nothing in the chat could move it: asked "please set up the hunt workspace in
Hunting on drive B", the lead changed directory to B:\\ five times and asked for a skill called change_dir
(Windows drive, 2026-12-11), and a scope intake would still have written to C:\\Users\\<you>\\.gnoc\\targets.

The choice is one line in gnoc's data folder (the folder the launcher keeps the Python environment in). Both
launchers read it when GNOC_WORKSPACE is not set, so it takes effect on the next start: the launcher is what links
scripts/ and docs/ into a workspace and creates its folders.
"""
import os
import re

WIN = os.name == "nt"


def data_dir():
    """The launcher's DATA folder: %LOCALAPPDATA%\\gnoc-chat on Windows, ~/.local/share/gnoc-chat elsewhere."""
    if WIN:
        return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "gnoc-chat")
    return os.path.join(os.path.expanduser("~"), ".local", "share", "gnoc-chat")


def pointer_path():
    return os.path.join(data_dir(), "workspace")


def saved():
    """The remembered workspace folder, or '' (none saved, or it no longer exists)."""
    try:
        with open(pointer_path(), encoding="utf-8") as fh:
            path = fh.readline().strip()
    except OSError:
        return ""
    return path if path and os.path.isdir(path) else ""


def _norm(path):
    p = os.path.expandvars(os.path.expanduser(str(path or "").strip().strip('"').strip("'")))
    if WIN and re.fullmatch(r"[A-Za-z]:", p):
        p += "\\"
    return os.path.abspath(p) if p else ""


def save(path, current=""):
    """Make `path` the hunt workspace from the next start on. Returns (ok, message)."""
    p = _norm(path)
    if not p:
        return False, "not set: name the folder, e.g. /workspace B:\\Hunting"
    if not os.path.splitdrive(p)[1].strip("\\/"):
        return False, (f"not set: {p} is a whole drive. Pick a folder on it, e.g. "
                       f"{os.path.join(p, 'Hunting')}")
    if os.path.isfile(p):
        return False, f"not set: {p} is a file, not a folder"
    try:
        os.makedirs(os.path.join(p, "targets"), exist_ok=True)
        os.makedirs(data_dir(), exist_ok=True)
        with open(pointer_path(), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(p + "\n")
    except OSError as e:
        return False, f"not set: {p}: {e.strerror or e}"
    same = bool(current) and os.path.normcase(os.path.abspath(current)) == os.path.normcase(p)
    if same:
        return True, f"the hunt workspace is already {p}; it stays the workspace from now on"
    env = os.environ.get("GNOC_WORKSPACE_FROM") == "env"   # the launcher says where the current one came from
    return True, (f"hunt workspace -> {p} (targets\\ is ready there). It takes effect the next time gnoc starts: "
                  "type q, then start gnoc chat again the way you did."
                  + (" GNOC_WORKSPACE is set in your environment and wins over this until you remove it."
                     if env else ""))


_ASK = re.compile(r"\b(?:set ?up|setup|use|make|move|switch|change|put|create|start)\b.{0,40}?\b(?:hunt(?:ing)?\s+)?"
                  r"(?:workspace|work\s*space)\b", re.I)
_EXPLICIT = re.compile(r"""(?:"([^"]+)"|'([^']+)'|([A-Za-z]:[\\/][^\s"'<>|,;]*)|([A-Za-z]:)(?=[\s,.;!?]|$)|"""
                       r"""((?:~|/)[^\s"'<>|,;]*))""")
_ON_DRIVE = re.compile(r"\b(?:in|at|to|into|under)\s+(?:a\s+folder\s+(?:called|named)\s+)?['\"]?([\w.\- ]{1,60}?)['\"]?"
                       r"\s+on\s+(?:the\s+)?(?:drive\s+([A-Za-z])\b|([A-Za-z])\s*(?:drive|:))", re.I)


def request(text):
    """The folder a chat message asks to make the hunt workspace, or None.
    'please set up the hunt workspace in Hunting on drive B' -> 'B:\\Hunting' (Windows)
    'use B:\\hunts as the workspace' -> 'B:\\hunts'."""
    t = str(text or "").strip()
    if not t or len(t) > 300 or t.endswith("?") or not _ASK.search(t):
        return None
    m = _ON_DRIVE.search(t)
    if m and WIN:
        name = m.group(1).strip().strip(".")
        letter = (m.group(2) or m.group(3)).upper()
        if name and not re.fullmatch(r"(?:the|a|my)", name, re.I):
            return f"{letter}:\\{name}"
    for g in _EXPLICIT.finditer(t):
        raw = next(x for x in g.groups() if x).rstrip(".,;!?)")
        if not re.fullmatch(r"[A-Za-z]:", raw):
            raw = raw.rstrip(":")      # a sentence's colon, not a drive's
        if raw:
            return raw
    return None
