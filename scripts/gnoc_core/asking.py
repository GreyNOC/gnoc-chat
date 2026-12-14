"""The questions gnoc chat puts to the person: one way in, whichever front door they are at.

At the terminal a question is a line read from the keyboard, as it always was. gnoc code's window has no keyboard on
stdin (its worker's stdin is /dev/null), so before 2026-12-14 every question there failed as if nobody answered:
/send never sent, /save never asked where, a plan never offered to start. Its worker now puts an asker here, which
shows the question in the window and waits for the person's answer (the user 2026-12-14: gnoc code is gnoc chat's
window, with its rules and capabilities). The asker is set by a front door's own process, never by a tool.
"""
import re
import sys

# The front door's asker: ask(prompt_text) -> the answer, or None when the person gave none (closed, timed out, Stop).
ASKER = [None]

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|[\x01\x02]")


def can_ask():
    """Can a question be put to the person right now: a window that answers, or a terminal on stdin and stdout."""
    if ASKER[0] is not None:
        return True
    try:
        return bool(sys.stdin and sys.stdin.isatty() and sys.stdout and sys.stdout.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def ask(prompt=""):
    """The person's answer to one question, as input() gives it. No answer raises EOFError, as input() does at the
    end of its input, so every caller's "nobody answered" path stays the one it had."""
    fn = ASKER[0]
    if fn is None:
        return input(prompt)
    got = fn(_ANSI.sub("", str(prompt)).strip())
    if got is None:
        raise EOFError("no answer")
    return str(got)
