#!/usr/bin/env python3
"""2026-12-14: gnoc chat's questions to the person go through gnoc_core.asking, so a window can answer them.

gnoc code's worker has /dev/null on stdin: /send's "type yes", /save's folder, the collab "is this a real engagement",
the filing confirmation and a plan's "enter = implement" all failed there as if nobody answered. At the terminal
nothing changes: ask() is input(). A front door without a keyboard puts its own asker in ASKER.

    python3 -m pytest -q scripts/test_gnoc_asking_20261214.py
"""
import inspect
import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent  # noqa: E402,F401 - binds the facade the modules below read
from gnoc_core import asking  # noqa: E402


class _Asker(unittest.TestCase):
    def setUp(self):
        self.asked = []
        self.addCleanup(lambda: asking.ASKER.__setitem__(0, None))

    def answer(self, reply):
        asking.ASKER[0] = lambda prompt: (self.asked.append(prompt), reply)[1]


class TheTerminalIsUnchanged(_Asker):
    def test_with_no_asker_a_question_is_input(self):
        with mock.patch("builtins.input", lambda p: "typed " + p):
            self.assertEqual(asking.ask("q? "), "typed q? ")

    def test_a_pipe_on_stdin_cannot_be_asked(self):
        with mock.patch.object(asking, "sys", types.SimpleNamespace(stdin=open(os.devnull), stdout=sys.stdout)):
            self.assertFalse(asking.can_ask())


class AWindowAnswers(_Asker):
    def test_the_window_gets_the_question_as_plain_text(self):
        self.answer("yes")
        self.assertTrue(asking.can_ask())
        self.assertEqual(asking.ask("\x1b[33m  send this exact email message now? type yes > \x1b[0m"), "yes")
        self.assertEqual(self.asked, ["send this exact email message now? type yes >"])

    def test_no_answer_is_the_end_of_input(self):
        self.answer(None)
        with self.assertRaises(EOFError):
            asking.ask("q?")

    def test_the_filing_confirmation_asks_the_window(self):
        import gnoc_file
        self.answer("FILE IT")
        self.assertEqual(gnoc_file._default_confirm("type FILE IT > "), "FILE IT")
        self.answer(None)
        self.assertIsNone(gnoc_file._default_confirm("type FILE IT > "))

    def test_the_collab_question_asks_the_window(self):
        from gnoc_core import cli
        self.answer("y")
        with mock.patch.object(gnoc_agent, "say", lambda *a, **k: None):
            self.assertTrue(cli._ask_collab({"hosts": ["a.example.com"], "handoff": "H.md"}))
        self.answer("")
        with mock.patch.object(gnoc_agent, "say", lambda *a, **k: None):
            self.assertFalse(cli._ask_collab({"hosts": [], "handoff": "H.md"}))


class EveryQuestionGoesThroughIt(unittest.TestCase):
    def test_no_converted_question_reads_input_itself(self):
        from gnoc_core import cli, commands
        import gnoc_file
        from gnoc_tools import plan
        for fn in (cli._ask_collab, cli._repair_offer, commands._repair_kit, gnoc_file._default_confirm,
                   plan._plan_request):
            src = inspect.getsource(fn)
            self.assertNotIn("input(", src, fn.__name__)
            self.assertNotIn("stdin.isatty()", src, fn.__name__)
        src = inspect.getsource(commands.handle_slash)
        for prompt in ("send this exact", "save {os.path.basename(src)} to"):
            i = src.index(prompt)
            self.assertIn("_ask(", src[i - 120:i], prompt)


if __name__ == "__main__":
    unittest.main()
