#!/usr/bin/env python3
"""2026-12-14: one function runs a line the person typed, for both front doors.

gnoc code's window copied parts of the terminal's input loop and missed others: "hunt chat.example.com" typed in the
window went straight to the model, no scope was made, and the hunt stalled on refusals. The loop's per-line dispatch
is now gnoc_core.cli.handle_line. The terminal's repl() calls it, and gnoc code calls it for a line the person typed.

    python3 -m pytest -q scripts/test_gnoc_handle_line_20261214.py
"""
import inspect
import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
from gnoc_core import cli  # noqa: E402


class FakeAgent:
    def __init__(self, plan_mode=False):
        self.s = {"sid": "s1", "plan_mode": plan_mode}
        self.ctx = types.SimpleNamespace(program="")
        self.calls = []
        self._typed_line = None

    def turn(self, text):
        self.calls.append(("turn", text, self.s.get("_typed")))
        return "answered"

    def hunt(self, prog, goal):
        self.calls.append(("hunt", prog, goal))


class _Base(unittest.TestCase):
    def setUp(self):
        self.seen = []
        patches = [
            mock.patch.object(G, "goal_after_turn", lambda a, line: self.seen.append(("goal_after_turn", line))),
            mock.patch.object(G, "_goal_reenter", lambda a: None),
            mock.patch.object(G, "suggest_next_prompt", lambda a, ans: ""),
            mock.patch.object(G, "expand_mentions", lambda line: line + " [file]" if "@" in line else line),
            mock.patch.object(G, "_plan_request", lambda a, line: self.seen.append(("plan", line))),
            mock.patch.object(G, "auto_hunt_request", lambda line: ("prog1", "g") if line == "hunt prog1" else None),
            mock.patch.object(cli, "intake_request", lambda line: None),
            mock.patch.object(cli, "endpoint_hunt_request",
                              lambda line: {"host": "h.example.com"} if "h.example.com" in line else None),
            mock.patch.object(cli, "endpoint_then_hunt", lambda a, req: self.seen.append(("endpoint", req))),
            mock.patch("gnoc_repair.pending", lambda: []),
            mock.patch("gnoc_wspointer.request", lambda line: None),
            mock.patch("gnoc_notify.turn_done", lambda *a, **k: False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class OneDispatchForBothFrontDoors(_Base):
    def test_the_terminal_loop_calls_it(self):
        src = inspect.getsource(cli.repl)
        self.assertIn('handle_line(agent, line, legacy) == "exit"', src)
        # the dispatch lives in one place: the loop no longer carries its own copy
        self.assertNotIn("endpoint_then_hunt(agent, ep_req)", src)
        self.assertNotIn("_plan_request(agent, line)", src)

    def test_the_facade_exports_it(self):
        self.assertIs(G.handle_line, cli.handle_line)

    def test_a_message_is_a_turn_marked_as_typed_and_the_goal_follows(self):
        a = FakeAgent()
        self.assertIsNone(cli.handle_line(a, "  fix the login bug  "))
        self.assertEqual(a.calls, [("turn", "fix the login bug", "fix the login bug")])
        self.assertIn(("goal_after_turn", "fix the login bug"), self.seen)

    def test_a_mention_attaches_the_file_to_the_turn(self):
        a = FakeAgent()
        cli.handle_line(a, "read @notes.md")
        self.assertEqual(a.calls[0][1], "read @notes.md [file]")

    def test_a_named_endpoint_makes_its_scope_and_does_not_reach_the_model(self):
        a = FakeAgent()
        cli.handle_line(a, "hunt h.example.com")
        self.assertEqual(self.seen, [("endpoint", {"host": "h.example.com"})])
        self.assertEqual(a.calls, [])

    def test_a_hunt_order_starts_the_hunt(self):
        a = FakeAgent()
        cli.handle_line(a, "hunt prog1")
        self.assertEqual(a.calls, [("hunt", "prog1", "g")])

    def test_plan_mode_proposes_first(self):
        a = FakeAgent(plan_mode=True)
        cli.handle_line(a, "add a cache")
        self.assertEqual(self.seen, [("plan", "add a cache")])
        self.assertEqual(a.calls, [])

    def test_an_empty_line_does_nothing(self):
        a = FakeAgent()
        self.assertIsNone(cli.handle_line(a, "   "))
        self.assertEqual(a.calls, [])


class SlashCommands(_Base):
    def test_the_line_is_the_typed_marker_while_the_command_runs_and_only_then(self):
        a = FakeAgent()
        during = []

        def slash(agent, line, legacy):
            during.append(agent._typed_line is line)
            return None
        with mock.patch.object(G, "handle_slash", slash):
            cli.handle_line(a, "/file draft")
        self.assertEqual(during, [True])
        self.assertIsNone(a._typed_line)

    def test_exit_is_returned_to_the_caller(self):
        a = FakeAgent()
        with mock.patch.object(G, "handle_slash", lambda *x: "exit"):
            self.assertEqual(cli.handle_line(a, "/exit"), "exit")

    def test_a_command_is_never_read_as_a_hunt_order_or_a_mention(self):
        a = FakeAgent()
        got = []
        with mock.patch.object(G, "handle_slash", lambda agent, line, legacy: got.append(line)):
            cli.handle_line(a, "/hunt h.example.com @x")
        self.assertEqual(got, ["/hunt h.example.com @x"])
        self.assertEqual(self.seen, [])

    def test_a_ctrl_c_left_over_is_spent_before_the_command(self):
        a = FakeAgent()
        G.INTERRUPT.set()
        self.addCleanup(G.INTERRUPT.clear)
        with mock.patch.object(G, "handle_slash", lambda *x: None):
            cli.handle_line(a, "/model")
        self.assertFalse(G.INTERRUPT.is_set())


class TheWindowsKeyboard(unittest.TestCase):
    """/schedule add and /defender schedule need the typed line AND a keyboard. A window's worker has /dev/null on
    stdin; it says its lines are typed with KEYBOARD_ELSEWHERE, in its own process only."""

    def setUp(self):
        from gnoc_core import commands
        self.C = commands
        self.addCleanup(lambda: self.C.KEYBOARD_ELSEWHERE.__setitem__(0, False))

    def test_off_by_default_so_a_pipe_is_not_a_keyboard(self):
        self.assertFalse(self.C.KEYBOARD_ELSEWHERE[0])
        self.assertFalse(self.C._from_terminal(types.SimpleNamespace(stdin=open(os.devnull))))

    def test_a_window_that_says_so_is_a_keyboard(self):
        self.C.KEYBOARD_ELSEWHERE[0] = True
        self.assertTrue(self.C._from_terminal(types.SimpleNamespace(stdin=None)))

    def test_the_typed_line_must_still_be_the_one_read(self):
        self.C.KEYBOARD_ELSEWHERE[0] = True
        a = FakeAgent()
        a._typed_line = "/schedule rm 1"           # equal text, another object: still refused
        out = []
        with mock.patch.object(G, "say", lambda *x, **k: out.append(" ".join(map(str, x)))):
            self.C.handle_slash(a, "".join(["/schedule rm ", "1"]), {})   # built at run time: another object
        self.assertTrue(any("runs only from a line you typed" in o for o in out), out)


if __name__ == "__main__":
    unittest.main()
