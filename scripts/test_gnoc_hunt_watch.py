#!/usr/bin/env python3
"""gnoc_hunt_watch: each hunt-loop watcher on its own, with the turns it must leave alone.
Stdlib unittest, pure functions, no workspace, no model, no network.

    python3 -m pytest -q scripts/test_gnoc_hunt_watch.py
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_hunt_watch as W  # noqa: E402
from gnoc_core.intent import _NOPROVE  # noqa: E402

TOOLS = ("hunt_brief", "hypothesize", "http_request", "probe_matrix")
NOPROVE = "This is still a LEAD (not yet proven); the capability gate is not yet clear."


def run(state, ans, phase="PROBE", tools=3, probes=1, called=(), ready_draft=False):
    return W.after_turn(state, W.Turn(ans=ans, phase=phase, tools=tools, probes=probes, called=tuple(called),
                                      known_tools=TOOLS, ready_draft=ready_draft), _NOPROVE)


class ThinTurns(unittest.TestCase):
    def test_two_one_tool_turns_without_a_request_nudge(self):
        st = W.fresh()
        self.assertEqual(run(st, "recorded E3\nNEXT: a", tools=1, probes=0).nudges, [])
        out = run(st, "recorded E4\nNEXT: b", tools=1, probes=0)
        self.assertEqual(st["thin"], 2)
        self.assertIn("fired NO request", out.nudges[0])
        self.assertIn(("warn", "2 thin turns in a row (1 tool, 0 probes); nudging"), out.notes)

    def test_a_busy_turn_without_a_request_is_thin_too(self):
        st = W.fresh()
        run(st, "read ledger\nNEXT: a", tools=55, probes=0)
        self.assertIn("fired NO request", run(st, "read ledger\nNEXT: b", tools=20, probes=0).nudges[0])

    def test_a_turn_with_a_request_resets_it(self):
        st = W.fresh()
        run(st, "x\nNEXT: a", tools=1, probes=0)
        run(st, "fired it\nNEXT: b", tools=4, probes=2)
        self.assertEqual(st["thin"], 0)

    def test_needs_ready_and_other_phases_are_not_thin(self):
        st = W.fresh()
        for _ in range(3):
            self.assertEqual(run(st, "NEEDS: a phone number for signup", tools=1, probes=0).nudges, [])
            self.assertEqual(run(st, "comprehended\nNEXT: x", phase="COMPREHEND", tools=1, probes=0).nudges, [])
        self.assertEqual(st["thin"], 0)


class StuckNextLines(unittest.TestCase):
    def test_three_undone_repeats_nudge_and_name_the_tool(self):
        st = W.fresh()
        outs = [run(st, "NEXT: Call hypothesize", phase="HYPOTHESIZE") for _ in range(3)]
        self.assertEqual([o.nudges for o in outs[:2]], [[], []])
        self.assertIn("make the hypothesize tool call itself", outs[2].nudges[0])
        self.assertNotIn("http_request", outs[2].nudges[0])

    def test_a_line_naming_no_tool_gets_the_request_nudge(self):
        st = W.fresh()
        outs = [run(st, "NEXT: fire the cross-user read", phase="HYPOTHESIZE") for _ in range(3)]
        self.assertIn("fire that exact request now with http_request", outs[2].nudges[0])

    def test_the_stop_count_pauses_and_clears(self):
        st = W.fresh()
        outs = [run(st, "NEXT: Call hypothesize", phase="HYPOTHESIZE") for _ in range(W.NEXT_REPEAT_STOP)]
        self.assertEqual([o.stop for o in outs], [""] * (W.NEXT_REPEAT_STOP - 1) + ["next"])
        self.assertEqual(outs[-1].nudges, [])   # no nudge for a hunt that is being handed back
        self.assertEqual((st["next"], st["next_reps"]), ("", 0))
        self.assertTrue(any(lv == "stop" and "never done" in t for lv, t in outs[-1].notes))

    def test_doing_what_it_says_is_never_stuck(self):
        st = W.fresh()
        for _ in range(W.NEXT_REPEAT_STOP + 3):
            out = run(st, "NEXT: Call hunt_brief", phase="COMPREHEND", called=["hunt_brief"])
            self.assertEqual((out.stop, out.nudges), ("", []))


class NoProgress(unittest.TestCase):
    def test_two_still_a_lead_turns_force_a_decision_and_report_the_count(self):
        st = W.fresh()
        self.assertEqual(run(st, NOPROVE, probes=0, tools=4).nudges, [])
        out = run(st, NOPROVE, probes=0, tools=4)
        self.assertIn("Do not update the same edge again", out.nudges[0])
        # the old line said "3 turns" after two (it added one to the count)
        self.assertIn(("warn", "2 turns re-concluding 'still a lead' with no new probe; forcing a decision"),
                      out.notes)
        self.assertEqual(st["noprove"], 0)   # it starts counting again after the decision is forced

    def test_a_probe_a_handoff_or_a_real_finding_is_not_no_progress(self):
        st = W.fresh()
        run(st, NOPROVE, probes=0, tools=4)
        run(st, NOPROVE, probes=2, tools=4)
        self.assertEqual(st["noprove"], 0)
        run(st, NOPROVE, probes=0, tools=4)
        run(st, NOPROVE + "\nNEEDS: an account", probes=0, tools=4)
        self.assertEqual(st["noprove"], 0)
        run(st, "PROVEN: captured victim B's billing record (200).", probes=0, tools=4)
        self.assertEqual(st["noprove"], 0)


class ReadyAndNoAnswer(unittest.TestCase):
    def test_ready_without_a_draft_is_nudged_and_with_one_is_not(self):
        out = run(W.fresh(), "READY: the hunt is live on the seam")
        self.assertIn("READY means build_report has written a draft", out.nudges[0])
        self.assertEqual(run(W.fresh(), "READY: reports/drafts/zz/idor/", ready_draft=True).nudges, [])

    def test_no_answer_backs_off_then_stops_and_a_real_answer_resets(self):
        st = W.fresh()
        cut = "(gnoc: the model repeated itself twice and gave no answer, so this turn ends here.)"
        self.assertEqual((run(st, "").backoff, run(st, cut).backoff), (5, 10))
        out = run(st, "   ")
        self.assertEqual((out.stop, out.backoff), ("empty", 0))
        st = W.fresh()
        run(st, "")
        run(st, "fired GET /api/orders: 401\nNEXT: as identity A")
        self.assertEqual(st["empty"], 0)

    def test_gnoc_text_that_quotes_the_model_mid_answer_is_still_an_answer(self):
        st = W.fresh()
        run(st, "Summary: earlier (gnoc: the model repeated itself) but now: fired GET /x, 403.")
        self.assertEqual(st["empty"], 0)


class OneNudge(unittest.TestCase):
    def test_every_detector_s_nudge_is_kept_in_order_and_capped(self):
        st = W.fresh()
        for _ in range(2):
            out = run(st, NOPROVE + "\nNEXT: Call hypothesize", tools=1, probes=0)
        text = out.nudge_text()
        self.assertEqual(len(out.nudges), 2)   # thin and no progress; the NEXT line has repeated only once
        self.assertLess(text.index("fired NO request"), text.index("Do not update the same edge"))
        out = run(st, NOPROVE + "\nNEXT: Call hypothesize", tools=1, probes=0)
        text = out.nudge_text()
        self.assertLess(text.index("fired NO request"), text.index("never called hypothesize"))
        self.assertLessEqual(len(text), W.NUDGE_CAP)
        self.assertEqual(W.Outcome().nudge_text(), "")

    def test_a_ready_line_is_a_handoff_so_only_its_own_nudge_fires(self):
        st = W.fresh()
        for _ in range(3):
            out = run(st, NOPROVE + "\nREADY: soon", tools=1, probes=0)
        self.assertEqual(len(out.nudges), 1)
        self.assertIn("READY means", out.nudges[0])

    def test_the_state_is_plain_json(self):
        import json
        st = W.fresh()
        run(st, "NEXT: x")
        self.assertEqual(json.loads(json.dumps(st)), st)
        self.assertTrue(all(isinstance(re.escape(k), str) for k in st))


if __name__ == "__main__":
    unittest.main()
