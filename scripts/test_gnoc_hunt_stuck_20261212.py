#!/usr/bin/env python3
"""Regressions from the 2026-12-12 crypto /goal hunt: a 4B lead ended 25 turns in a row on "NEXT: Call hypothesize"
with one ~50-token answer each. The nudge fired every turn and nothing escalated. Every tournament dropped all of its
proposals, the directive still said "Call hypothesize", and after "(gnoc: the model repeated itself twice ...)" the
loop went straight into another turn.
Stdlib unittest, temp dirs only, no model, no network.

    python3 -m pytest -q scripts/test_gnoc_hunt_stuck_20261212.py
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_hunt as H  # noqa: E402
import gnoc_hunt_watch as W  # noqa: E402

TOOLS = ("hunt_brief", "hypothesize", "http_request", "hunt_hypothesis", "js_mine")


class StuckNext(unittest.TestCase):
    """gnoc_hunt_watch.stuck_next: a repeat is the same NEXT line in a turn that did not do it."""

    def test_the_same_line_undone_counts_up(self):
        nxt, reps, tool = W.stuck_next("did nothing\nNEXT: Call hypothesize to get crown-aimed hypotheses.",
                                       "call hypothesize to get crown-aimed hypotheses.", 3, called=(), tools=TOOLS)
        self.assertEqual((reps, tool), (4, "hypothesize"))
        self.assertEqual(nxt, "call hypothesize to get crown-aimed hypotheses.")

    def test_a_turn_that_called_the_named_tool_is_not_a_repeat(self):
        _, reps, tool = W.stuck_next("NEXT: Call hunt_brief to get the current state.",
                                     "call hunt_brief to get the current state.", 4, called=["hunt_brief"], tools=TOOLS)
        self.assertEqual((reps, tool), (0, "hunt_brief"))

    def test_calling_some_other_tool_does_not_clear_it(self):
        _, reps, _ = W.stuck_next("NEXT: call hypothesize", "call hypothesize", 1, called=["read_file"], tools=TOOLS)
        self.assertEqual(reps, 2)

    def test_a_different_line_or_no_line_resets(self):
        self.assertEqual(W.stuck_next("NEXT: fire GET /api/x", "call hypothesize", 5, tools=TOOLS)[1], 0)
        self.assertEqual(W.stuck_next("no next line here", "call hypothesize", 5, tools=TOOLS), ("", 0, ""))
        self.assertEqual(W.stuck_next(None, "", 0), ("", 0, ""))

    def test_a_line_that_names_no_tool_still_counts_but_names_none(self):
        _, reps, tool = W.stuck_next("NEXT: probe the /exchange-pro redirect", "probe the /exchange-pro redirect", 0,
                                     tools=TOOLS)
        self.assertEqual((reps, tool), (1, ""))


class DryTournaments(unittest.TestCase):
    """A tournament that keeps nothing says what to do instead, and two in a row stop the directive asking for it."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-dry-")
        self.saved = H.WS
        H.WS = self.tmp
        self.prog = "zz-dry"
        self.gdir = os.path.join(self.tmp, "targets", self.prog, "hunts", "gnoc")
        os.makedirs(self.gdir)
        with open(os.path.join(self.tmp, "targets", self.prog, "SCOPE.txt"), "w") as fh:
            fh.write("URL            api.zz-dry.test\t[bounty]\n")
        with open(os.path.join(self.gdir, "known-paths.txt"), "w") as fh:
            fh.write("/api/orders\n")
        H.model(self.prog, "add", boundaries="B1: order records are readable only by their owner; excludes other "
                                              "customers")

    def tearDown(self):
        H.WS = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    # every field present, but the route was invented: the ghost-route gate drops it
    INVENTED = ("lead", {"title": "IDOR on the profile", "crown": "cross-user-read", "start": "unauth",
                         "assumption": "the developer trusted the id", "violation": "GET /api/v1/users/profile?id=2",
                         "prediction": "200 body with another user's email", "boundary": "B1",
                         "kill_byte": '"email":"victim@'})

    def _known(self, *paths):
        with open(os.path.join(self.gdir, "known-paths.txt"), "a") as fh:
            fh.write("".join(p + "\n" for p in paths))

    def test_a_dry_tournament_says_what_to_do_instead(self):
        added, table = H.tournament(self.prog, [self.INVENTED], 3)
        self.assertEqual(added, [])
        self.assertIn("added none", table)
        self.assertIn("does not exist", table)
        self.assertIn("NOTHING WAS ADDED (1 dry run(s) in a row)", table)
        self.assertIn("Calling hypothesize again", table)
        self.assertIn("hunt_hypothesis(action=add)", table)
        self.assertIn("/api/orders", table)   # the accepted shape names a route that exists
        self.assertEqual(H.load(self.prog)["dry_tournaments"], 1)

    def test_with_no_route_to_aim_at_it_says_mine_first(self):
        os.remove(os.path.join(self.gdir, "known-paths.txt"))
        bad = ("lead", {"title": "no violation at all", "crown": "cross-user-read"})
        _, table = H.tournament(self.prog, [bad], 3)
        self.assertIn("mine one first", table)

    def test_a_kept_proposal_clears_the_count(self):
        H.tournament(self.prog, [self.INVENTED], 3)
        ok = dict(self.INVENTED[1], title="owner check missing on orders", violation="GET /api/orders?id=1002")
        added, table = H.tournament(self.prog, [("worker", ok)], 3)
        self.assertTrue(added, table)
        self.assertNotIn("NOTHING WAS ADDED", table)
        self.assertNotIn("dry_tournaments", H.load(self.prog))

    def test_two_dry_runs_stop_the_directive_asking_for_a_third(self):
        normal = H.directive(self.prog, briefed=True, peek=True)
        self.assertIn("PHASE HYPOTHESIZE.", normal)
        self.assertIn("Call hypothesize (both GPUs", normal)
        H.tournament(self.prog, [self.INVENTED], 3)
        self.assertIn("Call hypothesize (both GPUs", H.directive(self.prog, briefed=True, peek=True))  # one is luck
        H.tournament(self.prog, [self.INVENTED], 3)
        by_hand = H.directive(self.prog, briefed=True, peek=True)
        self.assertIn("PHASE HYPOTHESIZE BY HAND", by_hand)
        self.assertIn("Do NOT call hypothesize", by_hand)
        self.assertNotIn("Call hypothesize (both GPUs", by_hand)
        self.assertIn("js_mine(url='https://api.zz-dry.test/')", by_hand)
        self.assertIn("violation='GET /api/orders", by_hand)

    def test_a_new_route_makes_a_tournament_worth_running_again(self):
        H.tournament(self.prog, [self.INVENTED], 3)
        H.tournament(self.prog, [self.INVENTED], 3)
        self.assertEqual(H.dry_tournaments(self.prog), 2)
        self._known("/api/invoices")
        self.assertEqual(H.dry_tournaments(self.prog), 0)
        self.assertIn("Call hypothesize (both GPUs", H.directive(self.prog, briefed=True, peek=True))

    def test_with_a_live_hypothesis_a_dry_ledger_goes_to_probe(self):
        H.tournament(self.prog, [self.INVENTED], 3)
        H.tournament(self.prog, [self.INVENTED], 3)
        r = H.hypothesis(self.prog, "add", title="owner check missing on orders", crown="cross-user-read",
                         assumption="the developer trusted the id", violation="GET /api/orders?id=1002",
                         prediction="200 body with another customer's order", kill_byte='"order_id":1002',
                         boundary="B1")
        self.assertTrue(r.startswith("added"), r)
        d = H.directive(self.prog, briefed=True, peek=True)
        self.assertIn("PHASE PROBE", d)
        self.assertNotIn("PHASE HYPOTHESIZE", d)


class _HuntLoop(unittest.TestCase):
    """The real Agent.hunt loop with a scripted turn(), a temp workspace, and the ledger's nudge captured."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-huntloop-")
        os.makedirs(os.path.join(self.tmp, ".claude", "state"))
        self.said = []
        self.patches = [
            mock.patch.object(G, "WS", self.tmp),
            mock.patch.object(G, "say", lambda *a, **k: self.said.append(" ".join(str(x) for x in a))),
            mock.patch.object(G, "goal_before_stop", lambda *a, **k: ""),
            mock.patch.object(G.gnoc_pay, "filing_gate", lambda *a, **k: (True, "test venue")),
            mock.patch.object(G.gnoc_oracle, "banner", lambda *a, **k: "test"),
            mock.patch.object(G.gnoc_collab, "profile", lambda *a, **k: None),
            mock.patch.object(G.gnoc_collab, "is_profile", lambda *a, **k: False),
            mock.patch.object(G.gnoc_goal, "load", lambda *a, **k: {}),
            mock.patch.object(H, "directive", lambda *a, **k: "[HUNT zz] PHASE HYPOTHESIZE. Call hypothesize."),
            mock.patch.object(H, "nudge", lambda prog, text: self.nudges.append(text)),
            mock.patch.object(time, "sleep", lambda s: None),
        ]
        self.nudges = []
        for p in self.patches:
            p.start()
        self.agent = G.Agent(interactive=False)
        self.agent.s["program"] = "zz"

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, answers, called=()):
        """Run the hunt with turn() answering from the list; past its end the test failed to stop the loop."""
        script = list(answers)
        turns = []

        def turn(prompt):
            turns.append(prompt)
            if not script or len(turns) > 40:
                raise KeyboardInterrupt   # the loop never stopped by itself
            self.agent.s["_turn_tool_names_last"] = list(called)
            return script.pop(0)
        self.agent.turn = turn
        self.agent.hunt("")
        return turns


class TheHuntLoopStops(_HuntLoop):
    """It hands control back instead of spinning."""

    def test_the_same_undone_next_line_pauses_the_hunt(self):
        turns = self._run(["NEXT: Call hypothesize to get crown-aimed hypotheses."] * 30)
        self.assertEqual(len(turns), W.NEXT_REPEAT_STOP)
        self.assertTrue(any("never done; hunt paused" in s for s in self.said), self.said[-4:])
        self.assertFalse(any("hunt paused; talk to it" in s for s in self.said))   # not the Ctrl-C path
        self.assertEqual(self.agent.s["_hunt_watch"]["next_reps"], 0)   # a /hunt resume starts counting afresh

    def test_the_nudge_names_the_tool_the_line_names(self):
        self._run(["NEXT: Call hypothesize to get crown-aimed hypotheses."] * 30)
        self.assertTrue(self.nudges)
        self.assertIn("make the hypothesize tool call itself", self.nudges[0])
        self.assertNotIn("http_request", self.nudges[0])

    def test_a_next_line_it_keeps_doing_is_not_stuck(self):
        turns = self._run(["NEXT: Call hunt_brief to get the current state of the hunt."] * 12,
                          called=["hunt_brief"])
        self.assertEqual(len(turns), 13)   # ran past the stop count; ended only when the script did (the Ctrl-C path)
        self.assertFalse(any("never done" in s for s in self.said))
        self.assertEqual(self.nudges, [])

    def test_repeated_itself_answers_count_as_no_answer(self):
        cut = ("(gnoc: the model repeated itself twice and gave no answer, so this turn ends here. The tool results "
               "above are real. Ask again, or switch to another model with /model.)")
        turns = self._run([cut] * 10)
        self.assertEqual(len(turns), 3)
        self.assertTrue(any("three turns in a row with no answer" in s for s in self.said), self.said[-4:])

    def test_an_ordinary_answer_resets_the_no_answer_count(self):
        cut = "(gnoc: the model repeated itself twice and gave no answer, so this turn ends here.)"
        turns = self._run([cut, cut, "probed GET /api/orders: 401\nNEXT: fire it as identity A", cut, cut])
        self.assertEqual(len(turns), 6)   # the script ran out (KeyboardInterrupt) before a third cut in a row
        self.assertFalse(any("three turns in a row" in s for s in self.said))


class TheHuntLoopWritesOneNudge(_HuntLoop):
    """Two detectors in one turn used to overwrite each other's ledger nudge; now both reach the directive."""

    def test_thin_and_stuck_next_in_one_turn_both_reach_the_nudge(self):
        self.patches.append(mock.patch.object(H, "directive", lambda *a, **k: "[HUNT zz] PHASE PROBE H1."))
        self.patches[-1].start()
        self.agent._probe_round = lambda prog, prompt: prompt
        self._run(["NEXT: Call hypothesize"] * 3)
        both = [n for n in self.nudges if "fired NO request" in n and "never called hypothesize" in n]
        self.assertTrue(both, self.nudges)

    def test_the_watch_state_is_fresh_for_every_hunt(self):
        self.agent.s["_hunt_watch"] = {"thin": 0, "noprove": 0, "next": "call hypothesize", "next_reps": 4,
                                       "empty": 2}
        turns = self._run(["NEXT: Call hypothesize"] * 3)
        self.assertEqual(len(turns), 4)   # a stale count of 4 would have paused it on the first or second turn
        self.assertFalse(any("hunt paused" in s and "NEXT" in s for s in self.said))


class TheTurnRecordsItsToolNames(unittest.TestCase):
    def test_dispatch_and_turn_end_carry_the_names(self):
        import inspect
        from gnoc_core import agent as A
        from gnoc_core import dispatch as D
        from gnoc_core import session as S
        self.assertIn('ctx.s["_turn_tool_names"]', inspect.getsource(D))
        self.assertIn('self.s["_turn_tool_names_last"]', inspect.getsource(A))
        for k in ("_turn_tool_names", "_hunt_watch", "_next_repeats", "_last_next", "_thin_turns", "_noprove_turns"):
            self.assertIn(k, S.PER_CHAT)   # never saved as a setting the next chat inherits
        json.dumps({"_turn_tool_names": sorted({"a", "b"})})   # the session file must be able to hold it


if __name__ == "__main__":
    unittest.main()
