"""The turn refusal ceiling holds INSIDE one model reply, not only between steps (2026-12-14).

A reply carrying many calls used to run all of them after the turn was already at its refusal ceiling
(191 refused probe_matrix calls in one turn). run_tools must now refuse the calls past the ceiling without running them.
"""
import os
import unittest
from unittest import mock

import gnoc_core.dispatch as D


class TurnCeilingInsidePlan(unittest.TestCase):
    def test_calls_past_the_ceiling_are_not_run(self):
        ran = []

        class Ctx:
            s = {"_turn_refused": 20}

        calls = [{"function": {"name": "site_status", "arguments": "{}"}} for _ in range(3)]
        with mock.patch.dict(os.environ, {"GNOC_TURN_REFUSAL_CEILING": "20"}), \
                mock.patch.object(D, "_act_run", side_effect=lambda *a, **k: ran.append(a) or "ok"), \
                mock.patch.object(D, "_plan_call", side_effect=AssertionError("planned past the ceiling")):
            out = D.run_tools(calls, Ctx(), interactive=False)
        self.assertEqual(ran, [])
        self.assertEqual(len(out), 3)
        self.assertTrue(all("refusal ceiling" in m["content"] for m in out))

    def test_below_the_ceiling_calls_still_plan(self):
        self.assertFalse(D._turn_ceiling_reached(type("C", (), {"s": {"_turn_refused": 19}})()))
        self.assertTrue(D._turn_ceiling_reached(type("C", (), {"s": {"_turn_refused": 20}})()))

    def test_env_override_moves_the_ceiling(self):
        with mock.patch.dict(os.environ, {"GNOC_TURN_REFUSAL_CEILING": "3"}):
            self.assertTrue(D._turn_ceiling_reached(type("C", (), {"s": {"_turn_refused": 3}})()))

    def test_one_reply_with_many_calls_is_capped_by_the_budget(self):
        # The incident this guard exists for: ONE reply carrying hundreds of calls, the turn's refusal count still
        # 0 when it starts. An "already at the ceiling" test inside the planning loop never fired (QAQC 2026-12-14:
        # 30 calls, ceiling 20, all 30 ran). The budget is read once and spent per call.
        import gnoc_agent as G
        ran = []

        class Ctx:
            s = {}

        def act(name, args, ctx):
            def go():
                ran.append(name)
                return "refused: no"
            return go

        calls = [{"function": {"name": "site_status", "arguments": '{"i": %d}' % i}} for i in range(30)]
        with mock.patch.dict(os.environ, {"GNOC_TURN_REFUSAL_CEILING": "20"}), \
                mock.patch.object(G, "_act_run", side_effect=act), \
                mock.patch.object(G, "_plan_call", side_effect=lambda n, a, *x, **k: (n, a, None)):
            out = D.run_tools(calls, Ctx(), interactive=False, prefix="    ")
        self.assertEqual(len(ran), 20, "only the reply's budget may run")
        self.assertEqual(len(out), 30, "every call still gets its tool message")
        self.assertEqual(sum("refusal ceiling" in (m.get("content") or "") for m in out), 10)


class TextCallCeiling(unittest.TestCase):
    """Calls written as text never reach dispatch, so the turn keeps its own count and the step loop honours it."""

    def test_step_loop_checks_the_text_call_count(self):
        import inspect
        import gnoc_core.agent as A
        src = inspect.getsource(A)
        self.assertIn('self.ctx.s["_turn_text_calls"] = int(', src)
        self.assertIn('if int(self.ctx.s.get("_turn_text_calls") or 0) >= _refused_cap:', src)
        self.assertIn('self.s.pop("_turn_text_calls", None)', src)


if __name__ == "__main__":
    unittest.main()
