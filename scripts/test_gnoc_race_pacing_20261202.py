#!/usr/bin/env python3
"""Regression tests for the 2026-12-02 burst pacing + output/storage trimming (one per behaviour changed).

The race burst is a SIMULTANEITY test, not a load test. It used to be the one request path in the harness that never
read the program's stated rate (pol["rps"]), and a 429/503 used to be scored as a failed arm - which reads as
"NO RACE" on a live bug the target merely rate-limited. These tests pin both fixes and pin the things that must NOT
change: the concurrent-vs-serial discriminant, the capture count, and the untruncated body the verdict is computed
from.

    python3 -m pytest -q scripts/test_gnoc_race_pacing_20261202.py

Stdlib unittest, temp dirs only, no model, no network.
"""
import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_hunt  # noqa: E402
from gnoc_tools import net  # noqa: E402


class _Burst(unittest.TestCase):
    """A throwaway hunt ledger and capture dir for program 'tprog', with a settable policy rps."""

    rps = 1000

    def setUp(self):
        self.H = gnoc_hunt
        self.tmp = tempfile.mkdtemp(prefix="gnoc-burst-")
        self.saved = (gnoc_hunt.path, G.WS, G._program_gate)
        gnoc_hunt.path = lambda program: os.path.join(self.tmp, program, "ledger.json")
        os.makedirs(os.path.join(self.tmp, "tprog"), exist_ok=True)
        G.WS = self.tmp
        G._program_gate = lambda program, url: ({"rps": self.rps}, None)
        G._BURST_HOLD.clear()          # holds are per program and per process: never inherit one from another test
        self.ctx = G.Ctx({"program": "tprog"})
        self.H.hypothesis("tprog", "add", title="coupon single use", crown="money", assumption="a",
                          violation="POST /api/v1/redeem code=ABC", prediction="p")
        self._real_req = None
        self.fired = []

    def tearDown(self):
        gnoc_hunt.path, G.WS, G._program_gate = self.saved
        G._BURST_HOLD.clear()
        if self._real_req is not None:
            from bbtools import bh
            bh.req = self._real_req

    def fake(self, fn):
        """Install a fake bh.req that records every request it is handed."""
        from bbtools import bh

        def wrapped(url, **kw):
            self.fired.append(url)
            return fn(len(self.fired))
        self._real_req = bh.req
        bh.req = wrapped
        return wrapped


class AThrottleIsNotANegative(_Burst):
    """A target that rate-limits has told us nothing about atomicity. Scoring its 429s as a failed arm printed
    "NO RACE" on a live bug; the control arm must not fire at all."""

    def test_throttled_burst_fires_no_control_arm(self):
        self.fake(lambda i: {"status": 429, "headers": {"Retry-After": "45"}, "body": "slow down"})
        out = G.t_race(self.ctx, "https://api.example.test/redeem", n=3, hypothesis="H1")
        self.assertIn("THROTTLED", out)
        self.assertIn("NOT A VERDICT", out)
        self.assertEqual(len(self.fired), 3, f"only the concurrent arm may fire, fired {len(self.fired)}")

    def test_a_throttle_is_never_reported_as_no_race(self):
        self.fake(lambda i: {"status": 429, "headers": {}, "body": "slow down"})
        out = G.t_race(self.ctx, "https://api.example.test/redeem", n=3, hypothesis="H1")
        self.assertNotIn("NO RACE", out, "a 429 is not a concurrency negative")

    def test_retry_after_is_honoured_over_the_default(self):
        self.fake(lambda i: {"status": 429, "headers": {"retry-after": "45"}, "body": "slow down"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=2, hypothesis="H1")
        owed, why = G._burst_owed("tprog")
        self.assertGreater(owed, 40, f"Retry-After: 45 must be honoured, owed {owed}")
        self.assertIn("429", why)

    def test_a_throttle_without_retry_after_still_backs_off(self):
        self.fake(lambda i: {"status": 503, "headers": {}, "body": "busy"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=2, hypothesis="H1")
        owed, _why = G._burst_owed("tprog")
        self.assertGreater(owed, 5, f"a bare 503 still owes the default backoff, owed {owed}")

    def test_a_throttled_burst_spends_its_probes_but_does_not_license_a_DEAD(self):
        """The probes reached the wire, so the budget must see them; the burst proved nothing, so the floor must not
        treat the hypothesis as burst-tested (t_record_outcome refuses DEAD only when no burst was recorded)."""
        self.fake(lambda i: {"status": 429, "headers": {}, "body": "slow down"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=3, hypothesis="H1")
        probes, bursts = self.H.floor_status("tprog", "H1")
        self.assertEqual(probes, 3, "all three probes went out and must be debited")
        self.assertEqual(bursts, 0, "a rate-limited burst must not satisfy the floor's burst requirement")
        out = G.t_record_outcome(self.ctx, "POST /api/v1/redeem code=ABC", "DEAD", probes=probes, burst=bursts > 0)
        self.assertTrue(out.startswith("refused"), f"DEAD must still be refused, got {out[:90]}")

    def test_a_throttle_mid_control_stops_the_rest(self):
        # 5 concurrent (i=1..5), then the serial control is throttled from its third request (i=8) on
        def by_count(i):
            return {"status": 429, "headers": {"Retry-After": "20"}, "body": "slow"} if i > 7 \
                else {"status": 200, "headers": {}, "body": "redeemed"}
        self.fake(by_count)
        out = G.t_race(self.ctx, "https://api.example.test/redeem", n=5, hypothesis="H1")
        self.assertIn("THROTTLED during the serial control", out)
        self.assertIn("at 3/5", out)
        self.assertEqual(len(self.fired), 8, f"5 concurrent + 3 serial then STOP, fired {len(self.fired)}")
        self.assertIn("were NOT fired", out)


class ABurstPaysForItself(_Burst):
    """n simultaneous requests owe the program n/rps of quiet: the concurrent arm used to ignore pol["rps"]."""

    rps = 2.0

    def test_a_burst_holds_the_program_for_n_over_rps(self):
        self.fake(lambda i: {"status": 200, "headers": {}, "body": "redeemed"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=4, hypothesis="H1")
        owed, why = G._burst_owed("tprog")
        self.assertGreater(owed, 1.0, f"n=4 at 2 rps owes about 2s, owed {owed}")
        self.assertLessEqual(owed, 2.0)
        self.assertIn("burst of 4", why)

    def test_a_second_burst_inside_the_hold_fires_nothing(self):
        self.fake(lambda i: {"status": 200, "headers": {}, "body": "redeemed"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=4, hypothesis="H1")
        first = len(self.fired)
        saved = net._BURST_HOLD_MAX_WAIT_S
        net._BURST_HOLD_MAX_WAIT_S = 0.0      # do not make the test sleep out the hold
        try:
            out = G.t_race(self.ctx, "https://api.example.test/redeem", n=4, hypothesis="H1")
        finally:
            net._BURST_HOLD_MAX_WAIT_S = saved
        self.assertIn("burst hold", out)
        self.assertEqual(len(self.fired), first, "a refused burst must not reach the wire")

    def test_the_hold_is_per_program(self):
        self.fake(lambda i: {"status": 200, "headers": {}, "body": "redeemed"})
        G.t_race(self.ctx, "https://api.example.test/redeem", n=4, hypothesis="H1")
        self.assertGreater(G._burst_owed("tprog")[0], 0)
        self.assertEqual(G._burst_owed("anotherprog")[0], 0.0, "a rate limit on one program is not a hold on all")

    def test_the_burst_size_is_reported_against_the_allowance(self):
        self.rps = 1.0                        # allowance = 5 requests per quiet window
        self.fake(lambda i: {"status": 200, "headers": {}, "body": "redeemed"})
        saved = net._BURST_HOLD_MAX_WAIT_S
        try:
            out = G.t_race(self.ctx, "https://api.example.test/redeem", n=6, hypothesis="H1")
        finally:
            net._BURST_HOLD_MAX_WAIT_S = saved
        self.assertIn("pacing:", out)
        self.assertIn("pays for", out)


class TheDiscriminantIsUntouched(_Burst):
    """Quieting the burst must not weaken or reorder the concurrent-vs-serial proof."""

    def test_a_real_race_still_signals_and_still_captures_both_arms(self):
        state = {"used": False}
        lock = threading.Lock()

        def fake_req(url, method="GET", body=None, headers=None, scope_file=None, **kw):
            with lock:
                seen = state["used"]
            state["used"] = True
            return {"status": 409 if seen else 200, "headers": {},
                    "body": "used" if seen else "redeemed"}
        self.fake(fake_req)
        out = G.t_race(self.ctx, "https://api.example.test/redeem", n=4, ok="redeemed", hypothesis="H1")
        self.assertIn("RACE SIGNAL", out)
        hunts = os.path.join(self.tmp, "targets", "tprog", "hunts")
        raws = [r for r in os.listdir(os.path.join(hunts, os.listdir(hunts)[0], "raw")) if r.endswith(".json")]
        self.assertEqual(len([r for r in raws if "race-c" in r]), 4, "every concurrent arm keeps its capture")
        self.assertEqual(len([r for r in raws if "race-s" in r]), 4, "every serial arm keeps its capture")


class ShapesCollapseButCountsDoNot(_Burst):
    """One printed line per distinct (arm, status), with the length as a range and a hard cap on the lines."""

    def test_a_burst_does_not_print_one_line_per_request(self):
        self.fake(lambda i: {"status": 200, "headers": {}, "body": "x" * (10 + i)})   # every length differs
        out = G.t_race(self.ctx, "https://api.example.test/redeem", n=8, hypothesis="H1")
        self.assertLessEqual(out.count(" len="), net._RACE_SHAPE_LINES_MAX,
                             f"shape lines must collapse to the cap, got {out.count(' len=')}")
        self.assertIn("..", out, "the length spread is reported as a range")
        self.assertEqual(out.count("x8"), 2, "both arms are still accounted for, one line each")


class StoredBodiesAreCapped(_Burst):
    """A body is capped on disk, says so, and the caller's own dict is left whole so no verdict can change."""

    def test_a_huge_body_is_truncated_on_disk_and_flagged(self):
        big = "A" * (net.CAPTURE_BODY_MAX + 500)
        r = {"status": 200, "headers": {}, "body": big}
        rel = G._capture("tprog", "GET", "https://api.example.test/x", {}, None, r, "big")
        with open(os.path.join(self.tmp, rel)) as f:
            row = json.load(f)
        self.assertEqual(len(row["response"]["body"]), net.CAPTURE_BODY_MAX)
        self.assertTrue(row["response"]["body_truncated"])
        self.assertEqual(row["response"]["body_bytes"], len(big))
        self.assertEqual(len(r["body"]), len(big), "the verdict must be computed from the untruncated body")

    def test_a_small_body_is_untouched_and_unflagged(self):
        r = {"status": 200, "headers": {}, "body": "redeemed"}
        rel = G._capture("tprog", "GET", "https://api.example.test/x", {}, None, r, "small")
        with open(os.path.join(self.tmp, rel)) as f:
            row = json.load(f)
        self.assertEqual(row["response"]["body"], "redeemed")
        self.assertNotIn("body_truncated", row["response"])


class RetryAfterParsing(unittest.TestCase):
    def test_delta_seconds(self):
        self.assertEqual(G._retry_after_s({"Retry-After": "120"}), 120.0)

    def test_header_name_is_case_insensitive(self):
        self.assertEqual(G._retry_after_s({"retry-after": "7"}), 7.0)

    def test_absent_is_none(self):
        self.assertIsNone(G._retry_after_s({}))

    def test_http_date_is_understood(self):
        import datetime
        import email.utils
        when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=90)
        got = G._retry_after_s({"Retry-After": email.utils.format_datetime(when)})
        self.assertIsNotNone(got)
        self.assertGreater(got, 60)
        self.assertLessEqual(got, 95)

    def test_garbage_falls_back(self):
        self.assertEqual(G._retry_after_s({"Retry-After": "soon-ish"}, default=12.0), 12.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
