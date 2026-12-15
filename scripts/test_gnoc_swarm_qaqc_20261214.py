#!/usr/bin/env python3
"""QAQC of 45713db8c (managed swarm DAG, outcome-credited learning, technique scoreboard), 2026-12-14.

An independent review found eight defects, each reproduced; these pin the fixes.

    python3 -m pytest -q scripts/test_gnoc_swarm_qaqc_20261214.py
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402,F401  (binds the runtime the modules below use)
import gnoc_learn as L  # noqa: E402
import gnoc_swarm as S  # noqa: E402


def _done(text="did it"):
    return {"result": text, "evidence": [], "files": [], "open_questions": [], "needs_approval": [], "tokens": 5,
            "status": "done"}


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-swarm-qaqc-")
        self._sw = S.isolated(os.path.join(self.tmp, "sw"))
        self._sw.__enter__()
        self._lb = L.isolated(os.path.join(self.tmp, "book"))
        self._lb.__enter__()

    def tearDown(self):
        self._lb.__exit__(None, None, None)
        self._sw.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)


class ALedgerRowNeverBreaksATurn(_Tmp):
    def test_rows_of_the_wrong_shape(self):
        with open(L.SWE_OUTCOMES, "w") as fh:
            for row in ({"verified": True, "runs": 1}, {"changed": 3, "why": "x"}, {"verified": False}):
                fh.write(json.dumps(row) + "\n")
        with open(L.SWARM_OUTCOMES, "w") as fh:
            fh.write(json.dumps({"tasks": ["T1"]}) + "\n")
        self.assertIsInstance(L.swe_block(), str)
        self.assertIsInstance(L.technique_block(), str)


class OnlyWhatWasTriedIsCredited(unittest.TestCase):
    def test_the_harness_no_burst_note_is_not_a_race(self):
        self.assertEqual(L.classify_techniques("GET /api/users/2 cross-user read | no burst: single-use token"),
                         ["idor-bola"])

    def test_what_the_text_says_it_is_not(self):
        self.assertEqual(L.classify_techniques("not ssrf; it is an idor"), ["idor-bola"])
        self.assertIn("race", L.classify_techniques("race on coupon redeem, burst of 20"))


class AWorkerThatDidNotFinishIsNotDone(_Tmp):
    def test_limits_and_refusals_retry_then_fail(self):
        for st in ("time_limit", "token_limit", "step_limit", "refused"):
            sw = S.create("g", "", "general", [{"title": "list the files", "brief": "list the files under src/"}])
            sw["max_attempts"] = 1
            S.run(sw, lambda task, _sw, st=st: dict(_done("I only listed files"), status=st))
            t = sw["tasks"][0]
            self.assertEqual(t["status"], "failed", st)
            self.assertFalse(any("only listed" in f.get("text", "") for f in sw.get("facts") or []), st)


class StopCrashAndCancel(_Tmp):
    def test_a_task_left_running_by_a_dead_run_runs_again(self):
        sw = S.create("g", "", "general", [{"title": "first task", "brief": "read the first file and report"},
                                           {"title": "second task", "brief": "read the second file",
                                            "depends_on": [1]}])
        sw["tasks"][0]["status"] = "running"          # the process died mid-task
        S.save(sw)
        out = S.run(S.load(sw["id"]), lambda task, _sw: _done())
        self.assertEqual([t["status"] for t in out["tasks"]], ["done", "done"])
        self.assertEqual(out["status"], "done")

    def test_cancel_from_elsewhere_is_not_saved_over(self):
        sw = S.create("g", "", "general", [{"title": f"task number {i}", "brief": f"read file {i} and report"}
                                           for i in range(4)])
        sw["max_workers"] = 1
        seen = []

        def runner(task, _sw):
            seen.append(task["id"])
            if len(seen) == 1:
                S.cancel(sw["id"], "cancelled from another terminal")
            return _done()
        out = S.run(sw, runner)
        self.assertEqual(out["status"], "cancelled")
        self.assertEqual(len(seen), 1, "no task started after the cancel")
        self.assertEqual(S.load(sw["id"])["status"], "cancelled")


class SecretsAreScrubbedOnDisk(_Tmp):
    def test_a_known_secret_in_a_result(self):
        import gnoc_secrets
        secret = "AKIA" + "Q7X2" * 4
        saved = gnoc_secrets.redact
        gnoc_secrets_tree = gnoc_secrets.redact_tree
        try:
            gnoc_secrets.redact = lambda t: str(t).replace(secret, "[REDACTED]")
            gnoc_secrets.redact_tree = lambda o: json.loads(gnoc_secrets.redact(json.dumps(o)))
            sw = S.create("g", "", "general", [{"title": "read the config", "brief": "read config.yml and report"}])
            S.run(sw, lambda task, _sw: _done(f"found key {secret} in config.yml"))
            with open(os.path.join(S.DIR, sw["id"] + ".json")) as fh:
                self.assertNotIn(secret, fh.read())
        finally:
            gnoc_secrets.redact, gnoc_secrets.redact_tree = saved, gnoc_secrets_tree


class TheModelCannotWriteTheLedgers(unittest.TestCase):
    def test_write_refusal(self):
        from gnoc_core import paths as P
        for f in (".claude/state/orch/swarm/abc.json", ".claude/state/orch/agent/swe-outcomes.jsonl",
                  ".claude/state/orch/agent/swarm-outcomes.jsonl"):
            self.assertIn("protected", P._write_refusal(os.path.join(G.WS, f)) or "", f)


class TheToolTimeoutFitsTheSwarm(unittest.TestCase):
    def test_24_tasks_get_their_rounds(self):
        from gnoc_core import rails
        tasks = [f"read file {i} and report what it says" for i in range(24)]
        self.assertGreater(rails._tool_limit("swarm", {"action": "run", "tasks": tasks}), 1200)


if __name__ == "__main__":
    unittest.main()
