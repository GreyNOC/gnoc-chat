"""The managed swarm (2026-12-14): a task DAG, one persistent state file, bounded parallel workers, retries,
follow-up tasks, cancellation/resume, a shared blackboard, a report and an outcome ledger row.

Standard library only, fake runners, temp dirs: no model, GPU or network.
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_swarm as S  # noqa: E402


def _ok(result="did the work", evidence=("raw/1.json",), questions=()):
    return {"result": result, "evidence": list(evidence), "files": [], "open_questions": list(questions),
            "needs_approval": [], "tokens": 10, "status": "done"}


class _Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-swarm-t-")
        self._iso = S.isolated(os.path.join(self.tmp, "sw"))
        self._iso.__enter__()

    def tearDown(self):
        self._iso.__exit__(None, None, None)
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


class Graph(_Store):
    def test_create_normalizes_tasks_and_dependencies(self):
        sw = S.create("find the bug", "gatewayco", "hunt", [
            {"title": "recon", "brief": "Map the in-scope host and save the raw capture", "role": "hunter"},
            {"title": "probe", "brief": "Probe the login route from T1 result", "depends_on": [1]},
        ])
        self.assertEqual([t["id"] for t in sw["tasks"]], ["T1", "T2"])
        self.assertEqual(sw["tasks"][1]["depends_on"], ["T1"])
        self.assertEqual(S.load(sw["id"])["goal"], "find the bug")

    def test_duplicate_and_short_tasks_are_skipped(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"])
        added = S.add_tasks(sw, ["Map every in-scope host of the target and save captures", "short", "x" * 5])
        self.assertEqual(added, [])

    def test_unknown_dependency_is_dropped_not_invented(self):
        sw = S.create("goal here", tasks=[{"brief": "Probe the route after reading the ledger", "depends_on": ["T99"]}])
        self.assertEqual(sw["tasks"][0]["depends_on"], [])

    def test_ready_respects_dependencies_and_priority(self):
        sw = S.create("goal here", tasks=[
            {"title": "a", "brief": "First task with a long enough brief", "priority": 0},
            {"title": "b", "brief": "Second task with a long enough brief", "priority": 5},
            {"title": "c", "brief": "Third task depending on the second one", "depends_on": ["T2"]},
        ])
        self.assertEqual([t["id"] for t in S.ready(sw)], ["T2", "T1"])
        sw["tasks"][1]["status"] = "done"
        self.assertEqual([t["id"] for t in S.ready(sw)], ["T1", "T3"])

    def test_a_failed_dependency_blocks_the_dependent(self):
        sw = S.create("goal here", tasks=[
            {"title": "a", "brief": "First task with a long enough brief"},
            {"title": "b", "brief": "Second task depending on the first", "depends_on": ["T1"]},
        ])
        sw["tasks"][0]["status"] = "failed"
        S.advance(sw)
        self.assertEqual(sw["tasks"][1]["status"], "blocked")

    def test_retry_counts_attempts_and_fails_at_the_cap(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"], max_attempts=2)
        tid = sw["tasks"][0]["id"]
        S.claim(sw, tid)
        S.finish(sw, tid, "worker failed: timed out")
        self.assertEqual(sw["tasks"][0]["status"], "pending")
        self.assertEqual(sw["tasks"][0]["attempts"], 1)
        S.claim(sw, tid)
        S.finish(sw, tid, "worker failed: timed out")
        self.assertEqual(sw["tasks"][0]["status"], "failed")
        self.assertEqual(sw["tasks"][0]["attempts"], 2)

    def test_followups_are_queued_from_open_questions_and_capped(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"],
                      max_followups=1, max_tasks=10)
        tid = sw["tasks"][0]["id"]
        S.claim(sw, tid)
        S.finish(sw, tid, _ok(questions=["check /admin on the same host", "check /debug too"]))
        self.assertEqual(len(sw["tasks"]), 2)
        self.assertTrue(sw["tasks"][1]["title"].startswith("follow-up:"))
        self.assertEqual(sw["followups_made"], 1)
        self.assertIn("check /admin on the same host", sw["open"])

    def test_blackboard_records_done_results(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"])
        S.claim(sw, "T1")
        S.finish(sw, "T1", _ok(result="the login route answers 200"))
        self.assertIn("the login route answers 200", sw["facts"][0]["text"])
        self.assertEqual(sw["facts"][0]["evidence"], ["raw/1.json"])

    def test_cancel_cancels_pending_and_keeps_finished_work(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures",
                                          "Probe the login route after the mapping is done"])
        S.claim(sw, "T1")
        S.finish(sw, "T1", _ok(result="mapped"))
        S.cancel(sw["id"])
        got = S.load(sw["id"])
        self.assertEqual(got["status"], "cancelled")
        self.assertEqual(got["tasks"][0]["status"], "done")
        self.assertEqual(got["tasks"][1]["status"], "cancelled")

    def test_corrupt_state_file_reads_as_none(self):
        os.makedirs(S.DIR, exist_ok=True)
        with open(os.path.join(S.DIR, "sw-20260101-000000-123401.json"), "w") as fh:
            fh.write("{not json")
        self.assertIsNone(S.load("sw-20260101-000000-123401"))


class Scheduler(_Store):
    def test_run_executes_in_dependency_order(self):
        sw = S.create("goal here", tasks=[
            {"title": "first", "brief": "First task with a long enough brief"},
            {"title": "second", "brief": "Second task depends on the first one", "depends_on": ["T1"]},
        ], max_workers=2)
        order = []

        def runner(task, _sw):
            order.append((task["id"], task["attempts"]))
            return _ok(result=f"{task['id']} done")

        out = S.run(sw, runner)
        self.assertEqual(out["status"], "done")
        self.assertEqual([x[0] for x in order], ["T1", "T2"])
        self.assertEqual(S.counts(out)["done"], 2)
        self.assertIn("T1 done", S.report_text(out))

    def test_width_is_bounded_by_max_workers(self):
        names = ["alpha", "bravo", "charlie", "delta", "echo"]
        sw = S.create("goal here", tasks=[
            {"title": name, "brief": f"Independent scan of component {name} and its own routes"} for name in names
        ], max_workers=2)
        active, peak = [0], [0]
        import threading
        lock = threading.Lock()

        def runner(task, _sw):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            import time
            time.sleep(0.05)
            with lock:
                active[0] -= 1
            return _ok()

        S.run(sw, runner)
        self.assertLessEqual(peak[0], 2)
        self.assertEqual(S.counts(S.load(sw["id"]))["done"], 5)

    def test_runner_exception_is_a_retry_not_a_crash(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"], max_attempts=2)
        calls = [0]

        def runner(task, _sw):
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError("boom")
            return _ok(result="second try worked")

        out = S.run(sw, runner)
        self.assertEqual(calls[0], 2)
        self.assertEqual(out["tasks"][0]["status"], "done")
        self.assertEqual(out["tasks"][0]["attempts"], 2)

    def test_stop_leaves_remaining_tasks_resumable(self):
        sw = S.create("goal here", tasks=[
            {"title": "first", "brief": "First task with a long enough brief"},
            {"title": "second", "brief": "Second task depends on the first one", "depends_on": ["T1"]},
        ])
        stop = [False]

        def runner(task, _sw):
            stop[0] = True
            return _ok(result="first done")

        out = S.run(sw, runner, should_stop=lambda: stop[0])
        self.assertEqual(out["tasks"][0]["status"], "done")
        self.assertEqual(out["tasks"][1]["status"], "pending")
        self.assertEqual(out["status"], "open")

        sw2 = S.run(out["id"], lambda task, _sw: _ok(result="second done"))
        self.assertEqual(S.load(sw2["id"])["status"], "done")

    def test_a_run_writes_one_outcome_row(self):
        sw = S.create("goal here", program="p", tasks=["Map every in-scope host of the target and save captures"])
        S.run(sw, lambda task, _sw: _ok())
        with open(S.OUTCOMES, encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh if x.strip()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["program"], "p")
        self.assertEqual(rows[0]["tasks"]["done"], 1)

    def test_should_stop_before_any_batch_claims_nothing(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"])
        out = S.run(sw, lambda task, _sw: _ok(), should_stop=lambda: True)
        self.assertEqual(out["tasks"][0]["status"], "pending")
        self.assertEqual(out["tasks"][0]["attempts"], 0)


class Text(_Store):
    def test_safe_text_strips_controls_and_newlines(self):
        got = S.safe("a\x00b\nc\x1b[31md", 40)
        self.assertNotIn("\x00", got)
        self.assertNotIn("\n", got)
        self.assertIn("a", got)

    def test_status_and_report_are_compact(self):
        sw = S.create("goal here", tasks=["Map every in-scope host of the target and save captures"])
        txt = S.status_text(sw)
        self.assertIn(sw["id"], txt)
        self.assertIn("pending=1", txt)


class ToolIntegration(unittest.TestCase):
    def test_tool_is_registered_everywhere_it_can_be_called(self):
        import gnoc_agent as G
        import gnoc_subagents as SA
        self.assertIn("swarm", G.TOOLS)
        self.assertIn("swarm", G.HUNT_TOOLS)
        self.assertIn("swarm", G.CODE_TOOLS)
        self.assertIn("swarm", G.ACTING_TOOLS)
        self.assertIn("swarm", G._SPAWN_TOOLS)
        self.assertIn("refused", SA.child_refusal("swarm") or "")

    def test_task_list_accepts_all_three_shapes(self):
        from gnoc_tools.agents import _swarm_task_list
        self.assertEqual(len(_swarm_task_list("one task\nsecond task")), 2)
        self.assertEqual(len(_swarm_task_list(json.dumps([{"brief": "a self-contained task"} ]))), 1)
        got = _swarm_task_list(None, ["reviewer: reread server.js for the auth check"])
        self.assertEqual(got[0]["role"], "reviewer")

    def test_t_swarm_runs_through_the_facade_with_a_fake_worker(self):
        import gnoc_agent as G
        import gnoc_subagents as SA
        tmp = tempfile.mkdtemp(prefix="gnoc-swarm-tool-")
        iso = S.isolated(os.path.join(tmp, "sw"))
        iso.__enter__()
        saved_worker = G.run_worker
        saved_no_learn = os.environ.get("GNOC_NO_LEARN")
        os.environ["GNOC_NO_LEARN"] = "1"

        def fake_worker(ctx, text, tag="worker", system=None, tool_names=None, extra=None, wall=None):
            if extra is not None and isinstance(extra.get("_child_usage"), dict):
                extra["_child_usage"]["tokens"] = 12
            return "Found the route.\n```json\n" + json.dumps(
                {"result": "the login route answers 200", "evidence": ["raw/a.json"], "files": [],
                 "open_questions": []}) + "\n```"

        G.run_worker = fake_worker
        try:
            agent = G.Agent(interactive=False)
            out = G.t_swarm(agent.ctx, action="run", goal="check the login route",
                            tasks=["Probe the login route on the in-scope host and save the raw capture"],
                            kind="hunt")
            self.assertIn("swarm sw-", out)
            self.assertIn("the login route answers 200", out)
            listed = G.t_swarm(agent.ctx, action="list")
            self.assertIn("sw-", listed)
            sid = S.list_swarms(1)[0]["id"]
            self.assertIn("done=1", G.t_swarm(agent.ctx, action="status", sid=sid))
            self.assertIn("RESULTS", G.t_swarm(agent.ctx, action="report", sid=sid))

            # a worker context is refused the same way every other spawn tool is
            agent.ctx.s["_worker"] = True
            try:
                self.assertIn("refused", G.t_swarm(agent.ctx, action="run", goal="nope",
                                                   tasks=["A task that is long enough to pass the length gate"]))
            finally:
                agent.ctx.s.pop("_worker", None)
        finally:
            G.run_worker = saved_worker
            if saved_no_learn is None:
                os.environ.pop("GNOC_NO_LEARN", None)
            else:
                os.environ["GNOC_NO_LEARN"] = saved_no_learn
            iso.__exit__(None, None, None)
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
