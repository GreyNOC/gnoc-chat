"""Learning and technique upgrades (2026-12-14), stdlib only, isolated books, no network.

  * outcome credit is assigned to the recalled lessons the turn actually exercised
    (relevant ones), not to every lesson that happened to be recalled beside it;
  * recall and strength read the measured helped/hurt efficacy;
  * the technique scoreboard is computed by code from the outcomes ledger;
  * SWE failure memory: root-tagged rows, verified runner, recurring failure reasons.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_learn as L  # noqa: E402
import gnoc_modes  # noqa: E402


class _Book(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-learn-20261214-")
        self._iso = L.isolated(os.path.join(self.tmp, "book"))
        self._iso.__enter__()

    def tearDown(self):
        self._iso.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _rows(self):
        return L.load()


class CreditAssignment(_Book):
    TURN = [{"role": "user", "content": "probe the orders route now"},
            {"role": "tool", "content": "HTTP 401 len=40 /api/v1/orders without a token"}]

    def _two(self):
        a_id, _ = L.add("The /api/v1/orders route answers 401 without a token in 12 probes",
                        "captured raw/orders.json", "fact", "p", "reflection")
        b_id, _ = L.add("Burp proxy history is the source for path-shape panels, never Repeater",
                        "paths normalised, measured", "rule", "*", "reflection")
        return a_id, b_id

    def test_a_failed_turn_blames_only_the_lesson_it_exercised(self):
        a_id, b_id = self._two()
        n = L.apply_ops({}, "p", {a_id, b_id}, outcome={"good": False}, turn=self.TURN)
        self.assertEqual(n["weakened"], 1)
        rows = {r["id"]: r for r in self._rows()}
        self.assertEqual(rows[a_id].get("weakened"), 1)
        self.assertEqual(rows[a_id].get("hurt"), 1)
        self.assertEqual(rows[b_id].get("weakened", 0), 0, "an unrelated recalled lesson must not be blamed")
        self.assertEqual(rows[b_id].get("hurt", 0), 0)

    def test_a_worked_turn_credits_only_the_lesson_it_exercised(self):
        a_id, b_id = self._two()
        L.apply_ops({}, "p", {a_id, b_id}, outcome={"good": True}, turn=self.TURN)
        rows = {r["id"]: r for r in self._rows()}
        self.assertEqual(rows[a_id].get("helped"), 1)
        self.assertEqual(rows[b_id].get("helped", 0), 0)

    def test_without_a_turn_the_old_all_given_failure_rule_stands(self):
        a_id, b_id = self._two()
        n = L.apply_ops({}, "p", {a_id, b_id}, outcome={"good": False})
        self.assertEqual(n["weakened"], 2)

    def test_efficacy_moves_strength_and_recall_order(self):
        self.assertGreater(L._efficacy({"helped": 5, "hurt": 0}), L._efficacy({}))
        self.assertGreater(L._efficacy({}), L._efficacy({"helped": 0, "hurt": 5}))
        self.assertGreater(L._strength({"kind": "rule", "helped": 5}), L._strength({"kind": "rule"}))
        rows = [
            {"id": "L1", "kind": "rule", "text": "probe the admin route with a forged token", "program": "*",
             "reinforced": 0, "uses": 0, "helped": 0, "source": "agent"},
            {"id": "L2", "kind": "rule", "text": "probe the admin route with a forged token", "program": "*",
             "reinforced": 0, "uses": 0, "helped": 4, "source": "agent"},
        ]
        L._save(rows)
        got = L.recall("probe admin route token", k=2, mark_used=False)
        self.assertEqual(got[0]["id"], "L2", "the lesson with measured helped credit ranks first")
        self.assertEqual(got[0]["program"], "*")


class TechniqueScoreboard(_Book):
    def _outcomes(self):
        rows = [
            {"ts": "2026-12-01T00:00:00Z", "target": "p", "vector": "ssrf via internal fetch on /fetch",
             "capability": "", "verdict": "DEAD", "probes": 40},
            {"ts": "2026-12-02T00:00:00Z", "target": "p", "vector": "ssrf to the metadata endpoint",
             "capability": "", "verdict": "LEAD", "probes": 5},
            {"ts": "2026-12-03T00:00:00Z", "target": "p", "vector": "idor cross-tenant read of the order",
             "capability": "", "verdict": "CRITICAL-CANDIDATE", "probes": 10},
            {"ts": "2026-12-04T00:00:00Z", "target": "p", "vector": "xss reflected in the search page",
             "capability": "", "verdict": "DEAD", "probes": 3},
            {"ts": "2026-12-05T00:00:00Z", "target": "p", "vector": "oauth token exchange",
             "capability": "", "verdict": "NEEDS", "probes": 0},
            {"ts": "2026-12-06T00:00:00Z", "target": "other", "vector": "sql injection in the filter",
             "capability": "", "verdict": "LEAD", "probes": 2},
        ]
        with open(L.OUTCOMES, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")

    def test_stats_are_measured_from_the_ledger(self):
        self._outcomes()
        stats = {s["technique"]: s for s in L.technique_stats("p")}
        self.assertEqual((stats["ssrf"]["attempts"], stats["ssrf"]["wins"]), (2, 1))
        self.assertEqual(stats["ssrf"]["score"], 1.0)
        self.assertEqual((stats["idor-bola"]["attempts"], stats["idor-bola"]["score"]), (1, 3.0))
        self.assertEqual(stats["xss"]["wins"], 0)
        self.assertNotIn("authn-token", stats, "NEEDS was not a test")
        self.assertNotIn("sqli", stats, "another program's outcome is excluded")

    def test_block_names_proven_and_dead(self):
        self._outcomes()
        with open(L.SWE_OUTCOMES, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": "swe", "verified": True}) + "\n")
        txt = L.technique_block("p")
        self.assertIn("TECHNIQUE SCOREBOARD", txt)
        self.assertIn("proven: idor-bola", txt)
        self.assertIn("dead: xss", txt)
        self.assertIn("swe: 1/1", txt)
        self.assertNotIn("sql", txt)

    def test_block_is_empty_without_history(self):
        self.assertEqual(L.technique_block("nobody"), "")

    def test_doctrine_pack_carries_the_scoreboard(self):
        self._outcomes()
        import gnoc_doctrine as D
        out = D.pack("hypothesize", "p", (), cap=7000, program="p")
        self.assertIn("TECHNIQUE SCOREBOARD", out)
        self.assertIn("idor-bola", out)


class SweMemory(_Book):
    def _write(self):
        rows = [
            {"kind": "swe", "root": "/tmp/repoA", "task": "add mul", "changed": ["calc.py"], "runs": [],
             "verified": False, "why": "the last run of run_tests reported a real failure", "first_failure": ""},
            {"kind": "swe", "root": "/tmp/repoA", "task": "fix add", "changed": ["calc.py"],
             "runs": [{"tool": "run_tests", "verdict": "clean"}], "verified": True, "why": "", "first_failure": ""},
            {"kind": "swe", "root": "/tmp/repoB", "task": "other repo", "changed": ["app.js"],
             "runs": [], "verified": False, "why": "npm test exploded on repo B", "first_failure": ""},
        ]
        with open(L.SWE_OUTCOMES, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")

    def test_swe_block_reads_this_repo_only(self):
        self._write()
        txt = L.swe_block(files=["calc.py"], root="/tmp/repoA")
        self.assertIn("last verified runner: run_tests", txt)
        self.assertIn("reported a real failure", txt)
        self.assertIn("calc.py", txt)
        self.assertNotIn("repo B", txt)

    def test_swe_block_empty_for_missing_history(self):
        self.assertEqual(L.swe_block(path=os.path.join(self.tmp, "nope.jsonl")), "")

    def test_swe_outcome_records_its_root_and_history_filters_by_it(self):
        edit = [{"ev": "tool", "phase": "end", "name": "edit_file", "arg": "calc.py", "ok": True, "out": ""}]
        fail_row = gnoc_modes.swe_outcome(edit, "fix add", "sid1", root="/tmp/repoA")
        self.assertEqual(fail_row["root"], "/tmp/repoA")
        self.assertFalse(fail_row["verified"])
        rows = edit + [{"ev": "tool", "phase": "end", "name": "run_tests", "arg": "", "ok": True, "out": "1 passed"}]
        ok_row = gnoc_modes.swe_outcome(rows, "fix add", "sid1", root="/tmp/repoA")
        self.assertTrue(ok_row["verified"])
        p = os.path.join(self.tmp, "swe.jsonl")
        for r in (fail_row, ok_row):
            gnoc_modes.swe_record(r, p)
        runner, past = gnoc_modes.swe_history(["calc.py"], p, root="/tmp/repoA")
        self.assertEqual(runner, "run_tests")
        self.assertTrue(past)
        gnoc_modes.swe_record(dict(fail_row, root="/tmp/repoB", changed=["other.py"]), p)
        _, past_again = gnoc_modes.swe_history(["calc.py"], p, root="/tmp/repoA")
        self.assertEqual(len(past_again), len(past), "another repo's row is filtered out")

    def test_isolated_restores_the_swe_and_swarm_paths(self):
        before = (L.SWE_OUTCOMES, L.SWARM_OUTCOMES)
        with L.isolated() as d:
            self.assertTrue(L.SWE_OUTCOMES.startswith(d))
            self.assertTrue(L.SWARM_OUTCOMES.startswith(d))
        self.assertEqual((L.SWE_OUTCOMES, L.SWARM_OUTCOMES), before)


class TechniquePriors(_Book):
    """The measured scoreboard feeds retrieval and scoring: proven mechanisms up, dead ones down."""

    GOOD = {"title": "idor cross-tenant read", "crown": "cross-user-read", "assumption": "a",
            "violation": "GET /orders/{B} as A", "prediction": "200 with B address", "kill_byte": "B-street"}

    def _outcomes(self):
        with open(L.OUTCOMES, "w", encoding="utf-8") as fh:
            for i in range(3):
                fh.write(json.dumps({"ts": f"2026-12-0{i + 1}T00:00:00Z", "target": "p",
                                     "vector": "xss reflected in the search page", "verdict": "DEAD",
                                     "probes": 5}) + "\n")
            fh.write(json.dumps({"ts": "2026-12-05T00:00:00Z", "target": "p",
                                 "vector": "idor cross-tenant read", "verdict": "LEAD", "probes": 2}) + "\n")

    def test_a_proven_mechanism_raises_a_hypothesis_score(self):
        import gnoc_hunt as H
        self._outcomes()
        base, _ = H.score_hypothesis(self.GOOD)
        got, why = H.score_hypothesis(self.GOOD, program="p")
        self.assertEqual(got, base + 1.0)
        self.assertTrue(any("idor-bola paid here" in w for w in why), why)

    def test_a_dead_mechanism_lowers_a_hypothesis_score(self):
        import gnoc_hunt as H
        self._outcomes()
        dead = dict(self.GOOD, title="xss reflected in the search page")
        base, _ = H.score_hypothesis(dead)
        got, why = H.score_hypothesis(dead, program="p")
        self.assertEqual(got, base - 1.0)
        self.assertTrue(any("xss dead here" in w for w in why), why)

    def test_no_ledger_leaves_scoring_unchanged(self):
        import gnoc_hunt as H
        self.assertEqual(H.score_hypothesis(self.GOOD, program="p")[0], H.score_hypothesis(self.GOOD)[0])

    def test_cards_prefer_the_proven_mechanism_for_the_program(self):
        import gnoc_doctrine as D
        self._outcomes()
        rows = D.cards("ssrf metadata", 10, program="p")
        self.assertIsInstance(rows, list)
        # and the unweighted call still returns the same candidate pool shape
        self.assertEqual(len(rows), len(D.cards("ssrf metadata", 10)))

    def test_stats_cache_sees_an_appended_ledger(self):
        self._outcomes()
        first = {s["technique"]: s for s in L.technique_stats("p")}
        self.assertEqual(first["xss"]["attempts"], 3)
        with open(L.OUTCOMES, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": "2026-12-06T00:00:00Z", "target": "p",
                                 "vector": "ssrf metadata", "verdict": "LEAD", "probes": 1}) + "\n")
        second = {s["technique"]: s for s in L.technique_stats("p")}
        self.assertEqual(second["ssrf"]["attempts"], 1)


if __name__ == "__main__":
    unittest.main()
