"""slop-gate acceptance and run-claim regressions (2026-12-06).

The gate's `--selfcheck` is the only built-in proof that the gate still catches the
fixtures it was written against. It printed `ACCEPTANCE: PASS` when the known-good
fixture failed hard checks, and it accepted an "N of N runs" claim backed only by N
mentions of the word "run" in one notes file. Both are fail-open: a broken gate and
an unbacked claim looked clean. These tests pin the refusal, the missing fixture and
the successful path so neither can quietly regress.
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("slop_gate", os.path.join(HERE, "slop-gate.py"))
if _spec is None or _spec.loader is None:
    raise RuntimeError("cannot load scripts/slop-gate.py for its regression tests")
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)


class _GateResult:
    """The subset of Result selfcheck reads."""

    def __init__(self, fired):
        self.failed = [{"check": n} for n in fired]
        self.checks = []

    def render(self, out=None):
        return None


class _ControlResult:
    """The subset of Result check_controls writes."""

    def __init__(self):
        self.added = []

    def add(self, num, name, hard, passed, detail=None, note=None):
        self.added.append({"check": num, "passed": passed, "detail": detail or [], "note": note})


class SelfcheckRefusesToPassOnUnprovenFixtures(unittest.TestCase):
    def _run(self, fired, expect, path=None):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        draft = path or os.path.join(tmp, "draft.md")
        if path is None:
            with open(draft, "w", encoding="utf-8") as fh:
                fh.write("a fixture\n")
        fixtures = [("fixture", draft, [], None, expect)]
        out = io.StringIO()
        with mock.patch.object(S, "FIXTURES", fixtures), \
                mock.patch.object(S, "run", lambda *_a: (None, _GateResult(fired), "program")), \
                contextlib.redirect_stdout(out):
            rc = S.selfcheck(as_json=True)
        return rc, json.loads(out.getvalue())

    def test_a_known_good_fixture_that_fires_hard_checks_fails_the_selfcheck(self):
        rc, payload = self._run([4], {"must_pass_hard": True})
        self.assertEqual(rc, 1)
        self.assertFalse(payload["acceptance"])
        self.assertIn("known-good fired hard checks", payload["selfcheck"][0]["verdict"])

    def test_a_missing_fixture_cannot_prove_the_gate(self):
        rc, payload = self._run([], {"must_pass_hard": True},
                                path="/nonexistent/gnoc-slop-gate-fixture.md")
        self.assertEqual(rc, 1)
        self.assertFalse(payload["acceptance"])
        self.assertIn("FIXTURE MISSING", payload["selfcheck"][0]["verdict"])

    def test_a_known_bad_fixture_that_misses_its_expected_check_fails(self):
        rc, payload = self._run([], {"must_fail": [6]})
        self.assertEqual(rc, 1)
        self.assertFalse(payload["acceptance"])

    def test_the_gate_still_passes_when_every_expectation_is_met(self):
        rc, payload = self._run([6], {"must_fail": [6]})
        self.assertEqual(rc, 0)
        self.assertTrue(payload["acceptance"])


class RunClaimsNeedRunArtifacts(unittest.TestCase):
    def _check(self, evidence_files, claim="Observed 3 of 3 runs on the same route.\n"):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        evidence = os.path.join(tmp, "evidence")
        os.mkdir(evidence)
        for name, body in evidence_files.items():
            path = os.path.join(evidence, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        draft_path = os.path.join(tmp, "draft.md")
        with open(draft_path, "w", encoding="utf-8") as fh:
            fh.write(claim)
        res = _ControlResult()
        S.check_controls(S.Draft(draft_path), S.Corpus([evidence]), res)
        return next(c for c in res.added if c["check"] == 10)

    def test_one_file_repeating_the_word_run_does_not_back_three_runs(self):
        check = self._check({"notes.txt": "run run run\n"})
        self.assertFalse(check["passed"])
        self.assertIn("run artifacts", " ".join(check["detail"]))

    def test_three_numbered_run_files_back_three_runs(self):
        check = self._check({"run-1.log": "ok\n", "run-2.log": "ok\n", "run-3.log": "ok\n"})
        self.assertTrue(check["passed"], check)

    def test_leg_and_wire_artifact_names_also_count(self):
        for prefix in ("leg", "wire"):
            files = {"%s-%d.log" % (prefix, i): "ok\n" for i in (1, 2, 3)}
            check = self._check(files)
            self.assertTrue(check["passed"], (prefix, check))

    def test_three_numbered_run_directories_back_three_runs(self):
        check = self._check({"run-1/response.txt": "ok\n", "run-2/response.txt": "ok\n",
                             "run-3/response.txt": "ok\n"})
        self.assertTrue(check["passed"], check)

    def test_three_numbered_headings_in_one_capture_back_three_runs(self):
        check = self._check({"session.log": "RUN 1: baseline\nRUN 2: retry\nRUN 3: confirm\n"})
        self.assertTrue(check["passed"], check)

    def test_the_old_word_count_alone_is_not_enough(self):
        """This is the exact bypass: one paragraph with five mentions claimed five runs."""
        check = self._check({"summary.txt": "run run run run run\n"}, "Confirmed 5 of 5 runs.\n")
        self.assertFalse(check["passed"])

    def test_a_release_runs_phrase_is_still_a_run_claim(self):
        check = self._check({"notes.txt": "run run run\n"}, "5 of 5 release runs were clean.\n")
        self.assertFalse(check["passed"])

    def test_unrelated_repeated_counts_are_not_run_claims(self):
        """A report's "128 of 128 slots" must not demand evidence for 128 runs."""
        check = self._check({"notes.txt": "slot slot\n"}, "Checked 128 of 128 slots and 16 of 16 nulls.\n")
        self.assertTrue(check["passed"], check)


if __name__ == "__main__":
    unittest.main()
