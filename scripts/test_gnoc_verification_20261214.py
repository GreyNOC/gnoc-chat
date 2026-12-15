#!/usr/bin/env python3
"""The verification layer (gnoc_modes / prompts / gnoc_learn), 2026-12-14: what counts as having run the code.

    python3 -m pytest -q scripts/test_gnoc_verification_20261214.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402,F401  (binds the runtime)
import gnoc_modes as M  # noqa: E402


def _row(name, arg, out="ok", ok=True):
    return {"ev": "tool", "phase": "end", "name": name, "arg": arg, "ok": ok, "out": out}


EDITS = [_row("edit_file", f"src/m{i}.py", "1 file(s) changed") for i in range(3)]


class DoneGateCountsOnlyWhatRan(unittest.TestCase):
    """Item 1: a turn is verified only by a tool that executed the code, never by the agent reporting on itself."""

    def test_three_edits_and_three_rereads_are_not_verified(self):
        ok, why = M.done_gate(EDITS + [_row("read_file", f"src/m{i}.py", "def f(): ...") for i in range(3)])
        self.assertFalse(ok)
        self.assertIn("nothing ran", why)

    def test_a_code_review_is_not_a_run(self):
        ok, why = M.done_gate(EDITS + [_row("code_review", "diff", "no findings survived verification")])
        self.assertFalse(ok)
        self.assertIn("nothing ran", why)

    def test_a_review_after_a_real_run_does_not_hide_it(self):
        ok, _ = M.done_gate(EDITS + [_row("run_tests", "auto", "3/3 test commands passed"),
                                     _row("code_review", "diff", "no findings")])
        self.assertTrue(ok)


class CheckVerdictHarnessErrorFirst(unittest.TestCase):
    """Item 2: HARNESS_ERROR -> 'not-run' before REAL_FAILURE -> 'confirmed'; a malformed check never confirms."""

    def test_order(self):
        for code, out, want in (
                (0, "ModuleNotFoundError: No module named 'stats'", "not-run"),     # `check | tail` exits 0
                (1, "ImportError: cannot import name 'x'\n1 failed", "not-run"),   # was CONFIRMED
                (2, "bash: -c: line 1: syntax error near unexpected token", "not-run"),
                (127, "", "not-run"),
                (1, "AssertionError: FAIL got [1]", "confirmed"),
                (1, "1 failed, 3 passed", "confirmed"),
                (1, "", "confirmed"),          # kept: a non-zero exit with no text is a failed check, not clean
                (0, "[3]", "clean")):
            self.assertEqual(M.check_verdict(code, out)[0], want, f"{code} {out!r}")


class TheCheckInterpreterIsNotHardcoded(unittest.TestCase):
    """Item 3: normalize_check's interpreter comes from python_cmd(); _RUNNER recognises what it returns."""

    def test_no_python3_on_path(self):
        import shutil
        from unittest import mock
        have = {"python": "C:/Python313/python.exe", "py": "C:/Windows/py.exe"}
        with mock.patch.object(shutil, "which", lambda n: have.get(n)), mock.patch.object(M.os, "name", "nt"):
            self.assertEqual(M.python_cmd(), "python")
            got = M.normalize_check("assert f(1) == 2", imports=("mod",))
        self.assertTrue(got.startswith("python -c "), got)
        self.assertTrue(M._RUNNER.match(got))

    def test_only_the_store_stub_falls_back_to_this_interpreter(self):
        import shutil
        import sys
        from unittest import mock
        stub = "C:/Users/x/AppData/Local/Microsoft/WindowsApps/python.exe"
        with mock.patch.object(shutil, "which", lambda n: stub), mock.patch.object(M.os, "name", "nt"), \
                mock.patch.object(sys, "executable", "C:/Program Files/gnoc/python.exe"):
            got = M.normalize_check("assert True")
        self.assertTrue(got.startswith("'C:/Program Files/gnoc/python.exe' -c "), got)
        self.assertTrue(M._RUNNER.match(got), got)

    def test_every_interpreter_form_is_a_runner(self):
        for cmd in ("python3 -c 'x'", "python -m pytest", "py -3 -c 'x'", "python3.12 t.py",
                    "/usr/bin/python3 t.py", "C:\\Python313\\python.exe t.py", "'C:/Program Files/p/python.exe' t.py"):
            self.assertTrue(M._RUNNER.match(cmd), cmd)
        for cmd in ("pyflakes x.py", "cat python.txt", "grep python x"):
            self.assertFalse(M._RUNNER.match(cmd), cmd)


class EverySegmentOfABashChainIsRead(unittest.TestCase):
    """Item 4: _bash_runs_something accepts a call when ANY `;`, `|`, `&&` or `||` segment is a runner."""

    def test_runner_anywhere_in_the_chain(self):
        for cmd in ("cd repo && pytest -q", "pytest -q; echo done", "pytest -q | tail", "pytest -q 2>&1 | tail -30",
                    "npm test || true", "ls; python3 -m pytest -q"):
            self.assertTrue(M._bash_runs_something(cmd), cmd)

    def test_no_runner_anywhere(self):
        for cmd in ("cat a.py | grep x", "ls; echo done", "echo \"a; pytest\"", "grep 'x|pytest' f", "echo hi; env",
                    ""):
            self.assertFalse(M._bash_runs_something(cmd), cmd)

    def test_the_gate_counts_a_piped_run(self):
        ok, _ = M.done_gate(EDITS + [_row("bash", "pytest -q | tail", "3 passed in 0.1s")])
        self.assertTrue(ok)


class SweHistoryKeysOnTheRepoPath(unittest.TestCase):
    """Item 5: swe_history and gnoc_learn.swe_block key a file on its repo-relative path; old basename rows still read."""

    def setUp(self):
        import json
        import tempfile
        self.d = tempfile.mkdtemp()
        self.repo = os.path.join(self.d, "site")
        os.makedirs(self.repo)
        self.ledger = os.path.join(self.d, "swe.jsonl")
        rows = [
            {"root": self.repo, "changed": ["public/index.html"], "verified": False, "why": "public broke",
             "task": "public page", "runs": []},
            {"root": self.repo, "changed": [os.path.join(self.repo, "src", "app.js")], "verified": False,
             "why": "app broke", "task": "app", "runs": []},
            {"changed": ["legacy.py"], "verified": False, "why": "old basename row", "task": "old", "runs": []},
        ]
        with open(self.ledger, "w") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in rows))

    def _whys(self, files):
        return [r["why"] for r in M.swe_history(files, path=self.ledger, root=self.repo)[1]]

    def test_same_basename_other_folder_does_not_collide(self):
        self.assertEqual(self._whys(["src/index.html"]), [])
        self.assertEqual(self._whys(["public/index.html"]), ["public broke"])
        self.assertEqual(self._whys([os.path.join(self.repo, "public", "index.html")]), ["public broke"])

    def test_an_absolute_row_path_matches_its_relative_form(self):
        self.assertEqual(self._whys(["src/app.js"]), ["app broke"])

    def test_old_basename_rows_still_read(self):
        self.assertEqual(self._whys(["lib/legacy.py"]), ["old basename row"])

    def test_outside_the_repo_falls_back_to_basename(self):
        self.assertEqual(M.file_key("/elsewhere/index.html", self.repo), ("index.html", False))
        self.assertEqual(M.file_key("public/index.html", self.repo), ("public/index.html", True))

    def test_swe_block_keys_the_same_way(self):
        import gnoc_learn
        def past(files):   # only the per-file part: "recurring failure reasons" lists every row whatever the file
            blk = gnoc_learn.swe_block(files=files, root=self.repo, path=self.ledger, limit=5000)
            return blk.split("- past failures on these files:")[1] if "- past failures" in blk else ""
        self.assertNotIn("public broke", past(["src/index.html"]))
        self.assertIn("public broke", past(["public/index.html"]))


class SweBlockOnlyWhereThereIsCode(unittest.TestCase):
    """Item 6: the SWE history block is not injected for a plain question in a non-repo cwd outside the workspace."""

    MARK = "SWE HISTORY (measured from past coding turns"

    def _prompt(self, cwd, query):
        from unittest import mock
        import gnoc_learn
        blk = self.MARK + "; verify again, but do not re-guess):\n- last verified runner: run_tests"
        with mock.patch.object(G, "root", lambda: cwd), mock.patch.object(gnoc_learn, "swe_block", lambda **k: blk):
            return G._system(G.Ctx({}), query)

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp()
        self.plain = os.path.join(self.d, "notes")
        self.repo = os.path.join(self.d, "repo", "src")
        os.makedirs(self.plain)
        os.makedirs(self.repo)
        os.makedirs(os.path.join(self.d, "repo", ".git"))

    def test_plain_question_in_a_non_repo_cwd_gets_no_swe_block(self):
        self.assertNotIn(self.MARK, self._prompt(self.plain, "how do I read a csv file in python?"))

    def test_a_coding_request_there_still_gets_it(self):
        self.assertIn(self.MARK, self._prompt(self.plain, "fix the bug in app.py"))

    def test_inside_a_git_repo_it_is_injected(self):
        self.assertIn(self.MARK, self._prompt(self.repo, "how do I read a csv file in python?"))


if __name__ == "__main__":
    unittest.main()
