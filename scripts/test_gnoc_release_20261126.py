"""Regression guards for what 2026.11.26 added, so later work cannot quietly undo it.

The release notes name four additions: writing GraphQL queries on request, keeping one programme's paths out of
another programme's hunt, flagging answers that mislabel a capture, and /file plus per-turn request receipts.
Three already had tests in test_gnoc_drive_20261120.py (GraphqlBuilder20261125, GraphqlNotAnEndpoint20261126,
AnotherProgrammesPathIsNotARoute20261125, ClaimsAgainstReceipts20261125, TurnReceipts20261125). /file had none.
Its one safety property is that only a line the human typed can file: a model reply, a tool result or a goal
loop that produces the same text must be refused. These tests pin that property, and that the public edition
(which does not ship gnoc_file.py) answers /file with "not part of this edition" and files nothing.
"""
import contextlib
import os
import sys
import types
import unittest
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402


class FileIsTypedOnly20261126(unittest.TestCase):
    """/file must accept only the exact string object the REPL read from the keyboard (identity, not equality)."""

    def setUp(self):
        self.calls = []
        self.out = []
        fake = types.ModuleType("gnoc_file")
        fake.run = lambda rest, out=None, typed=False: self.calls.append((rest, typed))
        # a stand-in gnoc_file: the real one talks to HackerOne, and the public build may not ship it at all
        self.mods = mock.patch.dict(sys.modules, {"gnoc_file": fake})
        self.mods.start()
        import gnoc_edition
        # the operator edition is where /file runs; the public-edition test below switches this back on
        self.edition = mock.patch.object(gnoc_edition, "PUBLIC", False)
        self.edition.start()
        self.agent = G.Agent.__new__(G.Agent)
        self.agent.s = {"sid": "file-gate-test", "history": []}
        self.agent.ctx = G.Ctx(self.agent.s)
        self.agent.interactive = True
        self.agent.interrupted = False
        self.agent.save = lambda: None

    def tearDown(self):
        self.edition.stop()
        self.mods.stop()

    def _slash(self, line):
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(G, "say", lambda t: self.out.append(str(t))))
            return G.handle_slash(self.agent, line, {})

    def test_a_line_nobody_typed_is_refused(self):
        self.agent._typed_line = None
        self._slash("/file acme/xss-1")
        self.assertEqual(self.calls, [])
        self.assertTrue(any("refused, nothing sent" in o for o in self.out), self.out)

    def test_an_equal_but_different_string_is_refused(self):
        # a model that echoes the operator's last line produces an EQUAL string, never the same object
        typed = "".join(["/file ", "acme/xss-1"])
        self.agent._typed_line = typed
        echoed = "".join(["/file acme/", "xss-1"])
        self.assertEqual(typed, echoed)
        self.assertIsNot(typed, echoed)
        self._slash(echoed)
        self.assertEqual(self.calls, [])

    def test_the_typed_line_files_once(self):
        typed = "".join(["/file ", "acme/xss-1"])
        self.agent._typed_line = typed
        self._slash(typed)
        self.assertEqual(self.calls, [("acme/xss-1", True)])
        # the marker is consumed: replaying the same object a second time is refused
        self._slash(typed)
        self.assertEqual(len(self.calls), 1)
        self.assertIsNone(self.agent._typed_line)

    def test_the_build_stamp_does_not_change_filing(self):
        # one edition (2026-11-27): a release files exactly like the workspace, and still only from a typed line
        import gnoc_edition
        typed = "".join(["/file ", "acme/xss-1"])
        self.agent._typed_line = typed
        with mock.patch.object(gnoc_edition, "PUBLIC", True):
            self._slash(typed)
        self.assertEqual(self.calls, [("acme/xss-1", True)])
        self.assertFalse(any("not part of this edition" in o for o in self.out), self.out)


class EveryReleaseIsANewVersion20261202(unittest.TestCase):
    """the user 2026-12-02: "make sure we are bumping the version on each new release". The stamp was the date, so
    a second release on one day reused the first one's version unless a number was typed by hand."""

    def setUp(self):
        # gnoc_release.py is the operator's release builder, not part of this checkout. The clean-install test
        # suite must skip rather than error when that private module is absent.
        try:
            import gnoc_release
        except ImportError as e:
            self.skipTest(f"gnoc_release is not in this checkout: {e}")
        self.R = gnoc_release

    def test_the_date_stamp_gets_the_next_number_by_itself(self):
        nv = self.R.next_version
        self.assertEqual(nv("2026.12.02", None, []), "2026.12.02")
        self.assertEqual(nv("2026.12.02", None, ["2026.12.02"]), "2026.12.02.1")
        self.assertEqual(nv("2026.12.02", None, ["2026.12.02.1"]), "2026.12.02.2")
        self.assertEqual(nv("2026.12.02", None, ["2026.12.02.9", "2026.12.01.1"]), "2026.12.02.10")
        self.assertEqual(nv("2026.12.03", None, ["2026.12.02.4"]), "2026.12.03")
        # a clock behind the last release still moves forward
        self.assertEqual(nv("2026.12.01", None, ["2026.12.02.1"]), "2026.12.02.2")

    def test_the_updater_reads_each_bump_as_newer(self):
        sys.path.insert(0, os.path.join(HERE, "gnoc_release_files", "scripts"))
        import gnoc_update
        last = "2026.12.02"
        for _ in range(12):
            nxt = self.R.next_version("2026.12.02", None, [last])
            self.assertTrue(gnoc_update.newer(nxt, last), (nxt, last))
            last = nxt

    def test_a_version_named_by_hand_must_be_newer(self):
        nv = self.R.next_version
        self.assertEqual(nv("2026.12.02", "2026.12.02.5", ["2026.12.02.1"]), "2026.12.02.5")
        for bad in ("2026.12.02.1", "2026.12.01", "banana"):
            with self.assertRaises(SystemExit, msg=bad):
                nv("2026.12.02", bad, ["2026.12.02.1"])

    def test_it_reads_what_was_packaged_and_what_is_live(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            rel, site = os.path.join(tmp, "rel"), os.path.join(tmp, "site")
            os.makedirs(os.path.join(rel, "dist"))
            os.makedirs(site)
            with open(os.path.join(rel, "dist", "manifest.json"), "w") as fh:
                json.dump({"version": "2026.12.02.1"}, fh)
            with open(os.path.join(site, "manifest.json"), "w") as fh:
                json.dump({"version": "2026.12.02.3"}, fh)
            with mock.patch.object(self.R, "REL", rel), mock.patch.object(self.R, "SITE_DL", site):
                self.assertEqual(sorted(self.R.released_versions()), ["2026.12.02.1", "2026.12.02.3"])
                self.assertEqual(self.R.next_version("2026.12.02"), "2026.12.02.4")

    def test_a_missing_dist_still_bumps_from_the_release_trees_version(self):
        # 2026-12-19: a failed package() deleted dist/, so the next build saw only the published 2026.12.18
        # and reused 2026.12.18.1 instead of bumping to .2. The tree's VERSION is the last version built and
        # must count even when dist/ is missing.
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            rel, site = os.path.join(tmp, "rel"), os.path.join(tmp, "site")
            os.makedirs(rel)
            os.makedirs(site)
            with open(os.path.join(rel, "VERSION"), "w") as fh:
                fh.write("2026.12.18.1\n")
            with open(os.path.join(site, "manifest.json"), "w") as fh:
                json.dump({"version": "2026.12.18"}, fh)
            with mock.patch.object(self.R, "REL", rel), mock.patch.object(self.R, "SITE_DL", site):
                self.assertEqual(sorted(self.R.released_versions()), ["2026.12.18", "2026.12.18.1"])
                self.assertEqual(self.R.next_version("2026.12.18"), "2026.12.18.2")

    def test_build_and_all_take_the_next_version(self):
        import inspect
        src = inspect.getsource(self.R.main)
        self.assertIn('VERSION = next_version(asked=os.environ.get("GNOC_RELEASE_VERSION"))', src)
        self.assertLess(src.index("VERSION = next_version("), src.index("build()"))


if __name__ == "__main__":
    unittest.main()


class LintCachesAreNeverPackaged20261211(unittest.TestCase):
    """2026.12.11.4 was first packaged with .mypy_cache and .ruff_cache from a lint run in the release repo."""

    def test_caches_stay_out_of_the_package_tree(self):
        import tempfile
        try:
            import gnoc_release as R
        except ImportError:
            self.skipTest("the release builder is not part of a release")
        rel = tempfile.mkdtemp(prefix="gnoc-rel-")
        self.addCleanup(__import__("shutil").rmtree, rel, True)
        for p in ("VERSION", "scripts/gnoc", ".mypy_cache/3.10/cache.db", ".ruff_cache/x/y", ".pytest_cache/v"):
            os.makedirs(os.path.dirname(os.path.join(rel, p)) or rel, exist_ok=True)
            open(os.path.join(rel, p), "w").close()
        with mock.patch.object(R, "REL", rel):
            names = [a for a, _ in R._tree()]
        self.assertEqual(names, ["VERSION", "scripts/gnoc"])
