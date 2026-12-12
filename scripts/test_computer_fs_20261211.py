#!/usr/bin/env python3
"""QA/QC for the 2026-12-11 computer-use and filesystem phase.

Covers: the new approval-gated make_dir tool (nested creation, containment, protected/secret paths, symlink
escape), the desktop tool's availability and code-turn pinning, look-before-act and sensitive-screen refusals,
the desktop probe's timeout and malformed-output errors, the truncated-PNG error, and private/redacted
computer-action logs.

Temp dirs, mocks and loopback only: no desktop session, model or network is used.

    python3 -m pytest -q scripts/test_computer_fs_20261211.py
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_computer as C  # noqa: E402
import gnoc_desktop as D  # noqa: E402
import gnoc_secrets  # noqa: E402
from gnoc_tools import net  # noqa: E402


class MakeDirTool(unittest.TestCase):
    """make_dir is the empty-folder sibling of write_file, under the same fence and approval tier."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-mkdir-")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.saved = (G.AGENT_DIR, G._ACTIVE_ROOT[0])
        G.AGENT_DIR = os.path.join(self.tmp, "agent")
        G._ACTIVE_ROOT[0] = self.repo
        self.ctx = G.Ctx({"sid": "mkdir-test"})

    def tearDown(self):
        G.AGENT_DIR, G._ACTIVE_ROOT[0] = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_creates_a_nested_empty_folder_and_reports_an_existing_one(self):
        out = G.t_make_dir(self.ctx, "projects/a/b")
        self.assertIn("created directory", out)
        target = os.path.join(self.repo, "projects", "a", "b")
        self.assertTrue(os.path.isdir(target))
        self.assertEqual(os.listdir(target), [], "make_dir exists for the empty folder write_file cannot make")
        self.assertIn("already exists", G.t_make_dir(self.ctx, "projects/a"))

    def test_outside_the_roots_is_refused_with_the_change_dir_step(self):
        outside = os.path.join(self.tmp, "elsewhere", "new")
        out = G.t_make_dir(self.ctx, outside)
        self.assertIn("refused", out)
        self.assertIn("change_dir", out)
        self.assertFalse(os.path.exists(outside))

    def test_parent_traversal_is_refused(self):
        out = G.t_make_dir(self.ctx, "../escape")
        self.assertIn("refused", out)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape")))

    def test_existing_file_is_never_replaced_by_a_folder(self):
        p = os.path.join(self.repo, "taken")
        with open(p, "w", encoding="utf-8") as f:
            f.write("keep me\n")
        out = G.t_make_dir(self.ctx, "taken")
        self.assertIn("not a directory", out)
        self.assertEqual(open(p, encoding="utf-8").read(), "keep me\n")

    def test_protected_and_secret_paths_are_refused(self):
        self.assertIn("protected", G.t_make_dir(self.ctx, "reports/submitted/x/case"))
        self.assertIn("secrets", G.t_make_dir(self.ctx, ".env"))
        self.assertFalse(os.path.exists(os.path.join(self.repo, "reports", "submitted", "x", "case")))

    def test_a_windows_style_protected_path_is_normalised_before_the_check(self):
        # On Windows os.path.relpath returns "\"; on Linux this is one odd filename. The check must read both.
        out = G.t_make_dir(self.ctx, r".git\hooks")
        self.assertIn("protected", out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".git\\hooks")))

    def test_a_symlink_cannot_walk_a_new_folder_out_of_the_repo(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        try:
            os.symlink(outside, os.path.join(self.repo, "link"))
        except OSError as e:  # Windows without developer mode
            self.skipTest(f"symlinks unavailable: {e}")
        out = G.t_make_dir(self.ctx, "link/child")
        self.assertIn("refused", out)
        self.assertFalse(os.path.exists(os.path.join(outside, "child")))

    def test_needs_a_path(self):
        self.assertIn("bad arguments", G.t_make_dir(self.ctx, ""))

    def test_registered_and_approval_gated(self):
        self.assertIn("make_dir", G.TOOLS)
        self.assertEqual(G.TOOLS["make_dir"][2], "unless_auto")
        self.assertIn("make_dir", G.ACTING_TOOLS)

    def test_a_no_at_the_prompt_creates_nothing(self):
        saved = (G._approve, G.SKIP_PERMS[0])
        G._approve = lambda name, args, interactive: "n"
        G.SKIP_PERMS[0] = False
        try:
            calls = [{"function": {"name": "make_dir", "arguments": {"path": "denied-folder"}}}]
            msgs = G.run_tools(calls, self.ctx, interactive=True)
        finally:
            G._approve, G.SKIP_PERMS[0] = saved
        self.assertIn("declined", msgs[0]["content"])
        self.assertFalse(os.path.exists(os.path.join(self.repo, "denied-folder")))

    def test_code_turn_offers_folder_and_computer_tools(self):
        names = {t["function"]["name"] for t in G.turn_tools(False, False, code=True)}
        self.assertIn("make_dir", names, "a repo chat must be able to make the folder it was asked for")
        if G._desktop_supported():
            self.assertIn("desktop", names, "a repo chat can still be asked to work this computer's GUI")

    def test_a_run_only_turn_cannot_make_a_folder(self):
        ctx = G.Ctx({"auto": True, "_turn_text": "run the tests and tell me what fails",
                     "_typed": "run the tests and tell me what fails"})
        out = G._plan_call("make_dir", {"path": "scratch"}, ctx, False, None)[2]
        self.assertIn("asked only to run them", out)

    def test_a_question_does_not_make_a_folder(self):
        ctx = G.Ctx({"_turn_text": "how do I make a folder?", "_typed": "how do I make a folder?"})
        out = G._plan_call("make_dir", {"path": "scratch"}, ctx, False, None)[2]
        self.assertIn("asked a question", out)

    def test_a_screen_request_pins_desktop_through_the_context_budget(self):
        self.assertIn("desktop", G._turn_core("use this computer's mouse to click OK", in_code=True))
        self.assertNotIn("desktop", G._turn_core("fix the parser in calc.py", in_code=True))


class DesktopAvailability(unittest.TestCase):
    def test_windows_has_a_computer_backend_and_macos_does_not_yet(self):
        with mock.patch.object(G.gnoc_compat, "IS_WINDOWS", True), \
                mock.patch.object(G.sys, "platform", "win32"):
            self.assertTrue(G._desktop_supported())
        with mock.patch.object(G.gnoc_compat, "IS_WINDOWS", False), \
                mock.patch.object(G.sys, "platform", "darwin"):
            self.assertFalse(G._desktop_supported(), "macOS screenshots exist, but there is no mouse/keyboard backend")

    def test_the_tool_is_only_built_out_when_no_backend_exists(self):
        if not G._desktop_supported():
            self.assertNotIn("desktop", G.TOOLS)
        else:
            self.assertIn("desktop", G.TOOLS)


class ScreenGuard(unittest.TestCase):
    """Input follows a fresh look, and a sensitive look refuses input even when the look is still fresh."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-screen-")
        self.env = mock.patch.dict(os.environ, {"GNOC_WORKSPACE": self.tmp})
        self.env.start()
        self.ctx = G.Ctx({"sid": "screen-guard"})
        G.grant_desktop(self.ctx, "local", "unit test")

    def tearDown(self):
        G.revoke_desktop(self.ctx)
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_do_without_a_look_is_refused(self):
        out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "ctrl+l"}])
        self.assertIn("refused", out)
        self.assertIn("look", out)
        self.assertIn("blind", out)

    def test_a_stale_look_is_refused(self):
        self.ctx.s["_screen_look"] = {"target": "local", "ts": time.time() - net.SCREEN_LOOK_MAX_S - 1}
        out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "ctrl+l"}])
        self.assertIn("look", out)
        self.assertNotIn('"ok"', out)

    def test_a_corrupt_look_record_is_a_refusal_not_a_crash(self):
        self.ctx.s["_screen_look"] = "an old session shape"
        self.assertIsNone(net._screen_shot(self.ctx))
        out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "ctrl+l"}])
        self.assertIn("look", out)

    def test_focus_says_it_is_kde_only_on_a_windows_desktop(self):
        with mock.patch.object(C, "platform", return_value="windows"):
            out = G.t_desktop(self.ctx, "focus", window="Notepad")
        self.assertIn("KDE-only", out)

    def test_a_sensitive_screen_blocks_do_and_click_target(self):
        for args in ({"action": "do", "ops": [{"op": "type", "text": "hello"}]},
                     {"action": "click_target", "text": "OK"}):
            self.ctx.s["_screen_sensitive"] = True   # a refusal clears it, so set it for each independent call
            out = G.t_desktop(self.ctx, **args)
            self.assertIn("password, login, payment or admin", out)

    def test_a_fresh_look_runs_the_action_then_requires_another_look(self):
        self.ctx.s["_screen_look"] = {"target": "local", "ts": time.time()}
        self.ctx.s["_screen_sensitive"] = False
        with mock.patch.object(D, "act", return_value={"ok": True, "done": 1}) as act:
            out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "ctrl+l"}])
        self.assertIn('"ok": true', out)
        act.assert_called_once()
        self.assertNotIn("_screen_look", self.ctx.s, "the next action must look again")
        self.assertNotIn("_screen_sensitive", self.ctx.s)
        out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "ctrl+l"}])
        self.assertIn("look", out)

    def test_look_records_ocr_sensitivity_and_the_action_is_refused(self):
        png = os.path.join(tempfile.gettempdir(), "gnoc-fake-shot.png")
        lines = [{"text": "Sign in — Enter your password", "x": 10, "y": 10}]
        with mock.patch.object(D, "shot", return_value=(png, (800, 600))), \
                mock.patch.object(D, "ocr_available", return_value=True), \
                mock.patch.object(D, "read", return_value=lines), \
                mock.patch.object(D, "windows", return_value=[]), \
                mock.patch.object(C, "vision_model", return_value=None):
            out = G.t_desktop(self.ctx, "look")
        self.assertIn("screen", out)
        self.assertTrue(self.ctx.s["_screen_sensitive"])
        self.assertEqual(self.ctx.s["_screen_look"]["target"], "local")
        out = G.t_desktop(self.ctx, "do", ops=[{"op": "key", "combo": "enter"}])
        self.assertIn("password, login, payment or admin", out)


class DesktopProbe(unittest.TestCase):
    """The probe used to have no timeout, and an empty/non-JSON answer raised IndexError/ValueError."""

    def _run(self, *, stdout="", returncode=0, side_effect=None):
        result = types.SimpleNamespace(stdout=stdout, returncode=returncode, stderr="")
        with mock.patch.object(D.subprocess, "run", return_value=result, side_effect=side_effect) as run:
            return D._probe("local"), run

    def test_empty_output_is_a_clean_error(self):
        with self.assertRaisesRegex(RuntimeError, "printed nothing"):
            self._run(stdout="")

    def test_non_json_is_a_clean_error(self):
        with self.assertRaisesRegex(RuntimeError, "unreadable"):
            self._run(stdout="not json\n")

    def test_a_non_object_is_a_clean_error(self):
        with self.assertRaisesRegex(RuntimeError, "session record"):
            self._run(stdout="[]\n")

    def test_a_valid_probe_is_returned(self):
        probe, run = self._run(stdout=json.dumps({"session": "x11", "shot": "import"}) + "\n")
        self.assertEqual(probe["session"], "x11")
        self.assertEqual(run.call_args.kwargs.get("timeout"), 15, "every probe is bounded")

    def test_a_hung_probe_names_its_timeout(self):
        expired = D.subprocess.TimeoutExpired(cmd=["bash", "-s"], timeout=15)
        with self.assertRaisesRegex(RuntimeError, "15s"):
            self._run(side_effect=expired)


class SmallDefects(unittest.TestCase):
    def test_a_truncated_png_is_a_value_error_not_a_struct_error(self):
        tmp = tempfile.mkdtemp(prefix="gnoc-png-")
        try:
            p = os.path.join(tmp, "short.png")
            with open(p, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n")
            with self.assertRaises(ValueError):
                C._png_size(p)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_computer_logs_are_private_redacted_and_kept_inside_their_folder(self):
        tmp = tempfile.mkdtemp(prefix="gnoc-complog-")
        try:
            with mock.patch.dict(os.environ, {"GNOC_WORKSPACE": tmp}), \
                    mock.patch.object(gnoc_secrets, "redact", return_value="[REDACTED]"):
                d = C.log_step("../../escape", "type", "s3cret")
                path = os.path.join(d, "steps.jsonl")
                self.assertNotIn("..", os.path.relpath(d, tmp).split(os.sep),
                                 "a session id cannot climb out of the computer-state folder")
                self.assertTrue(os.path.realpath(d).startswith(os.path.realpath(tmp) + os.sep))
                text = open(path, encoding="utf-8").read()
                self.assertIn("[REDACTED]", text)
                self.assertNotIn("s3cret", text)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(d).st_mode) & 0o077, 0, "the action folder is owner-only")
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0, "the action log is owner-only")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
