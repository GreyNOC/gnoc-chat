#!/usr/bin/env python3
"""QA/QC for the 2026-12-11 file-operation and desktop-launch phase.

Covers: file_op copy/move containment, overwrite rules, secret/capture refusals, bounded folder copies,
hooks and the run-only guard; desktop action=open (argv only, no secret paths, no command-line apps); and the
fresh-screenshot re-check that stops click_text/click_target when a password prompt appeared after the look.

Temp dirs and mocks only: no real desktop, launcher or network is used.

    python3 -m pytest -q scripts/test_fs_ops_20261211.py
"""
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_computer as C  # noqa: E402
import gnoc_desktop as D  # noqa: E402
import gnoc_hooks  # noqa: E402
from gnoc_tools import fs as FS  # noqa: E402


class _RepoCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-fileop-")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.saved = (G.AGENT_DIR, G._ACTIVE_ROOT[0])
        G.AGENT_DIR = os.path.join(self.tmp, "agent")
        G._ACTIVE_ROOT[0] = self.repo
        self.env = mock.patch.dict(os.environ, {"GNOC_WORKSPACE": self.tmp})
        self.env.start()
        self.ctx = G.Ctx({"sid": "fileop-test"})

    def tearDown(self):
        self.env.stop()
        G.AGENT_DIR, G._ACTIVE_ROOT[0] = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, rel, text=""):
        p = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p


class FileOp(_RepoCase):
    def test_copy_file_keeps_its_bytes_and_mode(self):
        src = self.put("a.txt", "hello\n")
        if os.name != "nt":
            os.chmod(src, 0o640)
        out = G.t_file_op(self.ctx, "a.txt", "b.txt")
        self.assertIn("copied file", out)
        self.assertEqual(open(os.path.join(self.repo, "b.txt"), encoding="utf-8").read(), "hello\n")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.repo, "b.txt")).st_mode), 0o640)

    def test_move_removes_the_source_and_keeps_the_bytes(self):
        self.put("a.txt", "move me\n")
        out = G.t_file_op(self.ctx, "a.txt", "moved.txt", action="move")
        self.assertIn("moved file", out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "a.txt")))
        self.assertEqual(open(os.path.join(self.repo, "moved.txt"), encoding="utf-8").read(), "move me\n")

    def test_copy_folder_copies_the_tree_and_does_not_follow_symlinks(self):
        self.put("src/one.txt", "one\n")
        self.put("src/sub/two.txt", "two\n")
        try:
            os.symlink("one.txt", os.path.join(self.repo, "src", "link.txt"))
        except OSError as e:  # Windows without developer mode
            self.skipTest(f"symlinks unavailable: {e}")
        out = G.t_file_op(self.ctx, "src", "dst")
        self.assertIn("copied folder", out)
        self.assertEqual(open(os.path.join(self.repo, "dst", "sub", "two.txt"), encoding="utf-8").read(), "two\n")
        self.assertTrue(os.path.islink(os.path.join(self.repo, "dst", "link.txt")))
        self.assertEqual(os.readlink(os.path.join(self.repo, "dst", "link.txt")), "one.txt")

    def test_an_existing_destination_needs_overwrite_and_a_file_only(self):
        self.put("a.txt", "new\n")
        self.put("b.txt", "old\n")
        out = G.t_file_op(self.ctx, "a.txt", "b.txt")
        self.assertIn("already exists", out)
        self.assertEqual(open(os.path.join(self.repo, "b.txt"), encoding="utf-8").read(), "old\n")
        out = G.t_file_op(self.ctx, "a.txt", "b.txt", overwrite=True)
        self.assertIn("copied file", out)
        self.assertEqual(open(os.path.join(self.repo, "b.txt"), encoding="utf-8").read(), "new\n")
        os.makedirs(os.path.join(self.repo, "folder"))
        out = G.t_file_op(self.ctx, "a.txt", "folder", overwrite=True)
        self.assertIn("existing folder", out)

    def test_outside_and_protected_paths_are_refused(self):
        self.put("a.txt", "x\n")
        out = G.t_file_op(self.ctx, "/etc/hosts", "copied")
        self.assertIn("outside", out)
        out = G.t_file_op(self.ctx, "a.txt", "/etc/gnoc-fileop")
        self.assertIn("outside", out)
        out = G.t_file_op(self.ctx, "a.txt", "reports/submitted/x/copied.txt")
        self.assertIn("protected", out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "reports", "submitted", "x", "copied.txt")))

    def test_secret_and_harness_owned_sources_are_refused(self):
        self.put(".env", "TOKEN=secret\n")
        out = G.t_file_op(self.ctx, ".env", "copy.env")
        self.assertIn("credential", out)
        self.put("targets/p/hunts/gnoc/ledger.json", "{}\n")
        out = G.t_file_op(self.ctx, "targets/p/hunts/gnoc/ledger.json", "ledger-copy.json")
        self.assertIn("written by the harness", out)

    def test_a_destination_inside_the_source_or_the_same_path_is_refused(self):
        self.put("src/a.txt", "x\n")
        out = G.t_file_op(self.ctx, "src", "src/inside")
        self.assertIn("inside the source", out)
        out = G.t_file_op(self.ctx, "src/a.txt", "src/a.txt")
        self.assertIn("same path", out)

    def test_a_folder_copy_is_bounded(self):
        self.put("big/a.txt", "a\n")
        self.put("big/b.txt", "b\n")
        with mock.patch.object(FS, "FILE_OP_TREE_MAX_FILES", 1):
            out = G.t_file_op(self.ctx, "big", "big-copy")
        self.assertIn("more than 1 files", out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "big-copy")))

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "mkfifo"), "FIFOs are POSIX-only")
    def test_a_special_file_in_a_folder_is_refused_not_opened(self):
        os.makedirs(os.path.join(self.repo, "pipe-dir"))
        os.mkfifo(os.path.join(self.repo, "pipe-dir", "fifo"))
        out = G.t_file_op(self.ctx, "pipe-dir", "pipe-copy")
        self.assertIn("special file", out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "pipe-copy")))

    def test_a_dot_slash_path_is_not_mistaken_for_a_shell_command(self):
        self.put("script.py", "print('x')\n")
        out = G._exec("file_op", {"src": "./script.py", "dst": "copy.py"}, self.ctx)
        self.assertNotIn("does not run commands", out)
        self.assertTrue(os.path.exists(os.path.join(self.repo, "copy.py")))

    def test_registration_hooks_and_run_only_guard(self):
        self.assertEqual(G.TOOLS["file_op"][2], "unless_auto")
        self.assertIn("file_op", G.ACTING_TOOLS)
        self.assertIn("file_op", G.CODE_TOOLS)
        self.assertEqual(gnoc_hooks.touched_files("file_op", {"src": "a", "dst": "b"}), ["a", "b"])
        ctx = G.Ctx({"auto": True, "_turn_text": "run the tests", "_typed": "run the tests"})
        out = G._plan_call("file_op", {"src": "a", "dst": "b"}, ctx, False, None)[2]
        self.assertIn("asked only to run them", out)


class DesktopOpen(_RepoCase):
    def setUp(self):
        super().setUp()
        G.grant_desktop(self.ctx, "local", "unit test")

    def tearDown(self):
        G.revoke_desktop(self.ctx)
        super().tearDown()

    def _posix(self):
        return mock.patch.object(D.os, "name", "posix"), mock.patch.object(D.sys, "platform", "linux")

    @unittest.skipIf(os.name == "nt", "Windows opens with os.startfile, not xdg-open and Popen")
    def test_open_path_uses_argv_and_never_a_shell(self):
        path = self.put("report.txt", "x\n")
        with mock.patch.object(D.os, "name", "posix"), mock.patch.object(D.sys, "platform", "linux"), \
                mock.patch.object(D.shutil, "which", side_effect=lambda n: "/usr/bin/xdg-open" if n == "xdg-open"
                                  else None), \
                mock.patch.object(C, "platform", return_value="x11"), \
                mock.patch.object(D.subprocess, "Popen") as popen:
            ok, detail = D.open_target("local", path=path)
        self.assertTrue(ok)
        self.assertIn("opened", detail)
        argv = popen.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/xdg-open")
        self.assertEqual(argv[-1], os.path.realpath(path))
        self.assertNotIn("shell", popen.call_args.kwargs)

    @unittest.skipIf(os.name == "nt", "Windows opens with os.startfile, not xdg-open and Popen")
    def test_open_app_is_a_program_name_not_a_command_line(self):
        for bad in ("firefox --new-window", "firefox;rm", "../firefox", "fire fox"):
            self.assertEqual(D.open_target("local", app=bad),
                             (False, "app is a program name, not a command line or a path"))
        with mock.patch.object(D.shutil, "which", return_value="/usr/bin/firefox"), \
                mock.patch.object(D.subprocess, "Popen") as popen:
            ok, detail = D.open_target("local", app="firefox")
        self.assertTrue(ok)
        self.assertEqual(popen.call_args.args[0], ["/usr/bin/firefox"])
        self.assertNotIn("shell", popen.call_args.kwargs)

    def test_open_refuses_scripts_and_executables_by_path(self):
        script = self.put("run.sh", "echo hi\n")
        if os.name != "nt":
            os.chmod(script, 0o755)
        ok, detail = D.open_target("local", path=script)
        self.assertFalse(ok)
        self.assertIn("script/executable", detail)
        if os.name != "nt":
            binary = self.put("no-extension", "\x7fELF\n")
            os.chmod(binary, 0o755)
            ok, detail = D.open_target("local", path=binary)
            self.assertFalse(ok)
            self.assertIn("executable", detail)

    def test_open_missing_path_and_both_arguments_are_refused(self):
        self.assertIn("no such file", D.open_target("local", path=os.path.join(self.tmp, "missing"))[1])
        self.assertIn("exactly one", D.open_target("local", path="x", app="firefox")[1])

    def test_open_refuses_a_secret_path(self):
        p = self.put(".env", "TOKEN=secret\n")
        with mock.patch.object(D.subprocess, "Popen") as popen:
            ok, detail = D.open_target("local", path=p)
        self.assertFalse(ok)
        self.assertIn("credential", detail)
        popen.assert_not_called()

    def test_desktop_open_needs_the_grant_and_clears_the_look(self):
        path = self.put("note.txt", "x\n")
        fresh = G.Ctx({})
        self.assertIn("no control", G.t_desktop(fresh, "open", path=path))
        self.ctx.s["_screen_look"] = {"target": "local", "ts": time.time(), "shot": None}
        with mock.patch.object(D, "open_target", return_value=(True, "opened note.txt")) as opener:
            out = G.t_desktop(self.ctx, "open", path=path)
        self.assertIn("opened note.txt", out)
        opener.assert_called_once()
        self.assertNotIn("_screen_look", self.ctx.s)


class ScreenRecheck(_RepoCase):
    def setUp(self):
        super().setUp()
        G.grant_desktop(self.ctx, "local", "unit test")
        self.ctx.s["_screen_look"] = {"target": "local", "ts": time.time(), "shot": None}
        self.ctx.s["_screen_sensitive"] = False

    def tearDown(self):
        G.revoke_desktop(self.ctx)
        super().tearDown()

    def _password_lines(self):
        return [{"text": "Sign in: Enter your password", "x": 10, "y": 10}]

    def test_click_text_rechecks_the_fresh_screenshot(self):
        with mock.patch.object(D, "shot", return_value=("shot.png", (800, 600))), \
                mock.patch.object(D, "ocr_available", return_value=True), \
                mock.patch.object(D, "read", return_value=self._password_lines()), \
                mock.patch.object(D, "find_text") as find, mock.patch.object(D, "act") as act:
            out = G.t_desktop(self.ctx, "click_text", text="OK")
        self.assertIn("password, login, payment or admin", out)
        find.assert_not_called()
        act.assert_not_called()

    def test_click_target_rechecks_the_fresh_screenshot(self):
        with mock.patch.object(D, "shot", return_value=("shot.png", (800, 600))), \
                mock.patch.object(D, "ocr_available", return_value=True), \
                mock.patch.object(D, "read", return_value=self._password_lines()), \
                mock.patch.object(C, "locate") as locate, mock.patch.object(D, "act") as act:
            out = G.t_desktop(self.ctx, "click_target", text="OK")
        self.assertIn("password, login, payment or admin", out)
        locate.assert_not_called()
        act.assert_not_called()


if __name__ == "__main__":
    unittest.main()
