#!/usr/bin/env python3
"""Native Windows support (gnoc_compat, the Windows launcher, the PowerShell shell). The Windows half runs on a real
Windows machine (the windows CI job); on Linux/macOS it checks that the compat layer changes nothing.

    python -m pytest -q scripts/test_gnoc_compat_windows.py
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def _launcher_path():
    """gnoc-launcher.py sits beside scripts/ in a release; in the source workspace it is a release template."""
    root = os.path.join(os.path.dirname(HERE), "gnoc-launcher.py")
    tpl = os.path.join(HERE, "gnoc_release_files", "gnoc-launcher.py")
    return root if os.path.isfile(root) or not os.path.isfile(tpl) else tpl
sys.path.insert(0, HERE)
import gnoc_compat  # noqa: E402

gnoc_compat.install()
WIN = os.name == "nt"


@unittest.skipUnless(WIN, "native Windows only")
class OnWindows(unittest.TestCase):
    def test_a_windowless_process_starts_console_programs_hidden(self):
        # pythonw (the gnoc window, the engine) has no console: without CREATE_NO_WINDOW every git, nvidia-smi or
        # llama-server it starts flashes a terminal window of its own (reported 2026-12-01)
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if not os.path.isfile(pyw):
            self.skipTest("no pythonw.exe")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out.txt")
            code = ("import sys, subprocess; sys.path.insert(0, sys.argv[1]); import gnoc_compat; gnoc_compat.install(); "
                    "p = subprocess.Popen(['cmd', '/c', 'exit 0']); p.wait(); "
                    "open(sys.argv[2], 'w').write('%s %s' % (getattr(subprocess.Popen, '_gnoc_hidden', False), p.returncode))")
            subprocess.run([pyw, "-c", code, HERE, out], timeout=60)
            with open(out) as f:
                self.assertEqual(f.read(), "True 0")

    def test_a_terminal_leaves_its_children_alone(self):
        self.assertFalse(getattr(subprocess.Popen, "_gnoc_hidden", False) and
                         __import__("ctypes").windll.kernel32.GetConsoleWindow())

    def test_fcntl_is_there_and_locks(self):
        import fcntl
        fd, path = tempfile.mkstemp()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            fd2 = os.open(path, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)   # held by fd: a second holder is refused
                fcntl.flock(fd, fcntl.LOCK_UN)
                fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)       # free again
                fcntl.flock(fd2, fcntl.LOCK_UN)
            finally:
                os.close(fd2)
        finally:
            os.close(fd)
            os.remove(path)

    def test_signals_and_process_groups_exist(self):
        import signal
        for name in ("SIGKILL", "SIGHUP", "SIGQUIT", "SIGTERM"):
            self.assertTrue(hasattr(signal, name), name)
        self.assertTrue(hasattr(os, "killpg") and hasattr(os, "getpgid"))

    def test_the_shell_is_powershell_and_runs(self):
        argv = gnoc_compat.shell_argv("Write-Output ('gnoc' + 'ok'); $PSVersionTable.PSVersion.Major")
        self.assertIn(os.path.basename(argv[0]).lower(), ("powershell.exe", "pwsh.exe", "powershell", "pwsh"))
        out = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("gnocok", out.stdout)

    def test_kill_tree_ends_the_children(self):
        argv = gnoc_compat.shell_argv("Start-Process -NoNewWindow ping -ArgumentList '-n','60','127.0.0.1'; Start-Sleep 60")
        p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(4)
        gnoc_compat.kill_tree(p.pid)
        p.wait(timeout=30)
        self.assertIsNotNone(p.returncode)

    def test_the_launcher_makes_a_junction(self):
        import importlib.util
        launcher = _launcher_path()
        if not os.path.isfile(launcher):
            self.skipTest("gnoc-launcher.py ships in the Windows package")
        spec = importlib.util.spec_from_file_location("gnoc_launcher_win", launcher)
        L = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(L)
        base = tempfile.mkdtemp()
        target = os.path.join(base, "target")
        os.makedirs(os.path.join(target, "inner"))
        link = os.path.join(base, "link")
        L._junction(link, target)
        self.assertTrue(os.path.isdir(os.path.join(link, "inner")))
        L._junction(link, target)   # again: a no-op, never an error

    def test_terminal_modules_import(self):
        import readline  # noqa: F401 - the stand-in (or pyreadline3)
        import termios
        import tty
        self.assertTrue(callable(tty.setcbreak))
        with self.assertRaises(termios.error):
            termios.tcgetattr(os.open(os.devnull, os.O_RDONLY))   # not a console: the error termios gives a pipe

    def test_select_waits_on_a_pipe(self):
        import select
        r, w = os.pipe()
        try:
            self.assertEqual(select.select([r], [], [], 0.1)[0], [])
            os.write(w, b"x")
            self.assertEqual(select.select([r], [], [], 1)[0], [r])
            self.assertEqual(os.read(r, 1), b"x")
        finally:
            os.close(r)
            os.close(w)

    def test_select_still_takes_sockets(self):
        import select
        import socket
        a, b = socket.socketpair()
        try:
            b.send(b"x")
            self.assertEqual(select.select([a], [], [], 1)[0], [a])
        finally:
            a.close()
            b.close()

    def test_bash_is_never_wsl(self):
        for exe in (gnoc_compat.BASH, gnoc_compat.SH):
            self.assertNotIn("system32", exe.lower())

    def test_the_agent_imports(self):
        out = subprocess.run([sys.executable, "-c", "import gnoc_agent; print('ok')"], cwd=HERE,
                             capture_output=True, text=True, timeout=300)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn("ok", out.stdout)


class Everywhere(unittest.TestCase):
    def test_the_readline_stand_in_keeps_history(self):
        rl = gnoc_compat._readline_module()
        rl.add_history("one")
        rl.add_history("two")
        self.assertEqual(rl.get_current_history_length(), 2)
        self.assertEqual(rl.get_history_item(2), "two")
        rl.remove_history_item(0)
        self.assertEqual(rl.get_history_item(1), "two")
        for name in ("parse_and_bind", "set_completer", "set_pre_input_hook", "insert_text", "redisplay"):
            getattr(rl, name)("x")   # every call gnoc makes is there and harmless
        path = os.path.join(tempfile.mkdtemp(), "hist")
        rl.write_history_file(path)
        rl.clear_history()
        rl.read_history_file(path)
        self.assertEqual(rl.get_history_item(1), "two")

    def test_the_termios_stand_in_has_what_tty_uses(self):
        m = gnoc_compat._termios_module()
        for name in ("ECHO", "ICANON", "ISIG", "VMIN", "VTIME", "TCSAFLUSH", "TCSADRAIN", "IGNBRK", "OPOST", "CS8",
                     "IEXTEN", "NOFLSH", "TOSTOP", "ECHONL"):
            self.assertTrue(hasattr(m, name), name)
        mode = [0, 0, 0, m.ECHO | m.ICANON | m.ISIG, 0, 0, [0] * m.NCCS, 0x1f7]
        new = list(mode)
        new[3] &= ~(m.ECHO | m.ICANON)   # what tty.cfmakecbreak does
        self.assertEqual(new[3], m.ISIG)
        self.assertEqual(new[7], 0x1f7)  # the saved console mode rides along, so a restore is exact

    def test_launcher_prepares_without_starting(self):
        launcher = _launcher_path()
        import importlib.util
        spec = importlib.util.spec_from_file_location("gnoc_launcher_any", launcher)
        L = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(L)
        self.assertTrue(L.venv_python("v").endswith(os.path.join("Scripts", "python.exe") if WIN
                                                     else os.path.join("bin", "python")))
        base = tempfile.mkdtemp()
        os.makedirs(os.path.join(base, "t"))
        L._junction(os.path.join(base, "l"), os.path.join(base, "t"))
        self.assertTrue(os.path.isdir(os.path.join(base, "l")))
        os.makedirs(os.path.join(base, "real"))
        L._junction(os.path.join(base, "real"), os.path.join(base, "t"))   # a real folder is never replaced
        self.assertFalse(os.path.islink(os.path.join(base, "real")))

    def test_shell_argv(self):
        argv = gnoc_compat.shell_argv("echo hi")
        if WIN:
            self.assertEqual(argv[-2:], ["-Command", gnoc_compat.PS_PREAMBLE + "echo hi"])
        else:
            self.assertEqual(argv, ["bash", "-c", "echo hi"])
            self.assertEqual(gnoc_compat.shell_argv("x", login=True), ["bash", "-lc", "x"])

    def test_pid_alive_on_this_platform(self):
        self.assertTrue(gnoc_compat.pid_alive(os.getpid()))
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        self.assertFalse(gnoc_compat.pid_alive(p.pid))
        for junk in (None, "x", 0, -5):
            self.assertFalse(gnoc_compat.pid_alive(junk))

    def test_pid_alive_without_proc_asks_the_process(self):
        # macOS has no /proc: job health read every job as finished there (a live worker was never RUNNING)
        if WIN:
            self.skipTest("Windows reads the process handle")
        from unittest import mock
        real_open = open

        def no_proc(path, *a, **k):
            if str(path).startswith("/proc/"):
                raise FileNotFoundError(path)
            return real_open(path, *a, **k)
        with mock.patch("builtins.open", no_proc), mock.patch.object(gnoc_compat.os.path, "isdir", return_value=False):
            self.assertTrue(gnoc_compat.pid_alive(os.getpid()))
            p = subprocess.Popen([sys.executable, "-c", "pass"])
            p.wait()
            self.assertFalse(gnoc_compat.pid_alive(p.pid))

    def test_install_changes_nothing_off_windows(self):
        if WIN:
            self.skipTest("Windows has its own checks")
        import fcntl
        self.assertNotEqual(getattr(fcntl, "__file__", None) or "builtin", None)
        self.assertFalse(hasattr(gnoc_compat, "_fcntl_shim_installed"))
        self.assertIs(sys.modules["fcntl"], fcntl)


class PowerShellReadsRunWithoutAsking(unittest.TestCase):
    """On Windows the agent's shell is PowerShell: its read-only commands run at once, everything else asks."""

    def test_reads_and_writes(self):
        from unittest import mock
        import gnoc_agent as G
        with mock.patch.object(os, "name", "nt"):
            for c in ("Get-ChildItem -Recurse", "Get-Content README.md | Select-String TODO", "git status",
                      "Test-Path .venv", "Get-Process python"):
                self.assertTrue(G._bash_readonly(c), c)
            for c in ("Remove-Item x", "Get-ChildItem | Remove-Item", "Get-ChildItem | ForEach-Object { Remove-Item $_ }",
                      "Sort-Object { rm x }", "git push", "Get-Content a.txt > b.txt", "Set-Content a.txt x"):
                self.assertFalse(G._bash_readonly(c), c)


class TheProjectsPythonOnWindows(unittest.TestCase):
    def test_a_windows_venv_and_never_the_store_stub(self):
        from unittest import mock
        from gnoc_core import testing as T
        tmp = tempfile.mkdtemp()
        win_py = os.path.join(tmp, ".venv", "Scripts", "python.exe")
        os.makedirs(os.path.dirname(win_py))
        open(win_py, "w").close()
        os.chmod(win_py, 0o755)
        with mock.patch.object(os, "name", "nt"):
            self.assertEqual(T.project_python(tmp), win_py)
            bare = tempfile.mkdtemp()
            stub = r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\python3.exe"
            with mock.patch("shutil.which", side_effect=lambda n, path=None: stub if n == "python3" else None):
                self.assertEqual(T.project_python(bare), sys.executable)



class LauncherJunction(unittest.TestCase):
    """gnoc-launcher.py makes the workspace junctions without handing the paths to cmd (GUI security pass)."""

    def load(self):
        import importlib.util
        path = _launcher_path()
        spec = importlib.util.spec_from_file_location("gnoc_launcher_under_test", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_winapi_makes_the_junction_and_no_shell_runs(self):
        from unittest import mock
        L = self.load()
        fake = mock.Mock()
        with mock.patch.dict(sys.modules, {"_winapi": fake}), mock.patch.object(L.subprocess, "run") as run:
            L._make_junction(r"C:\app\scripts", r"C:\Users\a&b\.gnoc\scripts")
        fake.CreateJunction.assert_called_once_with(r"C:\app\scripts", r"C:\Users\a&b\.gnoc\scripts")
        run.assert_not_called()

    def test_the_cmd_fallback_refuses_what_cmd_would_run(self):
        from unittest import mock
        L = self.load()
        with mock.patch.dict(sys.modules, {"_winapi": None}), mock.patch.object(L.subprocess, "run") as run:
            for bad in (r"C:\Users\a&calc\.gnoc\scripts", r"C:\Users\a|b\x", r"C:\Users\%TEMP%\x",
                        r"C:\Users\a^b\x", 'C:\\Users\\a"b\\x'):
                L._make_junction(r"C:\app\scripts", bad)
            run.assert_not_called()
            L._make_junction(r"C:\app\scripts", r"C:\Users\Tom Jones\.gnoc\scripts")
            run.assert_called_once()


# A real capture of `powershell -NonInteractive -Command New-Item ...` with stderr piped: the module autoload's progress
# record, then one error record. This is what reached the model as "[stderr] #< CLIXML <Objs ..." (2026-12-11).
CLIXML_SAMPLE = ('#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                 '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T>'
                 '<T>System.Object</T></TN><MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for '
                 'first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR>'
                 '</MS></Obj><S S="Error">New-Item : Cannot find drive. A drive with the name &apos;B&apos; does '
                 'not exist._x000D__x000A_</S></Objs>')


class WindowsCommandResults(unittest.TestCase):
    """gnoc code on Windows (2026-12-11): commands ran, but the model kept repeating them, because every result
    ended in a CLIXML progress blob or was a bare "exit 0". These run on every platform."""

    def test_windows_argv_carries_the_preamble(self):
        from unittest import mock
        with mock.patch.object(gnoc_compat, "IS_WINDOWS", True), \
                mock.patch.object(gnoc_compat, "powershell", return_value="powershell.exe"):
            argv = gnoc_compat.shell_argv('New-Item -ItemType Directory -Path "B:\\hunt" -Force')
        self.assertEqual(argv[:2], ["powershell.exe", "-NoLogo"])
        self.assertEqual(argv[-2], "-Command")
        self.assertTrue(argv[-1].startswith("$ProgressPreference='SilentlyContinue'; "))
        self.assertTrue(argv[-1].endswith('New-Item -ItemType Directory -Path "B:\\hunt" -Force'))
        self.assertIn("try {", argv[-1])   # setting the encoding without a console must not fail the command

    def test_clixml_progress_is_dropped_and_errors_kept(self):
        got = gnoc_compat.clean_stderr(CLIXML_SAMPLE)
        self.assertNotIn("CLIXML", got)
        self.assertNotIn("Preparing modules", got)
        self.assertEqual(got, "New-Item : Cannot find drive. A drive with the name 'B' does not exist.\r\n")

    def test_progress_only_clixml_becomes_empty(self):
        only = CLIXML_SAMPLE.split('<S S="Error">')[0] + "</Objs>"
        self.assertEqual(gnoc_compat.clean_stderr(only).strip(), "")

    def test_plain_stderr_is_untouched(self):
        for text in ("", None, "bash: foo: command not found\n", "<Objs> is not CLIXML without the marker"):
            self.assertEqual(gnoc_compat.clean_stderr(text), str(text or ""))

    def test_silent_success_note_on_windows_only(self):
        from unittest import mock
        from gnoc_tools import proc
        cmd = '$dir = New-Item -ItemType Directory -Path "C:/B/hunt" -Force'
        with mock.patch.object(gnoc_compat, "IS_WINDOWS", True):
            note = proc.output_note(cmd, "", 0)
            self.assertIn("SUCCEEDED", note)
            self.assertIn("Do not run it again", note)
            self.assertEqual(proc.output_note(cmd, "", 1), "")          # a failure gets no success note
            self.assertEqual(proc.output_note(cmd, "Directory: C:\\B", 0), "")
        with mock.patch.object(gnoc_compat, "IS_WINDOWS", False):
            self.assertEqual(proc.output_note("true", "", 0), "")        # Linux is unchanged

    def test_windows_prompt_explains_drive_letters_and_results(self):
        from gnoc_core import prompts
        note = prompts.WINDOWS_NOTE
        self.assertIn("drive letter D:", note)
        self.assertIn("NEW PowerShell", note)
        self.assertIn("never run the same command twice", " ".join(note.split()))


class WindowsPathsInTheGuards(unittest.TestCase):
    """2026-12-30, from the Windows test run: guards that compared text missed the other slash and letter case."""

    def test_a_save_waits_for_a_reader_then_lands(self):
        calls = []

        def busy(src, dst):
            calls.append(src)
            if len(calls) < 3:
                raise PermissionError(13, "in use")
        with mock.patch.object(os, "replace", busy):
            gnoc_compat._patch_replace()
            os.replace("a", "b")
        self.assertEqual(len(calls), 3)

    def test_a_lasting_refusal_is_still_raised(self):
        def never(src, dst):
            raise PermissionError(13, "denied")
        with mock.patch.object(os, "replace", never):
            gnoc_compat._patch_replace(wait_s=0.03)
            self.assertRaises(PermissionError, os.replace, "a", "b")

    def test_the_plugins_folder_is_refused_in_either_slash_and_case(self):
        import gnoc_plugins
        with mock.patch.object(gnoc_plugins, "_home", lambda: r"C:\Users\Me\gnochome"), \
                mock.patch.object(gnoc_plugins, "plugins_dir", lambda: r"C:\Users\Me\gnochome\plugins"), \
                mock.patch.object(os, "name", "nt"):
            for cmd in ("cp x.py C:/Users/Me/gnochome/plugins/", r"copy x.py c:\users\me\GNOCHOME\Plugins\x.py"):
                self.assertIn("refused", str(gnoc_plugins.model_write_refusal("bash", {"command": cmd})), cmd)
            self.assertIsNone(gnoc_plugins.model_write_refusal("bash", {"command": r"copy x.py C:\work\plugins\x.py"}))


class AskingIsNotSignalling(unittest.TestCase):
    """Signal 0 is Ctrl-C on Windows: "is it alive?" interrupted the process or called a live chat dead."""

    def setUp(self):
        for name in ("kill", "killpg"):
            if hasattr(os, name):
                self.addCleanup(setattr, os, name, getattr(os, name))
        self.sent = []
        os.kill = lambda pid, sig: self.sent.append((pid, sig))

    def test_zero_asks_and_sends_nothing(self):
        with mock.patch.object(gnoc_compat, "pid_alive", lambda pid: pid == 7):
            gnoc_compat._patch_kill()
            self.assertIsNone(os.kill(7, 0))
            self.assertRaises(ProcessLookupError, os.kill, 8, 0)
        self.assertEqual(self.sent, [])

    def test_a_real_signal_still_goes_through(self):
        import signal
        gnoc_compat._patch_kill()
        os.kill(7, signal.SIGTERM)
        self.assertEqual(self.sent, [(7, signal.SIGTERM)])

    @unittest.skipUnless(WIN, "native Windows only")
    def test_a_live_process_survives_being_asked(self):
        import gnoc_session
        import gnoc_subagents
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            for alive in (gnoc_session._alive, gnoc_subagents._alive):
                self.assertTrue(alive(p.pid))
            self.assertIsNone(p.poll())
        finally:
            p.kill()
            p.wait()
        self.assertFalse(gnoc_session._alive(p.pid))


class DrivesAndCommandFiles(unittest.TestCase):
    def test_a_hit_line_loses_its_place_and_keeps_its_text(self):
        import gnoc_code
        for hit in (r"C:\Users\me\c.ts:2:  async turn(x: string) {", "/home/me/c.ts:2:  async turn(x: string) {"):
            self.assertEqual(gnoc_code._HIT.sub("", hit), "  async turn(x: string) {")

    def test_a_bare_command_gets_its_full_path_but_never_the_current_folders(self):
        elsewhere, here = os.path.join(os.sep, "tools", "npm.cmd"), os.path.join(os.getcwd(), "npm.cmd")
        with mock.patch.object(gnoc_compat, "IS_WINDOWS", True):
            with mock.patch("shutil.which", lambda n: elsewhere):
                self.assertEqual(gnoc_compat.script_argv(["npm", "test"]), [elsewhere, "test"])
            with mock.patch("shutil.which", lambda n: here):
                self.assertEqual(gnoc_compat.script_argv(["npm", "test"]), ["npm", "test"])

    def test_the_hunting_gate_loads_on_its_own(self):
        r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import gnoc_session",
                            os.path.dirname(os.path.abspath(__file__))], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class NulIsNotAKeyboard(unittest.TestCase):
    def test_devnull(self):
        with open(os.devnull) as fh:
            self.assertFalse(gnoc_compat.is_console(fh))
        self.assertFalse(gnoc_compat.is_console(None))

    def test_a_stream_without_a_file_keeps_its_own_word(self):
        class Window:
            def isatty(self):
                return True
        self.assertTrue(gnoc_compat.is_console(Window()))


class FileUrlsWithADrive(unittest.TestCase):
    def test_every_spelling_is_one_repo(self):
        import gnoc_repo
        got = {gnoc_repo.parse_remote(u).url for u in (r"file://C:\Users\RUNNER~1\my work", "file://C:/Users/RUNNER~1/my work",
                                                       "file:///C:/Users/RUNNER~1/my work")}
        self.assertEqual(got, {"file:///C:/Users/RUNNER~1/my work"})

    def test_a_file_url_with_a_host_is_left_alone(self):
        import gnoc_repo
        self.assertEqual(gnoc_repo.parse_remote("file://srv/acme/widget").host, "srv")


if __name__ == "__main__":
    unittest.main()
