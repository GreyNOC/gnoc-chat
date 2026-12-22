"""The working indicator stays on screen for the whole of the work (2026-12-19).

The user: "the indicator for gnoc chat while its working stopped showing up". Driven in a terminal against a scripted
model, four defects:
  1. Spinner.start()/stop() do not nest. A tool that reads with a model under its own label (code_review's
     "Reviewing") called start() on dispatch's live "Running code_review" (a relabel) and then stop(), which ended
     the OUTER indicator: the rest of the tool ran with none. push()/pop() hand the outer one back.
  2. The mission's engine passes (recon, sweep, script mining, the attack and OPTIONS GETs, the draft) ran between
     model turns with no indicator at all.
  3. While an answer streams, the indicator rides on the prompt's top row and was the part cut off when the row
     was too long (a deep cwd, an 80-column window). The prompt gives way now.
  4. A line printed while the input waited (the late "still starting" notice, a sub-agent finishing) wiped both
     prompt rows: _rl_refresh cleared them and asked readline.redisplay(), which redraws only what it believes
     changed. It forces the redraw now.
And an approval asked under a running indicator was painted over by its frames: the question pauses it.

    python3 -m pytest -q scripts/test_gnoc_spinner_nesting_20261219.py
"""
import contextlib
import inspect
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
from gnoc_core import ui  # noqa: E402


class _TTY(io.StringIO):
    def isatty(self):
        return True


class _NoThread:
    """start() would launch the drawing thread; the logic under test is the state, not the frames."""

    def __init__(self, *a, **k):
        pass

    def start(self):
        pass


@contextlib.contextmanager
def _terminal():
    with mock.patch.object(sys, "stdout", _TTY()), mock.patch("threading.Thread", _NoThread):
        yield


class APhaseInsideARunningIndicatorHandsItBack(unittest.TestCase):

    def test_pop_puts_the_outer_label_and_clock_back_and_keeps_it_on(self):
        with _terminal():
            s = ui.Spinner()
            s.start("Running code_review", kind="tool")
            t0, gen = s.t0, s._gen
            tok = s.push("Reviewing", who="qwen3:8b@local", kind="think")
            self.assertTrue(s.on)
            self.assertEqual((s.label, s.kind, s.who), ("Reviewing", "think", "qwen3:8b@local"))
            s.pop(tok)
            self.assertTrue(s.on, "the inner phase ending must not end the indicator of the tool still running")
            self.assertEqual((s.label, s.kind, s.who, s.t0, s._gen), ("Running code_review", "tool", "", t0, gen))
            s.stop()
            self.assertFalse(s.on)

    def test_the_old_start_stop_pair_was_the_bug(self):
        # the shape the callers had: start() on a live indicator relabels, stop() then ends the OUTER one
        with _terminal():
            s = ui.Spinner()
            s.start("Running code_review", kind="tool")
            s.start("Reviewing")
            s.stop()
            self.assertFalse(s.on)

    def test_an_inner_stop_inside_a_phase_draws_the_outer_one_again(self):
        # a nested model turn stops and starts the indicator itself; the tool around it is still running
        with _terminal():
            s = ui.Spinner()
            s.start("Running goal", kind="tool")
            t0 = s.t0
            tok = s.push("Aiming hypotheses at the goal", kind="think")
            s.stop()
            s.start("Thinking")
            s.stop()
            s.pop(tok)
            self.assertTrue(s.on)
            self.assertEqual((s.label, s.kind, s.t0), ("Running goal", "tool", t0))
            s.stop()

    def test_a_phase_with_nothing_running_starts_and_stops_its_own(self):
        with _terminal():
            s = ui.Spinner()
            with s.phase("Sweeping 3 host(s)", kind="tool"):
                self.assertTrue(s.on)
                self.assertEqual(s.label, "Sweeping 3 host(s)")
            self.assertFalse(s.on)

    def test_without_a_terminal_nothing_changes(self):
        with mock.patch.object(sys, "stdout", io.StringIO()):
            s = ui.Spinner()
            tok = s.push("Reviewing")
            self.assertFalse(s.on)
            s.pop(tok)
            self.assertFalse(s.on)


class AQuestionPausesTheIndicator(unittest.TestCase):

    def test_paused_stops_drawing_and_restores_the_same_phase(self):
        with _terminal():
            s = ui.Spinner()
            s.start("Running http_request", kind="tool")
            t0 = s.t0
            with s.paused():
                self.assertFalse(s.on, "frames every 0.1 s at the foot of the scroll area paint over the question")
            self.assertTrue(s.on)
            self.assertEqual((s.label, s.kind, s.t0), ("Running http_request", "tool", t0))
            s.stop()

    def _drive_approve(self, approver=None, interactive=True):
        """The real _approve, with only the indicator, stdin and the desktop notification replaced."""
        from gnoc_core import approval
        seen = []
        real_bind = approval.bind

        class _Spin:
            @contextlib.contextmanager
            def paused(self):
                seen.append("paused")
                try:
                    yield
                finally:
                    seen.append("resumed")

        def bind(*names):
            got = list(real_bind(*names))
            for i, n in enumerate(names):
                if n == "SPIN":
                    got[i] = _Spin()
                elif n == "_stdin_ready":
                    got[i] = lambda timeout: True
            return tuple(got)

        def answer(*a):
            seen.append("asked")
            return "y"

        notify = type(sys)("gnoc_notify")
        notify.waiting = lambda *a, **k: None
        with _terminal(), mock.patch.object(approval, "bind", bind), mock.patch("builtins.input", answer), \
                mock.patch.dict(sys.modules, {"gnoc_notify": notify}):
            ans = approval._approve("bash", {"command": "id"}, interactive, approver)
        return ans, seen

    def test_the_terminal_approval_is_asked_under_paused(self):
        ans, seen = self._drive_approve()
        self.assertEqual(ans, "y")
        self.assertEqual(seen, ["paused", "asked", "resumed"], "the question must wait with the indicator paused")

    def test_a_remote_approver_is_not_paused(self):
        ans, seen = self._drive_approve(approver=lambda *a, **k: False, interactive=False)
        self.assertEqual(ans, "n")
        self.assertNotIn("paused", seen, "a phone or GUI approver asks nothing in this terminal")


class TheCallersUseNestablePhases(unittest.TestCase):

    def test_tools_that_label_their_own_model_reads_push_and_pop(self):
        from gnoc_tools import hunt, agents
        from gnoc_core import goals
        for mod, label in ((hunt, '"Reviewing"'), (agents, '"Planning the fan-out"'),
                           (goals, '"Aiming hypotheses at the goal"')):
            src = inspect.getsource(mod)
            self.assertIn(f"SPIN.push({label}", src, mod.__name__)
            self.assertNotIn(f"SPIN.start({label}", src, mod.__name__)

    def test_the_missions_engine_passes_run_under_the_indicator(self):
        from gnoc_core import agent
        src = inspect.getsource(agent.Agent.mission)
        for label in ('"Running recon"', 'f"Sweeping', 'f"Mining scripts', 'f"Probing', '"Building the draft"'):
            self.assertIn(f"_under({label}", src, label)
        self.assertIn("SPIN.phase(", src)


class TheStreamingIndicatorIsNeverTheCutPart(unittest.TestCase):

    def bar(self, size, prompt_top):
        bar = G.BottomBar()
        bar.on, bar.rows, bar.reading = True, 2, False
        bar.prompt_fn = lambda: prompt_top + "\nlast $ "
        bar._size = lambda: size
        bar._rl_c = [False]
        return bar

    def test_a_long_prompt_row_gives_way_to_the_indicator(self):
        status = "◉◉ Writing  3s · ↓ 74 · 4 tok/s"
        for cols, top in ((80, "┌─[gnoc]─[/tmp/a/very/deep/working/directory/for/the/prompt/row]─[ctx 0%]"),
                          (60, "┌─[gnoc]─[~/.gnoc]─[ctx 0%]"),
                          (209, "┌─[gnoc]─[~/.gnoc]─[ctx 0%]")):
            bar = self.bar((cols, 30), top)
            bar.status = status
            out = _TTY()
            with mock.patch.object(sys, "stdout", out):
                bar.paint("", park=False)
            got = out.getvalue()
            self.assertIn(status, got, f"{cols} columns: the whole indicator is on the row")
            first = got.split("\x1b[29;1H\x1b[2K", 1)[1].split("\x1b[30;1H", 1)[0]
            self.assertLessEqual(G._vis_len(first.replace("\x1b8", "")), cols - 1, f"{cols}: the row still fits")

    def test_a_short_prompt_row_is_left_whole(self):
        top = "┌─[gnoc]─[~/x]─[ctx 0%]"
        bar = self.bar((120, 30), top)
        bar.status = "◉◉ Writing  3s"
        out = _TTY()
        with mock.patch.object(sys, "stdout", out):
            bar.paint("", park=False)
        self.assertIn(top, out.getvalue())


class ALinePrintedWhileTypingRedrawsThePrompt(unittest.TestCase):

    def test_refresh_forces_the_redraw(self):
        bar = G.BottomBar()
        bar.on, bar.rows, bar.reading = True, 2, True
        bar._size = lambda: (80, 24)
        calls = []
        bar._rl_redraw = lambda: calls.append("forced")
        bar._rl_refresh()
        self.assertEqual(calls, ["forced"], "readline.redisplay() alone left both prompt rows blank")

    def test_refresh_is_still_nothing_when_not_reading_or_minimized(self):
        for reading, size in ((False, (80, 24)), (True, (10, 1))):
            bar = G.BottomBar()
            bar.on, bar.rows, bar.reading = True, 2, reading
            bar._size = lambda size=size: size
            bar._rl_redraw = lambda: self.fail("no redraw")
            bar._rl_refresh()


if __name__ == "__main__":
    unittest.main()
