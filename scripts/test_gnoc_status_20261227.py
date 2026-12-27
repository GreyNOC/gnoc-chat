"""The status line says what the bot is doing, effort reaches every thinking model, and a turn that dies keeps its work.

Customers wrote "it's been 12 minutes and I'm not sure if my bot is stuck" (2026-12-27). Driven in a terminal:
the line said "Thinking" while the model was being loaded, while it read the prompt, and while it wrote a file (when
the token counter also stood still and the line then turned red, "stalled"). And /effort did nothing for a thinking
model saved under a name without "qwen3" in it, with one thinking budget for every level.

    python3 -m pytest -q scripts/test_gnoc_status_20261227.py
"""
import contextlib
import io
import os
import re
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_engine as E  # noqa: E402
from gnoc_core import cpumode, dispatch, llm, llmwire, modelkind, ui  # noqa: E402

_Thread = threading.Thread   # the real one: the spinner tests replace it
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class _TTY(io.StringIO):
    def isatty(self):
        return True


class _NoThread:
    def __init__(self, *a, **k):
        pass

    def start(self):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self._restore()
        self.addCleanup(self._restore)
        modelkind.forget()
        self.addCleanup(modelkind.forget)

    @staticmethod
    def _restore():
        cpumode._owner[0] = None
        cpumode._call.update(cpumode._IDLE)

    @contextlib.contextmanager
    def spinner(self, label="Thinking", kind="think", step="1/unlimited"):
        with mock.patch.object(sys, "stdout", _TTY()), mock.patch("threading.Thread", _NoThread):
            s = ui.Spinner()
            s.start(label, who="m@local", step=step, kind=kind)
            try:
                yield s
            finally:
                s.stop()

    def line(self, s, cols=160):
        return ANSI.sub("", s._compose(0, "", cols))

    def call(self, where=""):
        """A model call in flight, with the watcher's request and the CPU check answered from here."""
        with mock.patch("threading.Thread", _NoThread), mock.patch.object(cpumode, "offload", lambda *a: "gpu"):
            cpumode.call_started("local", "m", {"messages": []}, 300)
        if where:
            cpumode._phase(where)


class TheLineSaysWhatIsGoingOn(Base):
    def test_loading_waiting_reading_and_writing_are_named(self):
        with self.spinner() as s:
            self.call("load")
            self.assertIn("Loading the model", self.line(s))
            cpumode._phase("queue")
            self.assertIn("Waiting for the model", self.line(s))
            cpumode.progress({"phase": "read", "done": 2000, "cached": 1000, "total": 5000})
            cpumode._call["since"] -= 5
            got = self.line(s)
            self.assertIn("Reading the conversation 25%", got, "what is already in the cache is not work to be done")
            self.assertIn("left", got)
            cpumode.first_byte()
            self.assertIn("Thinking", self.line(s))
            cpumode.progress({"phase": "call", "name": "write_file", "chars": 1240, "n": 1, "about": "/tmp/calc.py"})
            self.assertIn("Writing /tmp/calc.py 1.2k characters so far", self.line(s))
            cpumode.progress({"phase": "call", "name": "bash", "chars": 20, "n": 1, "about": "ls"})
            self.assertIn("Writing the bash call", self.line(s))

    def test_a_long_file_or_a_long_load_is_not_called_stuck(self):
        with self.spinner() as s:
            self.call("load")
            s._thought_t = s._token_t = cpumode._call["beat"] = time.time() - 200
            self.assertNotIn("no word", self.line(s))
            cpumode.progress({"phase": "call", "name": "write_file", "chars": 9000, "n": 1})
            s._thought_t = s._token_t = time.time() - 200     # no text for minutes, but the call is still growing
            self.assertNotIn("no word", self.line(s))

    def test_real_silence_says_so_and_what_happens_next(self):
        with self.spinner() as s:
            self.call()
            cpumode.first_byte()
            cpumode.progress({"phase": "call", "name": "bash", "chars": 5, "n": 1})
            s._thought_t = s._token_t = cpumode._call["beat"] = time.time() - 130
            got = self.line(s)
            self.assertIn("no word for 2m 10s", got)
            self.assertIn("ctrl-c stops it", got)
            self.assertRegex(got, r"ends by itself in 2m (49|50)s", "gnoc ends the call itself after its 300 s")

    def test_a_running_tool_says_when_it_stops_by_itself(self):
        with self.spinner("Running bash", "tool") as s:
            s.limit = 300
            self.assertNotIn("by itself", self.line(s))
            s.t0 -= 75
            got = self.line(s)
            self.assertIn("1m 15s", got)
            self.assertIn("stops by itself at 5m 00s", got)

    def test_the_whole_turn_has_a_clock_and_unlimited_is_not_a_total(self):
        with self.spinner(step="7/unlimited") as s:
            s.turn_t0 = time.time() - 725
            got = self.line(s)
            self.assertIn("(turn 12m 05s)", got)
            self.assertIn("step 7", got)
            self.assertNotIn("unlimited", got)

    def test_a_workers_call_does_not_speak_for_the_one_on_screen(self):
        with self.spinner():
            self.call("load")
        with self.spinner() as s:
            self.call()
            t = _Thread(target=lambda: (cpumode.progress({"phase": "call", "name": "bash", "chars": 9}),
                                                 cpumode.call_ended()))
            t.start()
            t.join()
            self.assertEqual(cpumode._call["phase"], "wait")
            self.assertIn("Thinking", self.line(s))

    def test_clock(self):
        self.assertEqual([ui.clock(x) for x in (0, 59.9, 60, 725, 3725)], ["0s", "59s", "1m 00s", "12m 05s", "1h 02m"])

    def test_the_words_are_there_without_a_terminal(self):
        with mock.patch.object(sys, "stdout", io.StringIO()):
            s = ui.Spinner()
            self.assertEqual(s.status_text(), "")
            s.start("Running bash", kind="tool", step="3/unlimited")
            self.assertFalse(s.on)
            self.assertEqual(s.status_text(), "Running bash (step 3)")
            s.stop()
            self.assertEqual(s.status_text(), "")

    def test_where_the_model_is_comes_from_the_servers_list(self):
        def ps(rows):
            return mock.patch.object(cpumode.urllib.request, "urlopen",
                                     lambda *a, **k: contextlib.closing(io.BytesIO(G.json.dumps(rows).encode())))
        with ps({"models": []}):
            self.assertEqual(cpumode._where("x", "m"), "load")
        with ps({"models": [{"name": "m:latest", "active": 1}]}):
            self.assertEqual(cpumode._where("x", "m"), "wait")
        with ps({"models": [{"name": "m", "active": 2}]}):
            self.assertEqual(cpumode._where("x", "m"), "queue")
        with mock.patch.object(cpumode.urllib.request, "urlopen", side_effect=OSError):
            self.assertEqual(cpumode._where("x", "m"), "")


class EffortReachesTheModel(Base):
    def test_the_kind_is_read_from_the_model_not_its_name(self):
        rows = {"mine": {"capabilities": ["completion", "thinking"], "details": {"family": "qwen3moe"}},
                "other": {"template": "<|channel|> reasoning_effort"}, "plain": {"capabilities": ["completion"]}}
        with mock.patch.object(modelkind, "_show", lambda addr, m: rows.get(m, {})):
            self.assertEqual([modelkind.think_kind(m, "local") for m in rows], ["switch", "level", None])
            self.assertTrue(modelkind.qwen3_like("mine", "local"))
            self.assertFalse(modelkind.qwen3_like("plain", "local"))
            self.assertIs(llm._think_opt("mine", "local"), G.effort()["qwen_think"])

    def test_it_is_asked_once(self):
        n = []
        with mock.patch.object(modelkind, "_show", lambda *a: n.append(1) or {"capabilities": []}):
            for _ in range(5):
                modelkind.think_kind("mine", "local")
        self.assertEqual(len(n), 1)

    def test_every_level_has_its_own_budget_and_a_small_window_caps_it(self):
        self.addCleanup(G.EFFORT.__setitem__, 0, G.EFFORT[0])
        got = []
        with mock.patch.dict(os.environ):
            os.environ.pop("GNOC_THINK_BUDGET", None)
            for lvl in ("low", "medium", "high", "max"):
                G.EFFORT[0] = lvl
                got.append(llmwire._think_budget())
            self.assertEqual(got, [4000, 12000, 24000, 48000])
            self.assertEqual(llmwire._think_budget(8192), 8192, "never more than a quarter of the window")
            os.environ["GNOC_THINK_BUDGET"] = "9000"
            self.assertEqual(llmwire._think_budget(8192), 9000, "their own number wins")

    def test_the_engine_passes_the_budget_on_only_when_thinking(self):
        body = {"messages": [], "think": True, "think_budget": 1000, "progress": True}
        req = E.to_openai(body, {})
        self.assertEqual(req["reasoning_budget_tokens"], 1000)
        self.assertTrue(req["reasoning_budget_message"].strip())
        self.assertTrue(req["return_progress"])
        off = E.to_openai(dict(body, think=False, progress=None), {})
        self.assertFalse({"reasoning_budget_tokens", "return_progress"} & set(off))


class AToolCallThatDoesNotParse(Base):
    def test_the_text_is_kept_and_reported_not_run_empty(self):
        f = lambda a: dispatch._args({"function": {"name": "bash", "arguments": a}})  # noqa: E731
        self.assertEqual(f('{"command": "ls"}'), {"command": "ls"})
        self.assertEqual(f('"{\\"command\\": \\"ls\\"}"'), {"command": "ls"})
        self.assertEqual(f('{"command": ls -la'), {"_raw": '{"command": ls -la'})
        self.assertEqual([f(""), f("null"), f(None)], [{}, {}, {}])

    def test_the_file_a_half_written_call_is_about(self):
        self.assertEqual(E._call_about('{"path": "/a/calc.py", "content": "def'), "/a/calc.py")
        self.assertEqual(E._call_about('{"pa'), "")


class TheEngineReportsProgress(Base):
    LINES = [{"prompt_progress": {"total": 900, "cache": 100, "processed": 500, "time_ms": 1}, "choices": []},
             {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "a", "function": {
                 "name": "write_file", "arguments": '{"path": "/a/calc.py", "content": "'}}]}}]},
             {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": 'x = 1"}'}}]},
                           "finish_reason": "tool_calls"}]}]

    def rows(self, **body):
        resp = mock.MagicMock(status=200)
        resp.__iter__.return_value = [b"data: " + G.json.dumps(x).encode() for x in self.LINES] + [b"data: [DONE]"]
        r = mock.MagicMock()
        r.conn.return_value.getresponse.return_value = resp
        with mock.patch.object(E, "PROGRESS_EVERY_S", 0):
            return list(E.chat_stream(r, dict({"messages": [], "think": False}, **body), {"name": "m"}))

    def test_reading_and_writing_a_call_are_reported_when_asked_for(self):
        rows = self.rows(progress=True)
        told = [x["progress"] for x in rows if "progress" in x]
        self.assertEqual((told[0]["phase"], told[0]["done"], told[0]["cached"], told[0]["total"]), ("read", 500, 100, 900))
        self.assertEqual((told[-1]["phase"], told[-1]["name"], told[-1]["about"]), ("call", "write_file", "/a/calc.py"))
        self.assertTrue(all(not x["message"]["content"] for x in rows if "progress" in x))

    def test_a_client_that_did_not_ask_gets_what_it_always_got(self):
        plain = self.rows()
        self.assertFalse([x for x in plain if "progress" in x])
        call = next(x["message"]["tool_calls"][0] for x in plain if x["message"].get("tool_calls"))
        self.assertEqual(call["function"]["arguments"], {"path": "/a/calc.py", "content": "x = 1"})


class OutsideTheTerminal(Base):
    def test_the_window_is_told_what_is_going_on(self):
        import gnoc_gui
        said, over, words = [], threading.Event(), ["Loading the model", "Loading the model", "Running bash"]
        hub = mock.Mock()
        hub.G.SPIN.status_text.side_effect = lambda: words.pop(0) if words else (over.set() or "")
        hub.emit = lambda kind, **d: said.append((kind, d["text"]))
        with mock.patch.object(over, "wait", lambda s: over.is_set()):
            gnoc_gui.Hub._tell(hub, over)
        self.assertEqual(said, [("doing", "Loading the model"), ("doing", "Running bash")], "once per change")

    def test_a_chat_app_is_told_too(self):
        from gnoc_gateway import runner
        said, over = [], threading.Event()
        g = mock.Mock()
        g.SPIN.status_text.return_value = "Writing calc.py"
        with mock.patch.object(runner, "HEARTBEAT_S", 0.01):
            t = _Thread(target=runner._heartbeat, args=(g, mock.Mock(text="so far"), said.append, over), daemon=True)
            t.start()
            time.sleep(0.2)
            over.set()
            t.join(5)
        self.assertFalse(t.is_alive())
        self.assertRegex(said[0], r"^so far\n\[Writing calc\.py · 0s so far\]$")

    def test_setup_says_it_is_still_loading(self):
        import gnoc_setup
        said, over = [], threading.Event()
        with mock.patch.object(gnoc_setup, "FIRST_TEST_SAYS_S", 0.01):
            t = _Thread(target=gnoc_setup._still_loading, args=(mock.Mock(say=said.append), over), daemon=True)
            t.start()
            time.sleep(0.1)
            over.set()
            t.join(5)
        self.assertIn("still loading", said[0])


class ATurnThatDiesKeepsItsWork(Base):
    def test_steps_done_before_a_late_failure_stay_in_the_chat(self):
        self.addCleanup(G.INTERRUPT.clear)   # a failed turn stops every worker: later tests must not inherit that
        a = object.__new__(G.Agent)
        a.s = {"history": [{"role": "user", "content": "before"}], "sid": "s"}
        a.ctx = mock.Mock(program="")
        a.interrupted = False
        saved = []
        a.save = lambda history=None: saved.append(history if history is not None else a.s["history"])
        call = {"function": {"name": "bash", "arguments": {"command": "make"}}}

        def turn(text, deep=False):
            a._checkpoint([{"role": "system", "content": ""}] + a.s["history"] + [
                {"role": "user", "content": text}, {"role": "assistant", "content": "", "tool_calls": [call]}])
            raise RuntimeError("died while tidying up")
        a._turn = turn
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(G, "_log_error", lambda e: "t"):
            a.turn("build the thing")
        kept = a.s["history"]
        self.assertEqual([m["role"] for m in kept], ["user", "user", "assistant", "tool"],
                         "every call has a result, or the model server refuses the next turn")
        self.assertEqual(saved[-1], kept, "the save after the failure must not put the old chat back on disk")


class AnErrorIsLoggedWhateverTheComputersEncoding(unittest.TestCase):
    def test_a_traceback_with_the_chats_marks_is_written(self):
        import builtins
        import tempfile
        real = builtins.open

        def windows(file, mode="r", buffering=-1, encoding=None, *a, **k):
            return real(file, mode, buffering, encoding or (None if "b" in mode else "cp1252"), *a, **k)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(G.STATE, "agent_dir", d):
            with mock.patch.object(builtins, "open", windows):
                G._log_error(ValueError("\u23bf"))
            with open(os.path.join(d, "last-error.txt"), encoding="utf-8") as f:
                self.assertIn("ValueError: \u23bf", f.read())


if __name__ == "__main__":
    unittest.main()
