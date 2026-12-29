"""the user 2026-12-28: the lead is loaded when gnoc opens and freed when it closes, on every way out."""
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent  # noqa: E402,F401 - binds the names gnoc_core reads
import gnoc_engine as E  # noqa: E402
import gnoc_session  # noqa: E402
import llm_endpoints  # noqa: E402
import test_gnoc_engine as T  # noqa: E402
from gnoc_core import llm, warm  # noqa: E402


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class OpenAndClose(T.ApiCase):
    def setUp(self):
        super().setUp()
        self.ws = tempfile.mkdtemp(prefix="gnoc-warm-")
        for p in (mock.patch.object(warm, "_open_dir", return_value=os.path.join(self.ws, "open")),
                  mock.patch.dict(llm_endpoints.HOSTS, {"local": self.at}),
                  mock.patch.object(llm, "resolve", side_effect=lambda *a, **k: ("base", "local")),
                  mock.patch.object(llm, "_other_chats_open", return_value=False),
                  mock.patch.dict(os.environ, {"GNOC_KEEP_ALIVE": "30m", "GNOC_PRELOAD": "1",
                                               "GNOC_CLOSE_LINGER": "0"})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(warm._OPEN.__setitem__, 0, False)

    def loaded(self):
        return [r.name for r in E.POOL.ps()]

    def until(self, ok, secs=10):
        end = time.time() + secs
        while not ok() and time.time() < end:
            time.sleep(.05)
        return ok()

    def test_opening_loads_it_and_the_first_message_uses_that_load(self):
        warm.opened().join(20)
        first = E.POOL.ps()
        self.assertEqual(len(first), 1)
        code, _ = self.chat(options={"num_ctx": gnoc_agent.ctx_for("local", "base")})
        self.assertEqual(code, 200)
        self.assertIs(E.POOL.ps()[0], first[0])   # the same runner: not loaded a second time
        self.assertEqual(warm.closed(), 1)
        self.assertTrue(self.until(lambda: not self.loaded()))
        self.assertEqual(warm.closed(), 0)

    def test_a_chat_opened_again_soon_finds_the_model_loaded(self):
        with mock.patch.dict(os.environ):
            del os.environ["GNOC_CLOSE_LINGER"]   # the default
            warm.opened().join(20)
            first = E.POOL.ps()[0]
            self.assertEqual(warm.closed(), 1)
            self.assertIs(E.POOL.ps()[0], first)
            self.assertTrue(500 < first.expires - time.time() <= 600)   # and it does go, by itself
            warm.opened().join(20)
            self.assertIs(E.POOL.ps()[0], first)

    def test_bot_off_frees_it_now_and_bot_on_loads_it_again(self):
        from gnoc_core.commands import handle_slash
        said, agent = [], mock.Mock(_slash_capturing=True)

        def run(line):
            with mock.patch.object(gnoc_agent, "say", side_effect=said.append):
                handle_slash(agent, line, ())
            return said[-1]
        with mock.patch.dict(os.environ, {"GNOC_CLOSE_LINGER": "10m"}):
            warm.opened().join(20)
            self.assertIn("freeing base:", run("/bot off"))
            self.assertTrue(self.until(lambda: not self.loaded()))
            self.assertIn("no model is loaded", run("/bot off"))
            self.assertIn("loading the model", run("/bot on"))
            self.assertTrue(self.until(self.loaded))
            warm.closed()
            self.assertTrue(self.loaded())            # lingering...
            self.assertIn("freeing base:", run("/bot off"))   # ...and a later `gnoc chat "/bot off"` ends that
            self.assertTrue(self.until(lambda: not self.loaded()))
            self.assertIn("when a chat opens", run("/bot on"))

    def test_the_model_goes_when_the_linger_is_over(self):
        with mock.patch.dict(os.environ, {"GNOC_CLOSE_LINGER": "1s"}):
            warm.opened().join(20)
            warm.closed()
            time.sleep(1.2)
            E.POOL.reap()
            self.assertTrue(self.until(lambda: not self.loaded()))

    def test_closed_while_loading_is_dropped_even_with_a_linger(self):
        with mock.patch.dict(os.environ, {"GNOC_CLOSE_LINGER": "10m"}):
            self.test_closed_while_it_is_still_loading_does_not_leave_it_loaded()

    def _slow(self):
        gate, inside, real = threading.Event(), threading.Event(), E.Pool._load

        def load(*a):
            inside.set()
            gate.wait(20)
            return real(*a)
        p = mock.patch.object(E.Pool, "_load", staticmethod(load))
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(gate.set)
        return gate, inside

    def test_closed_while_it_is_still_loading_does_not_leave_it_loaded(self):
        gate, inside = self._slow()
        t = warm.opened()
        self.assertTrue(inside.wait(10))
        warm.closed()
        gate.set()
        t.join(20)
        self.assertTrue(self.until(lambda: not self.loaded() and not E.POOL.loading))

    def test_reopened_while_it_is_still_loading_keeps_it(self):
        gate, inside = self._slow()
        t = warm.opened()
        self.assertTrue(inside.wait(10))
        warm.closed()
        t2 = warm.opened()
        time.sleep(.5)
        gate.set()
        t.join(20)
        t2.join(20)
        time.sleep(.3)
        self.assertEqual(len(self.loaded()), 1)

    def test_another_open_window_keeps_the_model_and_a_crashed_one_does_not(self):
        warm.opened().join(20)
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        mark = os.path.join(warm._open_dir(), str(other.pid))
        open(mark, "w").close()
        self.assertEqual(warm.closed(), 0)
        self.assertEqual(len(self.loaded()), 1)
        other.kill()
        other.wait()
        warm.opened().join(20)
        self.assertEqual(warm.closed(), 1)
        self.assertFalse(os.path.exists(mark))

    def test_a_model_another_window_uses_is_not_pushed_out(self):
        self.chat(model="other")
        with mock.patch.object(warm, "others_open", return_value=True):
            warm.opened().join(20)
        self.assertTrue(self.loaded() and "other" in self.loaded()[0])

    def test_no_model_set_up_a_cloud_lead_and_the_switch_load_nothing(self):
        self.assertIsNone(warm.opened(ready=False))
        with mock.patch.dict(os.environ, {"GNOC_PRELOAD": "0"}):
            self.assertIsNone(warm.load_lead())
        with mock.patch.object(llm, "resolve", return_value=("x", "deepseek")):
            warm.load_lead().join(5)
        self.assertEqual(self.loaded(), [])


class EveryWayOut(unittest.TestCase):
    def test_the_session_teardown_frees_the_model(self):
        ran = []
        with tempfile.TemporaryDirectory() as d, mock.patch.object(gnoc_session, "_MINE", [os.path.join(d, "x")]), \
                mock.patch.object(gnoc_session, "_CLOSING", [False]), \
                mock.patch.object(gnoc_session, "ON_CLOSE", [lambda: 1 / 0, lambda: ran.append(1)]):
            gnoc_session.close_session()
        self.assertEqual(ran, [1])

    def test_the_window_loads_it_and_frees_it(self):
        import gnoc_gui
        hub = gnoc_gui.Hub()
        hub.G = object()
        with mock.patch.object(hub, "setup_status", return_value={"ready": True}), \
                mock.patch.object(warm, "opened") as o, mock.patch.object(warm, "closed") as c:
            hub.open_model()
            o.assert_called_once_with(ready=True)
            hub.close_model()
            c.assert_called_once_with()
            hub.open_model()   # a slow start that finishes after the window is gone loads nothing
            o.assert_called_once()


if __name__ == "__main__":
    unittest.main()
