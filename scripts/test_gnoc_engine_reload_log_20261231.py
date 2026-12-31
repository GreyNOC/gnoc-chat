"""A lead kept loaded stays loaded whoever else uses the engine, and engine.log says why a model was loaded again
(the user 2026-12-31, Windows: the lead reloaded in the middle of a chat and nothing on the computer could say why)."""
import contextlib
import io
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_engine as E  # noqa: E402


class FakeRunner:
    def __init__(self, name, ctx=32768, alive=True, log="", code=None):
        self.name, self.ctx, self.log, self.digest, self.embed, self.hw = name, ctx, log, "d", False, {}
        self.man = {"name": name, "digest": "d", "size": 1}
        self.active, self.used, self.expires, self.loaded_in = 0, time.time(), float("inf"), 1.0
        self.gpu_checked = time.time()
        self._alive, self.proc = alive, types.SimpleNamespace(returncode=code)

    def alive(self):
        return self._alive

    def halt(self):
        self._alive = False

    stop = halt

    def size_vram(self):
        return 0

    def gpu_short(self):
        return 0


class ReloadLog(unittest.TestCase):
    def setUp(self):
        self.pool = E.Pool()
        for p in (mock.patch.object(E, "need", lambda n: {"name": n, "digest": "d", "info": {}, "size": 3 << 30}),
                  mock.patch.object(E, "is_embedder", lambda m: False),
                  mock.patch.object(E, "free_vram_mib", lambda: 1500),
                  mock.patch.object(E, "avail_ram_bytes", lambda: 16 << 30),
                  mock.patch.object(E, "gpu", lambda: ("", 0)),
                  mock.patch.dict(os.environ),
                  mock.patch.object(E.Pool, "_load", staticmethod(
                      lambda man, want, trained, embed: FakeRunner(man["name"], want or 32768)))):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("GNOC_ENGINE_MAX_LOADED", None)

    def take(self, name, ctx=None, ka=-1, load_only=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.pool.give(self.pool.take(name, ctx, ka, load_only=load_only), ka, load_only=load_only)
        return out.getvalue()

    # ---- another program's small request leaves the kept lead where it is
    def test_a_small_request_loads_beside_the_kept_lead(self):
        self.take("lead")
        lead = self.pool.runners["lead"]
        for ka in (None, "10m", 30):
            self.take("small", None, ka)
            self.assertIs(self.pool.runners["lead"], lead)
            self.assertIn("small", self.pool.runners)
        self.assertEqual(self.take("lead"), "")          # and the next message loads nothing

    def test_one_guest_at_a_time(self):
        self.take("lead")
        self.take("small", None, "10m")
        self.assertIn("small:latest: unloading: making room for third:latest", self.take("third", None, "10m"))
        self.assertEqual(set(self.pool.runners), {"lead", "third"})

    def test_a_guest_loads_while_the_lead_is_answering(self):
        lead = self.pool.take("lead", None, -1)
        self.take("small", None, "10m")
        self.assertTrue(lead.alive())
        self.pool.give(lead, -1)

    def test_a_request_that_comes_while_the_lead_is_loading_does_not_push_it_out(self):
        began, go = threading.Event(), threading.Event()

        def load(man, want, trained, embed):
            if man["name"] == "lead":
                began.set()
                go.wait(10)
            return FakeRunner(man["name"])
        with mock.patch.object(E.Pool, "_load", staticmethod(load)), contextlib.redirect_stdout(io.StringIO()):
            ts = [threading.Thread(target=lambda: self.pool.give(self.pool.take("lead", None, -1), -1))]
            ts[0].start()
            self.assertTrue(began.wait(10))
            ts.append(threading.Thread(target=lambda: self.pool.give(self.pool.take("small", None, "10m"), "10m")))
            ts[1].start()
            time.sleep(.2)
            go.set()
            for t in ts:
                t.join(20)
        self.assertEqual(set(self.pool.runners), {"lead", "small"})

    def test_a_new_lead_takes_the_place_of_the_old_one(self):
        self.take("lead")
        self.take("newlead")
        self.assertEqual(set(self.pool.runners), {"newlead"})

    def test_a_guest_that_becomes_the_lead_sends_the_old_one_away(self):
        for ka, only in ((-1, False), (-1, True), ("10m", True)):
            self.take("lead")
            self.take("small", None, "10m")
            self.assertEqual(set(self.pool.runners), {"lead", "small"})
            self.assertIn("lead:latest: unloading: small:latest takes its place", self.take("small", None, ka, load_only=only))
            self.assertEqual(set(self.pool.runners), {"small"})
            self.take("small", None, 0)

    def test_a_guest_that_becomes_the_lead_is_loaded_once_more_for_the_gpu(self):
        with mock.patch.object(E, "gpu", lambda: ("amd", 8 << 30)):
            self.take("lead")
            self.take("small", None, "10m")
            beside = self.pool.runners["small"]          # FakeRunner has nothing on the GPU
            self.assertIn("it is the lead now, and gets the GPU", self.take("small"))
            self.assertIsNot(self.pool.runners["small"], beside)
            self.assertEqual(self.take("small"), "")     # once, not before every message

    def test_the_move_to_the_gpu_waits_for_the_old_lead_s_answer(self):
        with mock.patch.object(E, "gpu", lambda: ("amd", 8 << 30)), contextlib.redirect_stdout(io.StringIO()):
            lead = self.pool.take("lead", None, -1)
            self.take("small", None, "10m")
            self.assertNotIn("gets the GPU", self.take("small"))     # the GPU is still the old one's
            self.pool.give(lead, -1)
            self.assertIn("gets the GPU", self.take("small"))
            self.assertEqual(self.take("small"), "")

    def test_a_guest_already_on_the_gpu_is_not_loaded_again(self):
        with mock.patch.object(E, "gpu", lambda: ("amd", 24 << 30)):
            self.take("lead")
            self.take("small", None, "10m")
            beside = self.pool.runners["small"]
            with mock.patch.object(FakeRunner, "size_vram", lambda s: 5 << 30):
                self.take("small")
            self.assertIs(self.pool.runners["small"], beside)

    def test_the_old_lead_finishes_its_answer_first(self):
        lead = self.pool.take("lead", None, -1)
        self.take("small", None, "10m")
        self.take("small")
        self.assertTrue(lead.alive())
        with contextlib.redirect_stdout(io.StringIO()):
            self.pool.give(lead, -1)
        self.assertEqual(set(self.pool.runners), {"small"})

    def test_the_lead_s_own_messages_leave_a_guest_alone(self):
        self.take("lead")
        self.take("small", None, "10m")
        self.assertEqual(self.take("lead"), "")
        self.assertEqual(set(self.pool.runners), {"lead", "small"})

    def test_a_warmed_up_model_takes_the_place_too(self):
        self.take("lead")
        self.take("newlead", None, "10m", load_only=True)     # GNOC_KEEP_ALIVE=10m and another lead picked
        self.assertEqual(set(self.pool.runners), {"newlead"})

    def test_a_model_that_is_not_kept_for_good_is_unloaded_as_before(self):
        self.take("lead", None, "10m")
        self.take("small", None, "10m")
        self.assertEqual(set(self.pool.runners), {"small"})

    def test_a_set_max_loaded_is_kept_to_exactly(self):
        self.take("lead")
        os.environ["GNOC_ENGINE_MAX_LOADED"] = "1"
        self.take("small", None, "10m")
        self.assertEqual(set(self.pool.runners), {"small"})

    def test_a_model_there_is_no_room_for_beside_it_takes_its_place(self):
        self.take("lead")
        with mock.patch.object(E, "avail_ram_bytes", lambda: 1), mock.patch.object(E, "free_vram_mib", lambda: 0):
            self.take("small", None, "10m")
        self.assertEqual(set(self.pool.runners), {"small"})

    def test_a_guest_that_fails_to_load_is_tried_again_in_the_lead_s_place(self):
        self.take("lead")
        tries = []

        def load(man, want, trained, embed):
            tries.append(set(self.pool.runners))
            if len(tries) == 1:
                raise E.EngineError("out of memory", 500)
            return FakeRunner(man["name"])
        with mock.patch.object(E.Pool, "_load", staticmethod(load)):
            got = self.take("small", None, "10m")
        self.assertEqual(tries, [{"lead"}, set()])
        self.assertIn("did not load beside", got)

    def test_a_broken_guest_does_not_cost_the_lead(self):
        self.take("lead")

        def load(man, want, trained, embed):
            raise E.EngineError("its files are missing", 410)
        with mock.patch.object(E.Pool, "_load", staticmethod(load)), self.assertRaises(E.EngineError):
            self.take("small", None, "10m")
        self.assertEqual(set(self.pool.runners), {"lead"})

    # ---- nor does it put a time on it
    def test_an_ordinary_request_does_not_shorten_a_kept_lead(self):
        self.take("lead")
        for ka in (None, 1, "10m"):
            self.take("lead", None, ka)
            self.assertEqual(self.pool.runners["lead"].expires, float("inf"))

    def test_load_only_and_zero_still_free_it(self):
        self.take("lead")
        self.take("lead", None, "10m", load_only=True)
        self.assertLess(self.pool.runners["lead"].expires, time.time() + 601)
        self.take("lead")
        self.take("lead", None, 0)
        self.assertNotIn("lead", self.pool.runners)

    def test_only_a_load_that_says_how_long_takes_the_lead_s_place(self):
        h = E.Handler.__new__(E.Handler)
        h._send = lambda *a, **kw: None
        with mock.patch.object(E, "POOL", self.pool), mock.patch.object(E, "read_ahead", lambda r, ask: None), \
                mock.patch.object(E, "keep_resident", lambda n, b: None), contextlib.redirect_stdout(io.StringIO()):
            h._load_only("lead", {"keep_alive": -1}, "response")
            h._load_only("small", {}, "response")
            self.assertEqual(set(self.pool.runners), {"lead", "small"})
            h._load_only("lead", {}, "response")
            self.assertEqual(self.pool.runners["lead"].expires, float("inf"))
            h._load_only("newlead", {"keep_alive": "10m"}, "response")
            self.assertEqual(set(self.pool.runners), {"newlead"})

    # ---- the log
    def test_a_second_model_is_named_as_the_reason(self):
        self.take("lead")
        got = self.take("other")
        self.assertIn("lead:latest: unloading: making room for other:latest", got)
        self.assertIn("other:latest: loaded in", got)

    def test_a_llama_server_that_died_leaves_its_exit_code_and_its_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "lead.log")
            with open(log, "w") as f:
                f.write("the last words")
            self.pool.runners["lead"] = FakeRunner("lead", alive=False, log=log, code=0xC0000409)
            got = self.take("lead")
            self.assertIn("ended by itself (exit code 0xC0000409)", got)
            self.assertNotIn("unloading", got)
            with open(log + ".died") as f:
                self.assertEqual(f.read(), "the last words")

    def test_a_bigger_window_is_named_as_the_reason(self):
        self.take("lead", 32768)
        self.assertIn("a request asks for a window of 65536, it has 32768", self.take("lead", 65536))

    def test_a_follow_up_the_loaded_model_serves_says_and_loads_nothing(self):
        self.take("lead", 32768)
        self.assertEqual(self.take("lead"), "")
        self.assertEqual(self.take("lead", 32768), "")

    def test_a_log_that_cannot_be_written_never_fails_the_request(self):
        self.take("lead")
        with mock.patch("builtins.print", side_effect=OSError("closed")):
            self.pool.give(self.pool.take("other", None, -1), -1)
        self.assertIn("other", self.pool.runners)

    def test_ps_says_kept_only_for_a_model_kept_for_good(self):
        self.take("lead")
        with mock.patch.object(E, "POOL", self.pool), \
                mock.patch.object(E, "_details", lambda m: {}), mock.patch.object(FakeRunner, "text_only", lambda s: False, create=True), \
                mock.patch.object(FakeRunner, "on_cpu", lambda s: False, create=True):
            self.assertIs(E.ps()["models"][0]["kept"], True)
            self.pool.runners["lead"].expires = time.time() + 60
            self.assertIs(E.ps()["models"][0]["kept"], False)


if __name__ == "__main__":
    unittest.main()
