"""the user 2026-12-29: "hello" took 26 s after an update. The lead is loaded by the engine itself, its GPU split is
remembered, the greeting is read ahead, and a greeting shows from its first word."""
import json
import os
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent  # noqa: E402,F401 - binds the names gnoc_core reads
import gnoc_engine as E  # noqa: E402
import test_gnoc_engine as T  # noqa: E402
import test_gnoc_warm_20261228 as W  # noqa: E402
from gnoc_core import cpumode, llm, llmwire, warm  # noqa: E402

LOG = """0.1 I common_params_fit_impl: set ngl_per_device[0].(n_layer, n_part, overflow_type)=(41, 24, UP), id_dense_start=0
0.2 I common_params_fit_impl: set ngl_per_device[0].(n_layer, n_part, overflow_type)=(41, 3, ATTN), id_dense_start=0
0.3 I common_params_fit_impl:   - Vulkan0 (AMD Radeon): 41 layers (3 overflowing),   7105 MiB used,    330 MiB free
0.4 I load_tensors: offloaded 42/42 layers to GPU
0.5 I load_tensors:      Vulkan0 model buffer size =  6084.89 MiB
0.6 I load_tensors:   CPU_Mapped model buffer size = 10986.57 MiB
"""
CMD = ["/x/llama-server", "-m", "/m.gguf", "--port", "1", "-c", "32768", "--fit-target", "320", "-np", "1"]


class TheSplit(unittest.TestCase):
    def test_the_last_choice_becomes_the_arguments_llama_cpp_would_have_used(self):
        rest = r"\.ffn_(up|down|gate_up|gate)_(ch|)exps=CPU"
        self.assertEqual(E.fit_from_log(LOG), [
            "-ngl", "42", "-ot", r"blk\.38\.ffn_(up|gate|gate_up|down).*=CPU,blk\.39" + rest + r",blk\.40" + rest])

    def test_any_other_shape_is_left_to_llama_cpp(self):
        for bad in ("", LOG.replace("ATTN", "SOMETHING"), LOG.replace("(3 overflowing)", "(4 overflowing)"),
                    LOG.replace("id_dense_start=0", "id_dense_start=7"), LOG.replace("offloaded", "x"),
                    LOG + "set ngl_per_device[1].n_layer=3\n"):
            self.assertIsNone(E.fit_from_log(bad), bad[:80])


class Remembered(T.Store):
    def setUp(self):
        super().setUp()
        self.free = 7400
        for p in (mock.patch.object(E, "HOME", self.tmp), mock.patch.object(E, "server_supports", return_value=True),
                  mock.patch.object(E, "free_vram_mib", side_effect=lambda: self.free),
                  mock.patch.object(E, "gpu", return_value=("amd", 8 << 30)),
                  mock.patch.dict(os.environ, {"GNOC_ENGINE_ARGS": "", "GNOC_ENGINE_FIT_MEMORY": "1"})):
            p.start()
            self.addCleanup(p.stop)

    def runner(self, **man):
        return E.Runner(dict({"name": "m", "model": "x"}, **man), 32768)

    def learn(self, log=LOG, cmd=CMD):
        r = self.runner()
        got = r._known_fit(list(cmd))
        with mock.patch.object(r, "_log_head", return_value=log):
            r._learn_load()
        return r, got

    def test_the_second_load_skips_the_search(self):
        self.assertEqual(self.learn()[1], CMD)
        got = self.runner()._known_fit(CMD[:4] + ["2"] + CMD[5:])      # another port is the same load
        self.assertEqual(got[:9], ["/x/llama-server", "-m", "/m.gguf", "--port", "2", "-c", "32768", "-np", "1"])
        self.assertEqual(got[9:], E.fit_from_log(LOG) + ["--fit", "off"])

    def test_not_with_less_or_much_more_memory_another_command_or_switched_off(self):
        self.learn()
        for free in (7400 - 97, 7400 + 601, None):
            self.free = free
            self.assertEqual(self.runner()._known_fit(list(CMD)), CMD, free)
        self.free = 7400
        self.assertEqual(self.runner()._known_fit(CMD + ["-b", "512"]), CMD + ["-b", "512"])
        self.assertEqual(self.runner(params={"num_gpu": 9})._known_fit(list(CMD)), CMD)
        for env in ({"GNOC_ENGINE_FIT_MEMORY": "0"}, {"GNOC_ENGINE_ARGS": "-ngl 5"}):
            with mock.patch.dict(os.environ, env):
                self.assertEqual(self.runner()._known_fit(list(CMD)), CMD, env)

    def test_a_split_that_lands_differently_is_dropped(self):
        self.learn()
        self.learn(LOG.replace("6084.89", "3000.00"))
        self.assertEqual(self.runner()._known_fit(list(CMD)), CMD)

    def test_a_damaged_file_loads_as_before(self):
        self.learn()
        with open(E._loads_file()) as f:
            key = next(iter(json.load(f)["fit"]))
        for text in ("{", "[]", '{"fit": 3}', json.dumps({"fit": {key: [{"free": 7400}]}}),
                     json.dumps({"fit": {key: "x"}})):
            with open(E._loads_file(), "w") as f:
                f.write(text)
            self.assertEqual(self.runner()._known_fit(list(CMD)), CMD, text)

    def test_a_kept_split_that_fails_to_load_is_worked_out_again(self):
        self.learn()
        tried = []

        def start(r):
            r._known_fit(list(CMD))
            tried.append(bool(r.fit_used))
            if r.fit_used:
                raise E.EngineError("out of memory", 500)
            return r
        with mock.patch.object(E.Runner, "start", start), mock.patch.object(E.Runner, "failure", return_value=(0, 0)):
            E.Pool._start(self.runner)
        self.assertEqual(tried, [True, False])
        self.assertEqual(self.runner()._known_fit(list(CMD)), CMD)


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class Resident(W.OpenAndClose):
    locals().update({k: None for k in dir(W.OpenAndClose) if k.startswith("test_")})   # its cases run in its own file

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(E, "HOME", self.tmp), mock.patch.object(llm, "role_spec", return_value="base@local")):
            p.start()
            self.addCleanup(p.stop)
        for k in ("GNOC_KEEP_ALIVE", "GNOC_CLOSE_LINGER"):
            del os.environ[k]                     # the defaults; the parent's patch puts them back

    def restart(self):
        E.POOL.unload("base")
        self.assertTrue(self.until(lambda: not self.loaded()))
        return E.load_resident()

    def test_it_stays_after_the_last_chat_and_a_restarted_engine_loads_it_again(self):
        warm.opened().join(20)
        self.assertEqual(warm.closed(), 0)
        self.assertEqual(E.POOL.ps()[0].expires, float("inf"))
        window = E.POOL.ps()[0].ctx
        before = len(self.sent())
        self.assertEqual(self.restart(), "base")
        self.assertEqual((E.POOL.ps()[0].ctx, E.POOL.ps()[0].expires, E.POOL.ps()[0].active), (window, float("inf"), 0))
        self.assertGreater(len(self.sent()), before)      # and the greeting was read again
        if os.name != "nt":
            self.assertEqual(os.stat(E._resident_file()).st_mode & 0o077, 0)

    def test_bot_off_and_a_time_limit_end_it(self):
        warm.opened().join(20)
        self.assertIn("freeing base", warm.bot_cmd("off"))
        self.assertIsNone(E._resident())
        self.assertEqual(E.load_resident(), "")
        warm.opened().join(20)
        self.assertTrue(E._resident())
        self.assertTrue(llm.set_keep_alive("base", 60))
        self.assertIsNone(E._resident())

    def test_his_own_settings_win(self):
        for env in ({"GNOC_KEEP_ALIVE": "10m"}, {"GNOC_CLOSE_LINGER": "0"}):
            with mock.patch.dict(os.environ, env):
                self.assertFalse(llm.stays_loaded("local", "base"), env)
        self.assertFalse(llm.stays_loaded("desktop", "base"))
        self.assertFalse(llm.stays_loaded("local", "other"))
        self.assertTrue(llm.stays_loaded("local", "base:latest"))
        warm.opened().join(20)
        with mock.patch.dict(os.environ, {"GNOC_PRELOAD": "0"}):
            self.assertEqual(self.restart(), "")

    def test_a_model_that_is_gone_does_not_stop_the_engine(self):
        E.keep_resident("no-such-model", {"keep_alive": -1})
        self.assertEqual(E.load_resident(), "")

    def test_the_greeting_is_read_ahead_but_never_beside_another_request(self):
        warm.opened().join(20)
        ask = self.sent()[-1]["body"]
        self.assertEqual((ask["messages"][-1]["content"], ask["max_tokens"]), ("hello", E.READ_AHEAD_TOKENS))
        self.assertIn("greeted you", ask["messages"][0]["content"])
        r, n = E.POOL.ps()[0], len(self.sent())
        for active, body in ((2, {"messages": [{"role": "user", "content": "x"}]}), (1, None), (1, {"messages": "x"})):
            r.active = active
            E.read_ahead(r, body)
        r.active = 0
        self.assertEqual(len(self.sent()), n)


class Shown(unittest.TestCase):
    def test_an_answer_shows_from_its_first_word(self):
        for text in ("Hello! How", "Hi there", "I'm GNOC", "Hey", "Good", "I'm", "42", "\U0001f44b Hello", "Good morning"):
            self.assertEqual(llmwire.PreambleGate().feed(text), text)

    def test_a_word_that_may_open_reasoning_still_waits(self):
        for text in ("The user", "Okay, so", "Hmmm, the", "Let me think", "I need", "H", "Hm", "Th", "Go", "According to",
                     "We should", "Reviewing the", "Key points"):
            self.assertEqual(llmwire.PreambleGate().feed(text), "", text)

    def test_the_load_says_its_stage_and_what_is_left(self):
        row = {"stage": "reading its weights", "seconds": 6, "expect": 10}
        self.assertRegex(cpumode._load_text(row), r"^reading its weights, 60%, about .*4.* left$")
        self.assertRegex(cpumode._load_text(dict(row, expect=0)), r"^reading its weights, .* so far$")
        self.assertRegex(cpumode._load_text(dict(row, seconds=90)), r" so far$")
        for bad in (None, {}, dict(row, expect="x")):
            self.assertEqual(cpumode._load_text(bad), "")

    def test_the_engine_reports_the_stage_from_the_log(self):
        r = E.Runner({"name": "m", "model": "x"}, 4096)
        r.began, r.expect = time.time() - 3, 8.0
        with mock.patch.object(r, "_log_head", return_value=LOG):
            self.assertEqual(r.load_progress()["stage"], "starting")     # the log is still the last load's
        r.proc = mock.Mock()
        for log, stage in (("", "starting"), (LOG[:200], "fitting it to the graphics card"), (LOG, "reading its weights"),
                           (LOG + "warming up the model", "warming up")):
            with mock.patch.object(r, "_log_head", return_value=log):
                got = r.load_progress()
            self.assertEqual((got["stage"], got["expect"], round(got["seconds"])), (stage, 8.0, 3))


del W, T        # their own cases are collected from their own files
if __name__ == "__main__":
    unittest.main()
