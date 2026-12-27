"""Engine 1.7.0: the start-up arguments measured against a stock llama-server on an 8 GB card (2026-12-27).

Qwen3 8B: a 33,792 window, stock 13,056, writing at the same speed. Qwen3 30B-A3B: prompts read at 585-620 tokens/s with
a 32,768 window, stock 345 with 4,096."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_engine as E  # noqa: E402

GIB = 1 << 30
Q3 = {"general.architecture": "q", "q.block_count": 36, "q.attention.head_count": 32, "q.attention.head_count_kv": 8,
      "q.embedding_length": 4096, "q.attention.key_length": 128, "q.attention.value_length": 128}   # 147 KB a token, f16


class Args(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(E, "server_supports", return_value=True),
                  mock.patch.object(E, "soft_gpu_marked", return_value=False),
                  mock.patch.object(E, "build_info", return_value={"variant": "ubuntu-vulkan-x64"}),
                  mock.patch.object(E.sys, "platform", "linux"),
                  mock.patch.object(E, "KV_MODE", "auto"), mock.patch.object(E, "FIT_MARGIN", 1024),
                  mock.patch.object(E, "FIT_MARGIN_SET", False),
                  mock.patch.dict(os.environ, {"GNOC_ENGINE_ARGS": ""})):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("GNOC_ENGINE_BATCH", None)

    def cmd(self, size_gib, free_mib=7429, auto=True, ctx=32768, wide=False, trained=131072, **md):
        man = {"name": "m", "model": "blobs/x", "size": int(size_gib * GIB), "info": {"context_length": trained}}
        with mock.patch.object(E, "free_vram_mib", return_value=free_mib), \
                mock.patch.object(E, "gpu", return_value=("amd", 8 * GIB)), \
                mock.patch.object(E, "gguf_meta", return_value=dict(Q3, **md)):
            r = E.Runner(man, ctx, auto=auto)
            r.wide_margin = wide
            c = r._command("/x/llama-server")
        return {a: c[i + 1] for i, a in enumerate(c[:-1]) if a.startswith("-")}

    def test_a_model_that_would_spill_gets_the_tight_margin_and_the_small_cache(self):
        c = self.cmd(4.7)
        self.assertEqual((c["--fit-target"], c["-ctk"], c["-ctv"], c["-b"]), ("320", "q8_0", "q8_0", "512"))
        self.assertNotIn("-ub", c, "a dense model keeps the small batch it reads fastest with")

    def test_a_model_with_room_keeps_the_full_margin(self):
        self.assertEqual(self.cmd(2.0)["--fit-target"], "1024")

    def test_full_precision_is_kept_from_64k_tokens_up(self):
        self.assertEqual(self.cmd(2.0, free_mib=16000).get("-ctk"), None)     # 64k of f16 is 9 GiB: it fits
        self.assertEqual(self.cmd(2.0, free_mib=9500)["-ctk"], "q8_0")        # f16 would stop near 44k
        self.assertEqual(self.cmd(2.0, free_mib=9500, trained=32768).get("-ctk"), None, "the model stops at 32k")

    def test_a_fixed_window_is_judged_by_its_own_size(self):
        self.assertEqual(self.cmd(2.0, free_mib=9500, auto=False, ctx=16384).get("-ctk"), None)
        c = self.cmd(4.7, auto=False)
        self.assertEqual((c["-c"], c["--fit-target"]), ("32768", "320"))

    def test_experts_in_ram_get_big_batches(self):
        c = self.cmd(11, **{"q.expert_count": 128})
        self.assertEqual((c["-b"], c["-ub"]), ("2048", "2048"))
        self.assertNotIn("-ub", self.cmd(2.0, free_mib=16000, **{"q.expert_count": 128}), "all of it on the GPU")
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_BATCH": "256"}):
            self.assertEqual(self.cmd(11, **{"q.expert_count": 128})["-b"], "256")

    def test_the_margin_he_set_wins_and_an_unmeasured_gpu_gets_more(self):
        with mock.patch.object(E, "FIT_MARGIN_SET", True), mock.patch.object(E, "FIT_MARGIN", 700):
            self.assertEqual(self.cmd(4.7)["--fit-target"], "700")
        with mock.patch.object(E, "build_info", return_value={"variant": "win-cuda-13.5-x64"}):
            self.assertEqual(self.cmd(4.7)["--fit-target"], "512")

    def test_an_unknown_gpu_is_not_guessed_at(self):
        c = self.cmd(4.7, free_mib=0)
        self.assertEqual((c["--fit-target"], c.get("-ctk")), ("1024", None))


class OutOfMemory(unittest.TestCase):
    def _start(self, reason, margins):
        tried = []

        class R:
            name, man, wide_margin = "m", {"model": "x"}, False

            def start(self):
                self.margin = 1024 if self.wide_margin else 320
                tried.append(self.margin)
                if self.margin in margins:
                    raise E.EngineError(reason)
                return self

            def failure(self):
                return False, False

            def failure_text(self):
                return reason

            def _log_end(self):
                return ""
        with mock.patch("builtins.print"):
            try:
                return E.Pool._start(R), tried
            except E.EngineError as e:
                return e, tried

    def test_it_loads_again_with_the_full_margin(self):
        got, tried = self._start("ggml_vulkan: ErrorOutOfDeviceMemory", (320,))
        self.assertEqual((got.margin, tried), (1024, [320, 1024]))

    def test_it_is_tried_once_more_only(self):
        got, tried = self._start("CUDA error: out of memory", (320, 1024))
        self.assertIsInstance(got, E.EngineError)
        self.assertEqual(tried, [320, 1024])

    def test_another_failure_is_not_a_memory_failure(self):
        _got, tried = self._start("tokenizer missing", (320,))
        self.assertEqual(tried, [320])


class DiskCache(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)
        for p in (mock.patch.object(E, "HOME", self.home), mock.patch.object(E.os, "name", "posix"),
                  mock.patch.object(E, "server_supports", return_value=True), mock.patch.dict(os.environ)):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("GNOC_ENGINE_DISK_CACHE", None)

    def free(self, gib):
        return mock.patch.object(E.shutil, "disk_usage", return_value=mock.Mock(free=gib * GIB))

    def test_the_size_follows_the_free_disk_and_his_setting(self):
        for gib, want in ((500, 8192), (40, 4096), (5, 0)):
            with self.free(gib):
                self.assertEqual(E.disk_cache_mib(), want, gib)
        for v, want in (("0", 0), ("off", 0), ("3000", 3000)):
            os.environ["GNOC_ENGINE_DISK_CACHE"] = v
            self.assertEqual(E.disk_cache_mib(), want, v)

    def test_a_build_without_the_flag_and_windows_get_nothing(self):
        with self.free(500):
            self.assertEqual(E.disk_cache_args("x"), ["--cache-disk", os.path.join(self.home, "prompt-cache"),
                                                      "--cache-disk-max-size", "8192"])
            with mock.patch.object(E, "server_supports", return_value=False):
                self.assertEqual(E.disk_cache_args("x"), [])
            with mock.patch.object(E.os, "name", "nt"):
                self.assertEqual(E.disk_cache_args("x"), [])

    def _file(self, name, days):
        p = os.path.join(E.disk_cache_dir(), name)
        with open(p, "w") as f:
            f.write("chat")
        os.utime(p, (time.time() - days * 86400,) * 2)

    def test_it_is_private_and_old_chats_go(self):
        E.tidy_disk_cache(True)
        if sys.platform != "win32":
            self.assertEqual(os.stat(E.disk_cache_dir()).st_mode & 0o777, 0o700)
        self._file("old.cache", 8)
        self._file("new.cache", 1)
        E.tidy_disk_cache(True)
        self.assertEqual(os.listdir(E.disk_cache_dir()), ["new.cache"])

    def test_turning_it_off_deletes_what_was_kept(self):
        E.tidy_disk_cache(False)
        self.assertFalse(os.path.exists(E.disk_cache_dir()), "off never creates the folder")
        E.tidy_disk_cache(True)
        self._file("new.cache", 1)
        E.tidy_disk_cache(False)
        self.assertEqual(os.listdir(E.disk_cache_dir()), [])

    def test_a_runner_for_vectors_keeps_nothing(self):
        man = {"name": "m", "model": "blobs/x", "size": GIB}
        with self.free(500), mock.patch.object(E, "free_vram_mib", return_value=7000):
            self.assertIn("--cache-disk", E.Runner(man, 4096)._command("x"))
            self.assertNotIn("--cache-disk", E.Runner(man, 4096, embed=True)._command("x"))

    def test_a_runner_is_told_to_exit_once(self):
        r = E.Runner({"name": "m", "model": "blobs/x"}, 4096)
        r.disk_cache, r.log = True, os.path.join(self.home, "m.log")
        r.proc = mock.Mock()
        r.proc.poll.return_value = None
        r.halt()
        r.stop()     # what unloading does: a second SIGTERM made llama-server drop the conversation it was writing
        self.assertEqual(r.proc.terminate.call_count, 1)
        r.proc.wait.assert_called_once_with(60)
        old, r.proc = r.proc, mock.Mock()
        r.proc.poll.return_value = None
        r.halt()
        self.assertEqual((old.terminate.call_count, r.proc.terminate.call_count), (1, 1), "a restarted one is told too")


if __name__ == "__main__":
    unittest.main()
