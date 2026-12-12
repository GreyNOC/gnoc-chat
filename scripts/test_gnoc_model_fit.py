"""A model too big for the computer, and the false "partly on the CPU" note (2026-12-12). The user picked a 114 GB BF16
lead on a computer with 31 GB of GPU memory and RAM: every message failed in 0.2 s with the refusal meant for a full
computer, and the chat never moved on. Then a 4B on a 16 GB card, every layer on the GPU, was called "partly on the
CPU". Every test builds its own store in a temp dir; no test reaches the network."""
import contextlib
import io
import json
import os
import sys
import time
import unittest
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_engine as E  # noqa: E402
from test_gnoc_engine import Store, gguf_bytes  # noqa: E402

GIB = 1 << 30
# the user's Windows computer, as the refusal reported it: a 16 GB card and 17 GB of RAM
THEIRS = (14 * GIB, 17 * GIB)


class TooBig(unittest.TestCase):
    def test_more_than_gpu_and_ram_together_is_too_big_with_the_sizes(self):
        why = E.too_big("qwen4-35b-a3b-oc:latest", int(105.9 * GIB), THEIRS)
        self.assertIn("qwen4-35b-a3b-oc:latest is too big for this computer", why)
        self.assertIn("105.9 GB", why)
        self.assertIn("14.0 GB of GPU memory and 17.0 GB of RAM", why)

    def test_what_fits_in_all_is_not_too_big_even_when_it_needs_ram(self):
        self.assertEqual(E.too_big("m", 20 * GIB, THEIRS), "")       # partly offloaded: may load once memory frees
        self.assertEqual(E.too_big("m", 3 * GIB, THEIRS), "")

    def test_the_headroom_counts(self):
        self.assertEqual(E.too_big("m", 30 * GIB, THEIRS), "")
        self.assertIn(E.TOO_BIG_MARK, E.too_big("m", 30 * GIB + 1, THEIRS))   # 30 GB + 1 GB headroom > 31 GB

    def test_unknown_memory_and_overcommit_are_never_a_refusal(self):
        self.assertEqual(E.too_big("m", 500 * GIB, (0, 0)), "")
        self.assertEqual(E.too_big("m", 500 * GIB, (8 * GIB, 0)), "", "unknown RAM")
        self.assertEqual(E.too_big("m", 0, THEIRS), "", "unknown size")
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_ALLOW_OVERCOMMIT": "1"}):
            self.assertEqual(E.too_big("m", 500 * GIB, THEIRS), "")

    def test_the_totals_are_read_once(self):
        with mock.patch.object(E, "_MEMORY", []), mock.patch.object(E, "gpu", return_value=("nvidia", 16 * GIB)) as g, \
                mock.patch.object(E, "ram_bytes", return_value=32 * GIB) as r:
            self.assertEqual(E.memory_totals(), (16 * GIB, 32 * GIB))
            self.assertEqual(E.memory_totals(), (16 * GIB, 32 * GIB))
        self.assertEqual((g.call_count, r.call_count), (1, 1))

    def test_the_fit_word_comes_from_the_real_card(self):
        self.assertEqual(E.gpu_fit(int(3.2e9), 16 * GIB), "fits GPU")
        self.assertEqual(E.gpu_fit(int(14.1e9), 16 * GIB), "fits GPU")   # the picker's 8 GB guess said "too big"
        self.assertEqual(E.gpu_fit(int(20e9), 16 * GIB), "partly offloaded")
        self.assertEqual(E.gpu_fit(int(3e9), 0), "", "unknown card: no word")


class TheEngine(Store):
    def setUp(self):
        super().setUp()
        src = os.path.join(self.tmp, "src", "My.Q4_K_M.gguf")
        os.makedirs(os.path.dirname(src))
        with open(src, "wb") as f:
            f.write(gguf_bytes(pad=5000))
        self.man = E.pull(src, name="mine")

    def test_a_load_says_too_big_before_the_free_memory_check(self):
        big = dict(self.man, size=int(105.9 * GIB))
        with mock.patch.object(E, "memory_totals", return_value=THEIRS), \
                mock.patch.object(E, "memory_refusal") as mem, mock.patch.object(E.Runner, "start") as start:
            with self.assertRaises(E.EngineError) as cm:
                E.Pool._load(big, 0, 0, False)
        self.assertEqual(cm.exception.status, 507)
        self.assertIn("mine:latest is too big for this computer", str(cm.exception))
        mem.assert_not_called()
        start.assert_not_called()

    def test_a_model_that_fits_in_all_still_gets_the_free_memory_check(self):
        with mock.patch.object(E, "memory_totals", return_value=THEIRS), \
                mock.patch.object(E, "memory_refusal", return_value="needs about 9 GB, close programs") as mem, \
                mock.patch.object(E, "free_vram_mib", return_value=1000), mock.patch.object(E.Runner, "start"):
            with self.assertRaises(E.EngineError) as cm:
                E.Pool._load(dict(self.man, size=9 * GIB), 0, 0, False)
        mem.assert_called_once()
        self.assertNotIn(E.TOO_BIG_MARK, str(cm.exception))

    def test_the_listing_marks_too_big_and_says_the_fit(self):
        with mock.patch.object(E, "memory_totals", return_value=THEIRS):
            row = E.tags()["models"][0]
            self.assertEqual(row["details"].get("gpu_fit"), "fits GPU")
            self.assertNotIn("too_big", row["details"])
            man = E.need("mine")
            man["size"] = int(105.9 * GIB)
            with mock.patch.object(E, "models", return_value=[man]), mock.patch.object(E, "health", return_value=""):
                row = E.tags()["models"][0]
        self.assertIn(E.TOO_BIG_MARK, row["details"]["too_big"])
        self.assertNotIn("gpu_fit", row["details"])


def _ps(rows):
    """A stand-in for urlopen(.../api/ps) answering these rows."""
    @contextlib.contextmanager
    def opener(url, timeout=None):
        yield io.BytesIO(json.dumps({"models": rows}).encode())
    return opener


class TheChat(unittest.TestCase):
    def setUp(self):
        import gnoc_agent as G
        from gnoc_core import llm as L
        from gnoc_core.state import STATE
        self.G, self.L, self.STATE = G, L, STATE
        self.out = []
        self.saved = (dict(STATE.broken_model), dict(STATE.broken_at), dict(L.TOO_BIG_ROWS), dict(L.FIT_ROWS))
        STATE.broken_model.clear()
        STATE.broken_at.clear()
        L.TOO_BIG_ROWS.clear()

    def tearDown(self):
        bm, ba, tb, fr = self.saved
        for live, was in ((self.STATE.broken_model, bm), (self.STATE.broken_at, ba), (self.L.TOO_BIG_ROWS, tb),
                          (self.L.FIT_ROWS, fr)):
            live.clear()
            live.update(was)

    REFUSAL = ('qwen4-35b-a3b-oc:latest@local: HTTP 507 {"error": "qwen4-35b-a3b-oc:latest is too big for this '
               'computer: it needs about 105.9 GB, and this computer has 14.2 GB of GPU memory and 17.3 GB of RAM"}')

    def test_too_big_is_a_permanent_failure_and_a_memory_squeeze_is_not(self):
        self.assertTrue(self.G._PERMANENT_FAIL.search(self.REFUSAL))
        self.assertFalse(self.G._PERMANENT_FAIL.search(
            "m: HTTP 507 m needs about 9.0 GB, and this computer has 2.0 GB free on the GPU and 3.0 GB of free RAM"))

    def mark(self, why, age):
        key = "qwen4-35b-a3b-oc:latest@local"
        self.STATE.broken_model[key] = why
        self.STATE.broken_at[key] = time.time() - age

    def test_a_too_big_mark_does_not_expire_and_others_still_do(self):
        self.mark(self.REFUSAL, self.G.BROKEN_TTL + 60)
        self.assertTrue(self.G.is_broken("qwen4-35b-a3b-oc:latest", "local"))
        self.mark("llama-server process has terminated", self.G.BROKEN_TTL + 60)
        self.assertFalse(self.G.is_broken("qwen4-35b-a3b-oc:latest", "local"))

    def test_the_next_turn_answers_from_the_worker_and_says_why(self):
        self.mark(self.REFUSAL, 0)
        roles = {"lead": "qwen4-35b-a3b-oc:latest", "worker": "small:latest"}
        self.G._ROUTE_SEEN.pop("lead", None)
        with mock.patch.object(self.G, "role_spec", lambda r: roles[r]), \
                mock.patch.object(self.G, "say", lambda t: self.out.append(str(t))), \
                mock.patch.dict(os.environ, {"GNOC_NO_SPLIT": "1"}):
            got = self.G.resolve("lead")
        self.assertEqual(got, ("small:latest", "local"))
        said = " ".join(" ".join(self.out).split())    # the line wraps at the terminal's width
        self.assertIn("too big for this computer's memory (/model picks a smaller one)", said)

    def role_set(self, name, big=""):
        set_role = mock.Mock(return_value="")
        if big:
            self.L.TOO_BIG_ROWS[("local", name)] = big
        with mock.patch.object(self.G, "model_rows", return_value=[("local", name, 1)]), \
                mock.patch.object(self.G, "set_role", set_role), \
                mock.patch.object(self.G, "say", lambda t: self.out.append(str(t))):
            ok = self.G._role_set("lead", name)
        return ok, set_role

    def test_a_model_too_big_for_the_computer_is_not_made_a_role(self):
        ok, set_role = self.role_set("qwen4-35b-a3b-oc:latest", big="qwen4-35b-a3b-oc:latest is too big for this "
                                     "computer: it needs about 105.9 GB")
        self.assertFalse(ok)
        set_role.assert_not_called()
        self.assertIn("lead unchanged", "\n".join(self.out))
        self.assertIn("105.9 GB", "\n".join(self.out))

    def test_a_model_that_now_fits_is_set_and_its_old_too_big_mark_dropped(self):
        self.mark(self.REFUSAL, 0)
        self.STATE.broken_model["other@local"] = "llama-server process has terminated"
        ok, set_role = self.role_set("qwen4-35b-a3b-oc:latest")
        self.assertTrue(ok)
        set_role.assert_called_once()
        self.assertNotIn("qwen4-35b-a3b-oc:latest@local", self.STATE.broken_model)
        self.assertIn("other@local", self.STATE.broken_model, "only a too-big mark is dropped")

    def test_the_listing_fills_the_pickers_tables(self):
        rows = [{"name": "huge:latest", "size": 114 * 10 ** 9, "details": {"too_big": "huge:latest is too big"}},
                {"name": "small:latest", "size": 3 * 10 ** 9, "details": {"gpu_fit": "fits GPU"}},
                {"name": "plain:latest", "size": 3 * 10 ** 9}]       # an Ollama: no engine words

        @contextlib.contextmanager
        def opener(url, timeout=None):
            yield io.BytesIO(json.dumps({"models": rows}).encode())
        with mock.patch("urllib.request.urlopen", opener), \
                mock.patch.dict(self.G.llm_endpoints.HOSTS, {"local": "127.0.0.1:1", "desktop": ""}), \
                mock.patch.object(self.G.llm_endpoints, "allow_stock", return_value=True):
            got = self.G.model_rows()
        self.assertEqual(len(got), 3)
        self.assertEqual(self.L.TOO_BIG_ROWS, {("local", "huge:latest"): "huge:latest is too big"})
        self.assertEqual(self.L.FIT_ROWS.get(("local", "small:latest")), "fits GPU")
        self.assertNotIn(("local", "plain:latest"), self.L.FIT_ROWS)

    def gpu_note(self, row):
        with mock.patch("urllib.request.urlopen", _ps([row])), \
                mock.patch.object(self.G, "role_spec", lambda r: "m:latest"):
            return self.L.lead_gpu_note("m:latest")

    def test_every_layer_on_the_gpu_is_not_called_partly_on_the_cpu(self):
        # a Qwen3.5 4B with all layers on a 16 GB card: the embedding table in RAM puts size_vram at 84%
        row = {"name": "m:latest", "size": 3_200_000_000, "size_vram": 2_700_000_000, "runner": "llamacpp"}
        self.assertEqual(self.gpu_note(row), "")

    def test_the_engines_own_note_still_reaches_the_chat(self):
        row = {"name": "m:latest", "size": 3_200_000_000, "size_vram": 0, "runner": "llamacpp",
               "gpu_note": "partly or wholly on the CPU (slow): the GPU was full when it loaded"}
        self.assertIn("the GPU was full", self.gpu_note(row))

    def test_an_ollama_row_keeps_the_share_check(self):
        row = {"name": "m:latest", "size": 8_000_000_000, "size_vram": 3_000_000_000}
        with mock.patch("gnoc_core.cpumode.gpu_here", return_value=True):
            self.assertIn("partly on the CPU", self.gpu_note(row))


if __name__ == "__main__":
    unittest.main()
