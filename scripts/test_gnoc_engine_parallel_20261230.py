#!/usr/bin/env python3
"""Parallel slots: one loaded model answers several agents at once (2026-12-30).

The harness runs several agents together (delegate / swarm: 3 by default, up to 8). llama-server was
started with one slot (-np 1), so their requests queued one after another. With -np N on a unified KV
cache (-kvu) the slots share the model's window and decode together: measured on an 8 GB RX 7700S,
4 concurrent requests on an 8B went from 25 to 51 tokens/s in all (a single request unchanged), and
on a 35B from 18 to 25. Unified KV is what keeps the window (plain -np N gives each slot ctx/N), so
slots are only used on a build that knows -kvu.

Nothing here calls a model: the command lines, the choice logic and the /api/ps row are checked.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_engine as E  # noqa: E402


class ParallelChoice(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="gnoc-parallel-")
        p1 = mock.patch.object(E, "HOME", self.home)
        p2 = mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": ""})
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    def save(self, slots):
        with open(os.path.join(self.home, "parallel.json"), "w") as f:
            json.dump({"slots": slots}, f)

    def test_values(self):
        self.assertEqual([E.parse_parallel(v) for v in ("auto", "4", "0", "off", "single", "99", "lots", "")],
                         ["auto", 4, 1, 1, 1, E.MAX_PARALLEL, None, "auto"])

    def test_auto_is_four_slots_by_default(self):
        self.assertEqual(E.parallel_choice(), E.DEFAULT_PARALLEL)
        self.assertEqual(E.DEFAULT_PARALLEL, 4)

    def test_the_saved_setting_wins_over_the_default_and_the_environment_over_that(self):
        self.save(2)
        self.assertEqual(E.parallel_choice(), 2)
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": "6"}):
            self.assertEqual(E.parallel_choice(), 6)
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": "off"}):
            self.assertEqual(E.parallel_choice(), 1)
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": "auto"}):   # auto: not the env's number
            self.assertEqual(E.parallel_choice(), 2, "auto falls through to the saved setting")

    def test_a_damaged_file_or_typo_is_the_default(self):
        with open(os.path.join(self.home, "parallel.json"), "w") as f:
            f.write("{not json")
        self.assertEqual(E.parallel_choice(), E.DEFAULT_PARALLEL)

    def test_the_command_has_slots_and_unified_kv(self):
        r = E.Runner({"name": "m", "model": "sha256-x", "info": {}}, 4096)
        orig = E.server_supports
        E.server_supports = lambda exe, flag: True
        try:
            cmd = r._command("/x/llama-server")
            self.assertEqual(cmd[cmd.index("-np") + 1], "4")
            self.assertIn("-kvu", cmd)
            self.assertEqual(r.parallel, 4)
        finally:
            E.server_supports = orig

    def test_an_embedding_runner_stays_on_one_slot(self):
        r = E.Runner({"name": "m", "model": "sha256-x", "info": {}}, 4096, embed=True)
        orig = E.server_supports
        E.server_supports = lambda exe, flag: True
        try:
            cmd = r._command("/x/llama-server")
            self.assertEqual(cmd[cmd.index("-np") + 1], "1")
            self.assertNotIn("-kvu", cmd)
        finally:
            E.server_supports = orig

    def test_a_build_without_unified_kv_stays_on_one_slot(self):
        # plain -np N splits the window between slots: on such a build one slot keeps the whole window
        r = E.Runner({"name": "m", "model": "sha256-x", "info": {}}, 4096)
        orig = E.server_supports
        E.server_supports = lambda exe, flag: flag != "--kv-unified"
        try:
            cmd = r._command("/x/llama-server")
            self.assertEqual(cmd[cmd.index("-np") + 1], "1")
            self.assertNotIn("-kvu", cmd)
        finally:
            E.server_supports = orig

    def test_env_override_reaches_the_command(self):
        r = E.Runner({"name": "m", "model": "sha256-x", "info": {}}, 4096)
        orig = E.server_supports
        E.server_supports = lambda exe, flag: True
        try:
            with mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": "2"}):
                cmd = r._command("/x/llama-server")
            self.assertEqual(cmd[cmd.index("-np") + 1], "2")
            self.assertIn("-kvu", cmd)
            with mock.patch.dict(os.environ, {"GNOC_ENGINE_PARALLEL": "off"}):
                cmd = r._command("/x/llama-server")
            self.assertEqual(cmd[cmd.index("-np") + 1], "1")
            self.assertNotIn("-kvu", cmd)
        finally:
            E.server_supports = orig

    def test_the_cli_shows_and_saves_the_setting(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(E.main(["parallel"]), 0)
            self.assertEqual(E.main(["parallel", "3"]), 0)
        self.assertIn("parallel", buf.getvalue())
        self.assertEqual(E.parallel_settings().get("slots"), 3)
        self.assertEqual(E.parallel_choice(), 3)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(E.main(["parallel", "lots"]), 2)
        self.assertEqual(E.parallel_choice(), 3, "a bad value changes nothing")


class PsReportsSlots(unittest.TestCase):
    def test_ps_row_carries_the_slot_count(self):
        import types
        row = types.SimpleNamespace(
            name="m", man={"name": "m", "digest": "d", "size": 1}, ctx=4096, expires=0.0, active=0,
            parallel=4, on_cpu=lambda: False, gpu_short=lambda: 0, text_only=lambda: False,
            size_vram=lambda: 0, auto=False)
        with mock.patch.object(E, "POOL", mock.Mock(ps=lambda: [row], loading=set())), \
                mock.patch.object(E, "QUANT_JOBS", {}), mock.patch.object(E, "_QUANT_QUEUE", {}), \
                mock.patch.object(E, "LOADING_NOW", {}), \
                mock.patch.object(E, "shown", lambda n: n), \
                mock.patch.object(E, "_details", lambda m: {}):
            got = E.ps()["models"][0]
        self.assertEqual(got["parallel"], 4)


if __name__ == "__main__":
    unittest.main()
