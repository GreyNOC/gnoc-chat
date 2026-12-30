#!/usr/bin/env python3
"""Regression pins for the 2026-11-30 production-hardening pass.

Every case is written against the FIXED behaviour: it fails on the code as it was before the
fix and passes after. Nothing leaves a temp directory; no test calls a model or the network.

    python3 -m pytest -q scripts/test_gnoc_production_hardening_20261130.py
"""
import errno
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
from gnoc_core import compact as C, llmwire as LW, util as U  # noqa: E402
from gnoc_tools import fs  # noqa: E402


class WriteNeverEmptiesTheFile(unittest.TestCase):
    """A full disk, quota or I/O error must leave the old file exactly as it was."""

    def setUp(self):
        # resolved: the code under test returns resolved paths, and macOS's temp folder is a link
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="gnoc-write-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))
        self.target = os.path.join(self.tmp, "important.py")
        self.text = "print('the only copy')\r\n"
        with open(self.target, "w", newline="") as f:
            f.write(self.text)
        os.chmod(self.target, 0o750)

    def _no_temp_file(self):
        return not [n for n in os.listdir(self.tmp) if ".gnoc-tmp-" in n or n.endswith(".tmp")]

    def test_disk_full_at_temp_open_does_not_truncate_the_original(self):
        real_open = os.open

        def full_disk(path, flags, mode=0o777):
            if str(path).startswith(self.tmp + os.sep) and str(path) != self.target:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, flags, mode)

        with mock.patch.object(fs._os, "open", side_effect=full_disk):
            with self.assertRaises(OSError):
                fs._write_exact(self.target, "print('new')\n")
        with open(self.target, newline="") as f:
            self.assertEqual(f.read(), self.text)          # not 0 bytes, not half-written
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o750)
        self.assertTrue(self._no_temp_file())

    def test_a_read_only_directory_still_uses_the_in_place_fallback(self):
        real_open = os.open

        def read_only_dir(path, flags, mode=0o777):
            if str(path).startswith(self.tmp + os.sep) and str(path) != self.target:
                raise OSError(errno.EACCES, "Permission denied")
            return real_open(path, flags, mode)

        with mock.patch.object(fs._os, "open", side_effect=read_only_dir):
            fs._write_exact(self.target, "print('new')\n")
        with open(self.target, newline="") as f:
            self.assertEqual(f.read(), "print('new')\n")

    def test_a_failed_write_after_the_temp_opens_keeps_the_original(self):
        class FailingText:
            def __init__(self, fd):
                self.fd = fd

            def __enter__(self):
                return self

            def __exit__(self, *a):
                os.close(self.fd)

            def write(self, _s):
                raise OSError(errno.ENOSPC, "No space left on device")

        with mock.patch.object(fs._os, "fdopen", side_effect=lambda fd, *a, **k: FailingText(fd)):
            with self.assertRaises(OSError):
                fs._write_exact(self.target, "print('new')\n")
        with open(self.target, newline="") as f:
            self.assertEqual(f.read(), self.text)
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o750)
        self.assertTrue(self._no_temp_file())

    def test_a_successful_write_keeps_the_mode_and_the_exact_bytes(self):
        fs._write_exact(self.target, "print('new')\r\n")
        with open(self.target, newline="") as f:
            self.assertEqual(f.read(), "print('new')\r\n")
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o750)
        self.assertTrue(self._no_temp_file())

    def test_a_symlink_survives_and_writes_through_to_its_target(self):
        real = os.path.join(self.tmp, "real.py")
        link = os.path.join(self.tmp, "link.py")
        with open(real, "w") as f:
            f.write("old")
        os.symlink(real, link)
        fs._write_exact(link, "new")
        self.assertTrue(os.path.islink(link))
        with open(real) as f:
            self.assertEqual(f.read(), "new")

    def test_notebook_edit_uses_the_same_atomic_write(self):
        """notebook_edit was the one file tool still open(p, "w")-ing the user's file."""
        nb_path = os.path.join(self.tmp, "work.ipynb")
        nb = {"cells": [{"cell_type": "code", "metadata": {}, "source": ["print(1)"],
                         "outputs": [], "execution_count": None}],
              "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
        with open(nb_path, "w") as f:
            json.dump(nb, f)
        os.chmod(nb_path, 0o640)
        before = open(nb_path, "rb").read()
        real_open = os.open

        def full_disk(path, flags, mode=0o777):
            if str(path).startswith(self.tmp + os.sep) and str(path) != nb_path:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, flags, mode)

        ctx = type("Ctx", (), {"s": {}})()
        guards = [mock.patch.object(G, "_inside_ws", lambda p: p),
                  mock.patch.object(G, "_checkpoint", lambda *a, **k: None),
                  mock.patch.object(G, "_write_refusal", lambda p: None),
                  mock.patch.object(G, "_secret_write_refusal", lambda t: None),
                  mock.patch.object(G, "_rel", lambda p: p),
                  mock.patch.object(fs, "_stale", lambda ctx, p: None),
                  mock.patch.object(fs, "_mark_seen", lambda ctx, p: None)]
        for g in guards:
            g.start()
            self.addCleanup(g.stop)
        with mock.patch.object(fs._os, "open", side_effect=full_disk):
            with self.assertRaises(OSError):
                fs._edit_notebook(ctx, nb_path, 0, "print(2)")
        self.assertEqual(open(nb_path, "rb").read(), before)
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(nb_path).st_mode), 0o640)


class AtomicJsonIsPrivateAndCrashSafe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-json-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))

    def test_new_state_files_are_owner_only(self):
        p = os.path.join(self.tmp, "session.json")
        U._atomic_json(p, {"history": [{"content": "a secret may be quoted here"}]})
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_an_existing_owner_mode_is_kept_and_group_bits_are_dropped(self):
        p = os.path.join(self.tmp, "tight.json")
        with open(p, "w") as f:
            f.write("{}")
        os.chmod(p, 0o444)
        U._atomic_json(p, {"keep": True})
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o400)   # read-only stays read-only
        os.chmod(p, 0o644)
        U._atomic_json(p, {"keep": True})
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)   # group/other never survive

    def test_a_failed_json_write_keeps_the_old_file(self):
        p = os.path.join(self.tmp, "state.json")
        U._atomic_json(p, {"keep": "me"})

        class FailingText:
            def __init__(self, fd):
                self.fd = fd

            def __enter__(self):
                return self

            def __exit__(self, *a):
                os.close(self.fd)

            def write(self, _s):
                raise OSError(errno.ENOSPC, "No space left on device")

        with mock.patch.object(U.os, "fdopen", side_effect=lambda fd, *a, **k: FailingText(fd)):
            with self.assertRaises(OSError):
                U._atomic_json(p, {"keep": "lost"})
        with open(p) as f:
            self.assertEqual(json.load(f), {"keep": "me"})

    def test_read_n_honours_zero_and_a_real_limit(self):
        p = os.path.join(self.tmp, "n.txt")
        with open(p, "w") as f:
            f.write("abcdef")
        self.assertEqual(U._read_n(p, 0), "")
        self.assertEqual(U._read_n(p, 3), "abc")
        self.assertEqual(U._read_n(p), "abcdef")


class CompactionKeepsToolCallPairs(unittest.TestCase):
    @staticmethod
    def _calls(i, k):
        return [{"id": f"c{i}_{j}", "function": {"name": "read_file", "arguments": {"path": f"f{j}.py"}}}
                for j in range(k)]

    @staticmethod
    def _orphans(history):
        bad, i = [], 0
        while i < len(history):
            m = history[i]
            if m.get("role") == "assistant" and m.get("tool_calls"):
                j, got = i + 1, 0
                while j < len(history) and history[j].get("role") == "tool":
                    got += 1
                    j += 1
                if got != len(m["tool_calls"]):
                    bad.append(f"assistant@{i}: {len(m['tool_calls'])} calls, {got} results")
                i = j
                continue
            if m.get("role") == "tool":
                bad.append(f"orphan tool@{i}")
            i += 1
        return bad

    def test_keep_from_inside_a_tool_block_does_not_orphan_results(self):
        h = [{"role": "system", "content": "S" * 300},
             {"role": "user", "content": "u" * 400},
             {"role": "assistant", "content": "", "tool_calls": self._calls(0, 2)},
             {"role": "tool", "tool_name": "read_file", "content": "r" * 4000},
             {"role": "tool", "tool_name": "read_file", "content": "r" * 4000},
             {"role": "assistant", "content": "a" * 200}]
        h2 = json.loads(json.dumps(h))
        C._compact(h2, 100, keep_from=3)
        self.assertEqual(self._orphans(h2), [])

    def test_an_interrupted_four_call_turn_stays_paired(self):
        h = [{"role": "system", "content": "S" * 300},
             {"role": "user", "content": "u" * 400},
             {"role": "assistant", "content": "", "tool_calls": self._calls(0, 4)}] + [
             {"role": "tool", "tool_name": "read_file", "content": "r" * 4000} for _ in range(4)]
        h2 = json.loads(json.dumps(h))
        C._compact(h2, 100)
        self.assertEqual(self._orphans(h2), [])


class OpenAIMessagesSurviveBadHistory(unittest.TestCase):
    def test_no_entry_can_make_the_request_builder_raise(self):
        out = LW._to_openai([None, "a string", 5,
                             {"role": "assistant", "tool_calls": [None, {"function": None}]},
                             {"role": "tool", "content": "orphaned result"},
                             {"role": "assistant", "tool_calls": [{"id": "c1", "function": {
                                 "name": "read_file", "arguments": {"path": "a"}}}]},
                             {"role": "tool", "content": "body"}])
        self.assertEqual(out[0], {"role": "assistant", "content": ""})
        self.assertEqual(out[1], {"role": "user", "content": "[tool result] orphaned result"})
        self.assertEqual(out[2]["tool_calls"][0]["id"], "c1")
        self.assertEqual(out[3], {"role": "tool", "content": "body", "tool_call_id": "c1"})

    def test_a_roleless_message_is_a_plain_user_turn(self):
        self.assertEqual(LW._to_openai([{"content": "x"}]), [{"role": "user", "content": "x"}])


class SessionsWithANumericTimestampStillList(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-sessions-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))
        patcher = mock.patch.object(G, "SESSIONS_DIR", self.tmp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_one_bad_row_cannot_take_out_sessions_or_resume(self):
        with open(os.path.join(self.tmp, "old.json"), "w") as f:
            json.dump({"updated": 12345, "history": [], "title": "old"}, f)
        with open(os.path.join(self.tmp, "new.json"), "w") as f:
            json.dump({"updated": "2026-11-30T00:00:00", "history": [{"role": "user", "content": "hi"}]}, f)
        rows = G.list_sessions()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(isinstance(r["updated"], str) for r in rows))
        for r in rows:   # the /sessions renderer slices this
            self.assertEqual(len(r["updated"][:16]), min(16, len(r["updated"])))


class MCPNamesStayDistinct(unittest.TestCase):
    def test_sanitized_and_truncated_names_do_not_collide(self):
        from gnoc_tools import mcp as M
        a = M._mcp_name("server", "x" * 80)
        b = M._mcp_name("server", "x" * 79 + "y")
        self.assertLessEqual(len(a), 64)
        self.assertLessEqual(len(b), 64)
        self.assertNotEqual(a, b)
        # two different tools that sanitize to the same string stay distinct too
        self.assertNotEqual(M._mcp_name("s", "a.b"), M._mcp_name("s", "a_b"))

    def test_a_plain_name_is_unchanged(self):
        from gnoc_tools import mcp as M
        self.assertEqual(M._mcp_name("s", "echo"), "mcp__s__echo")


class FitToolsSkipsMalformedSchemas(unittest.TestCase):
    def _good(self, name):
        return {"type": "function", "function": {"name": name, "description": name,
                                                 "parameters": {"type": "object", "properties": {}}}}

    def test_a_schema_with_no_name_cannot_crash_the_turn(self):
        tools = [self._good("read_file"), None, {}, {"function": None},
                 {"function": {"name": None}}, {"function": {"description": "no name"}},
                 self._good("bash")]
        kept, dropped = G.fit_tools(tools, 1, "read the file")
        names = {t["function"]["name"] for t in kept}
        self.assertIn("read_file", names)
        self.assertIn("bash", names)
        self.assertNotIn(None, names)
        self.assertEqual(dropped, [])

    def test_a_loose_budget_does_not_pass_junk_through(self):
        kept, _ = G.fit_tools([self._good("read_file"), None, {"function": None}], 10 ** 6)
        self.assertEqual([t["function"]["name"] for t in kept], ["read_file"])


class ParallelDeadlinesArePerSlot(unittest.TestCase):
    def setUp(self):
        G.INTERRUPT.clear()
        self.addCleanup(G.INTERRUPT.clear)

    def test_a_short_deadline_frees_its_worker_for_the_queue(self):
        release = threading.Event()
        started = {}
        t0 = time.monotonic()

        def slow():
            time.sleep(0.6)
            return "slow"

        def hung():
            release.wait(10)
            return "hung"

        def queued():
            started["at"] = time.monotonic() - t0
            return "queued"

        try:
            got = G._parallel([slow, hung, queued], max_workers=2, timeouts=[5, 0.1, 5])
        finally:
            release.set()
        self.assertEqual(got[0], "slow")
        self.assertIsInstance(got[1], TimeoutError)
        self.assertEqual(got[2], "queued")
        # Before the fix the hung slot was only noticed after slot 0 finished (~0.6 s), so the queued
        # call could not start until then.
        self.assertLess(started["at"], 0.4)

    def test_a_hung_slot_is_abandoned_and_its_queue_moves(self):
        release = threading.Event()
        t0 = time.monotonic()
        try:
            got = G._parallel([lambda: release.wait(30), lambda: "next"], max_workers=1, timeouts=[0.15, 5])
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 3)
        self.assertIsInstance(got[0], TimeoutError)
        self.assertEqual(got[1], "next")


if __name__ == "__main__":
    unittest.main(verbosity=2)
