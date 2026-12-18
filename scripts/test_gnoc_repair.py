"""A model whose files were deleted or damaged (the user, 2026-12-12: "i accidently deleted the models from the folders,
now the gnoc chat is inop"): gnoc's engine names what is wrong, refuses to load it in words gnoc chat reads, and
repairs it (erase the store's own bad files, download the recorded source again); gnoc chat offers that repair.
Every test builds its own store in a temp dir; no test reaches the network."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import unittest.mock as mock
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_engine as E  # noqa: E402
import gnoc_repair as R  # noqa: E402
from test_gnoc_engine import Store, gguf_bytes  # noqa: E402


class Broken(Store):
    """A store with one model pulled from a file on disk, and that file's bytes."""

    def setUp(self):
        super().setUp()
        self.data = gguf_bytes(pad=5000)
        self.src = os.path.join(self.tmp, "src", "My.Q4_K_M.gguf")
        os.makedirs(os.path.dirname(self.src))
        with open(self.src, "wb") as f:
            f.write(self.data)
        self.man = E.pull(self.src, name="mine")
        self.blob = E.blob_path(self.man["model"])
        # the store's copy is a hard link to the source: give it its own inode, so damaging it leaves the source whole
        os.remove(self.blob)
        with open(self.blob, "wb") as f:
            f.write(self.data)

    def write_blob(self, data):
        with open(self.blob, "wb") as f:
            f.write(data)


class WhatIsWrong(Broken):
    def test_a_whole_model_is_healthy_and_its_file_size_was_recorded(self):
        self.assertEqual(E.health(self.man), "")
        self.assertEqual(self.man["files"], {self.man["model"]: len(self.data)})
        self.assertEqual(E.broken(), [])

    def test_a_deleted_file_is_named(self):
        os.remove(self.blob)
        why = E.health(E.need("mine"))
        self.assertIn("its model file is missing", why)
        self.assertIn(os.path.basename(self.blob), why)
        self.assertEqual([m["name"] for m, _w in E.broken()], ["mine"])

    def test_a_cut_off_file_is_told_by_its_size(self):
        self.write_blob(self.data[:3000])
        self.assertIn("damaged: 3000 bytes on disk of the", E.health(E.need("mine")))

    def test_a_file_that_is_no_gguf_any_more_is_damaged(self):
        self.write_blob(b"XXXX" + self.data[4:])
        self.assertIn("not a GGUF file any more", E.health(E.need("mine")))

    def test_same_size_damage_is_found_only_by_the_deep_check(self):
        self.write_blob(self.data[:-10] + b"0123456789")
        self.assertEqual(E.health(E.need("mine")), "")
        rows = []
        self.assertIn("checksum is not the one", E.health(E.need("mine"), deep=True, progress=rows.append))
        self.assertTrue(rows and "reading every byte" in rows[0]["status"])

    def test_a_manifest_from_before_per_file_sizes_uses_its_total(self):
        man = E.need("mine")
        man.pop("files")
        E._write_json(E._mpath("mine"), man)
        self.assertEqual(E.health(E.need("mine")), "")
        self.write_blob(self.data + b"extra")
        self.assertIn("its files are damaged", E.health(E.need("mine")))

    def test_a_missing_vision_projector_is_named(self):
        mm = os.path.join(E.BLOBS, "sha256-" + "a" * 64)
        with open(mm, "wb") as f:
            f.write(b"projector")
        E._save("vis", self.man["model"], os.path.relpath(mm, E.MODELS), {}, self.src, self.man["blob"])
        os.remove(mm)
        self.assertIn("its vision projector file is missing", E.health(E.need("vis")))

    def test_a_split_model_missing_a_part_is_named_and_its_other_parts_are_not_erased(self):
        d = os.path.join(E.BLOBS, "sha256-" + "b" * 64 + ".d")
        os.makedirs(d)
        first = os.path.join(d, "M-00001-of-00002.gguf")
        with open(first, "wb") as f:
            f.write(self.data)
        with open(os.path.join(d, "M-00002-of-00002.gguf"), "wb") as f:
            f.write(b"rest")
        E._save("split", os.path.relpath(first, E.MODELS), None, {}, "hf.co/o/r:Q4_K_M", "b" * 64)
        self.assertEqual(E.health(E.need("split")), "")
        os.remove(os.path.join(d, "M-00002-of-00002.gguf"))
        self.assertIn("1 of the 2 parts of its model file are missing", E.health(E.need("split")))
        self.assertEqual([p for p, _w in E._problems(E.need("split"))], [""])   # the whole first part stays

    def test_the_model_list_marks_a_broken_model(self):
        os.remove(self.blob)
        row = E.tags()["models"][0]
        self.assertIn("missing", row["details"]["broken"])
        self.assertEqual(row["name"], "mine:latest")       # still listed, so it can be repaired or removed

    def test_a_load_refuses_with_the_phrase_gnoc_chat_reads_before_the_memory_check(self):
        os.remove(self.blob)
        with mock.patch.object(E, "memory_refusal") as mem, mock.patch.object(E.Runner, "start") as start:
            with self.assertRaises(E.EngineError) as cm:
                E.Pool._load(E.need("mine"), 0, 0, False)
        self.assertEqual(cm.exception.status, 410)
        self.assertIn(E.BROKEN_MARK, str(cm.exception))
        self.assertIn("gnoc engine repair mine:latest", str(cm.exception))
        mem.assert_not_called()
        start.assert_not_called()
        self.assertEqual(R.MARK, E.BROKEN_MARK)              # the chat reads the engine's exact words


class Repairing(Broken):
    def test_a_deleted_file_comes_back_and_an_alias_is_pointed_at_it(self):
        E.create("alias", "mine", {"num_ctx": 4096})
        os.remove(self.blob)
        rows = []
        res = E.repair("alias", rows.append)
        self.assertTrue(res["repaired"])
        self.assertEqual(res["repointed"], ["mine:latest"])
        self.assertEqual(E.broken(), [])
        self.assertEqual(E.need("alias")["params"], {"num_ctx": 4096})          # its own parameters are kept
        self.assertTrue(any("downloading it again from" in r.get("status", "") for r in rows))

    def test_a_damaged_file_is_erased_before_the_download(self):
        self.write_blob(self.data[:1000])
        res = E.repair("mine")
        self.assertEqual((res["repaired"], res["erased"]), (True, 1))
        with open(self.blob, "rb") as f:
            self.assertEqual(f.read(), self.data)

    def test_a_whole_model_is_left_alone(self):
        before = os.stat(self.blob).st_ino
        res = E.repair("mine")
        self.assertEqual((res["repaired"], res["erased"]), (False, 0))
        self.assertEqual(os.stat(self.blob).st_ino, before)

    def test_a_source_file_that_is_gone_too_is_said_and_nothing_else_changes(self):
        os.remove(self.blob)
        os.remove(self.src)
        with self.assertRaises(E.EngineError) as cm:
            E.repair("mine")
        self.assertEqual(cm.exception.status, 404)
        self.assertIn("that file is gone too", str(cm.exception))
        self.assertIsNotNone(E.get("mine"))                  # the manifest stays, for a later repair or rm

    def test_a_source_that_is_no_gguf_is_refused_as_an_engine_error(self):
        os.remove(self.blob)
        with open(self.src, "wb") as f:
            f.write(b"<html>gone</html>")
        with self.assertRaises(E.EngineError) as cm:
            E.repair("mine")
        self.assertEqual(cm.exception.status, 422)

    def test_a_file_source_is_not_repaired_for_a_caller_on_another_computer(self):
        os.remove(self.blob)
        with self.assertRaises(E.EngineError) as cm:
            E.repair("mine", local_ok=False)
        self.assertEqual(cm.exception.status, 403)

    def test_a_name_not_in_the_store_is_downloaded_only_when_it_says_from_where(self):
        with self.assertRaises(E.EngineError) as cm:
            E.repair("my-custom-model")
        self.assertEqual(cm.exception.status, 404)
        self.assertIn("does not say where to download it from", str(cm.exception))
        with mock.patch.object(E, "pull", return_value={"name": "hf.co/o/r", "source": "hf.co/o/r:Q4_K_M"}) as p:
            res = E.repair("hf.co/o/r")
        self.assertEqual(p.call_args[0][:2], ("hf.co/o/r", "hf.co/o/r"))       # under the name the role uses
        self.assertEqual(res["why"], "it was not in the store")

    def test_nothing_outside_the_blobs_folder_is_erased(self):
        outside = os.path.join(self.tmp, "keep.gguf")
        with open(outside, "wb") as f:
            f.write(b"not yours")
        link_dir = os.path.join(self.tmp, "elsewhere")
        os.makedirs(link_dir)
        self.assertEqual(E._erase([outside, os.path.join(link_dir, "x"), self.blob]), 1)
        self.assertTrue(os.path.exists(outside))
        self.assertFalse(os.path.exists(self.blob))

    @unittest.skipIf(os.name == "nt", "symlinks need extra rights on Windows")
    def test_a_link_in_the_store_is_removed_and_never_what_it_points_to(self):
        target = os.path.join(self.tmp, "real.gguf")
        with open(target, "wb") as f:
            f.write(b"XXXX")
        os.remove(self.blob)
        os.symlink(target, self.blob)
        self.assertIn("damaged", E.health(E.need("mine")))
        E.repair("mine")
        self.assertTrue(os.path.exists(target))
        self.assertFalse(os.path.islink(self.blob))

    def test_an_ollama_model_is_linked_back_from_ollamas_store(self):
        store = os.path.join(self.tmp, "ollama")
        sha = hashlib.sha256(self.data).hexdigest()
        os.makedirs(os.path.join(store, "blobs"))
        with open(os.path.join(store, "blobs", "sha256-" + sha), "wb") as f:
            f.write(self.data)
        mf = os.path.join(store, "manifests", "registry.ollama.ai", "library", "qwen3", "8b")
        os.makedirs(os.path.dirname(mf))
        with open(mf, "w") as f:
            json.dump({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + sha}]}, f)
        with mock.patch.object(E, "OLLAMA_STORES", [store]):
            E.import_ollama()
            os.remove(E.blob_path(E.need("qwen3:8b")["model"]))
            self.assertIn("missing", E.health(E.need("qwen3:8b")))
            with mock.patch.object(E, "_pull_source") as net:
                res = E.repair("qwen3:8b")
        net.assert_not_called()                              # Ollama still had it: no download
        self.assertTrue(res["repaired"])
        self.assertEqual(E.health(E.need("qwen3:8b")), "")


class OverHttp(Broken):
    def setUp(self):
        super().setUp()
        self.srv = E._Server(("127.0.0.1", 0), E.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.at = f"127.0.0.1:{self.srv.server_address[1]}"

    def test_check_then_repair(self):
        self.assertEqual(E.remote_check(self.at), [])
        os.remove(self.blob)
        rows = E.remote_check(self.at)
        self.assertEqual([r["name"] for r in rows], ["mine:latest"])
        self.assertIn("missing", rows[0]["why"])
        seen = []
        res = E.remote_repair(self.at, "mine", on_row=seen.append)
        self.assertTrue(res["repaired"])
        self.assertEqual(E.remote_check(self.at), [])
        self.assertTrue(any(r.get("status") == "repaired" for r in seen))

    def test_a_stream_false_repair_answers_with_its_result(self):
        os.remove(self.blob)
        req = urllib.request.Request(f"http://{self.at}/api/gnoc/repair",
                                     json.dumps({"model": "mine", "stream": False}).encode(),
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            got = json.loads(r.read())
        self.assertEqual(got.get("status"), "success")
        self.assertTrue(got.get("result", {}).get("repaired"))
        self.assertEqual(E.remote_check(self.at), [])

    def test_a_repair_that_fails_is_an_engine_error_with_the_reason(self):
        os.remove(self.blob)
        os.remove(self.src)
        with self.assertRaises(E.EngineError) as cm:
            E.remote_repair(self.at, "mine")
        self.assertIn("that file is gone too", str(cm.exception))

    def test_repair_needs_a_model(self):
        req = urllib.request.Request(f"http://{self.at}/api/gnoc/repair", b"{}", {"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(cm.exception.code, 400)
        cm.exception.close()

    def test_a_server_without_the_endpoint_gives_none(self):
        self.assertIsNone(E.remote_check("127.0.0.1:9", timeout=1))     # nothing listening


class TheCommands(Broken):
    def run_cli(self, *a):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(E, "who", return_value=""):
            rc = E.main(list(a))
        return rc, out.getvalue() + err.getvalue()

    def test_check_and_list_name_the_broken_model_and_repair_all_fixes_it(self):
        self.assertEqual(self.run_cli("check")[0], 0)
        os.remove(self.blob)
        rc, text = self.run_cli("check")
        self.assertEqual(rc, 1)
        self.assertIn("mine:latest", text)
        self.assertIn("gnoc engine repair", text)
        self.assertIn("BROKEN: its model file is missing", self.run_cli("list")[1])
        rc, text = self.run_cli("repair", "--all")
        self.assertEqual(rc, 0)
        self.assertIn("repaired mine:latest", text)
        self.assertEqual(self.run_cli("repair", "--all")[1].strip(), "nothing to repair: every model is whole")

    def test_repair_of_something_unknown_fails_with_its_reason(self):
        rc, text = self.run_cli("repair", "no-such-thing")
        self.assertEqual(rc, 1)
        self.assertIn("is not in the store", text)

    def test_repair_needs_an_argument(self):
        self.assertEqual(self.run_cli("repair")[0], 2)


# ------------------------------------------------------------------ the chat's side
class FakeEngine:
    """The engine as gnoc_repair sees it: its check, its model list, its repair."""
    LIBRARY = {"qwen3:8b": "Qwen/Qwen3-8B-GGUF:Q4_K_M"}

    class EngineError(Exception):
        pass

    def __init__(self, broken=(), listed=(), fail=""):
        self.broken = None if broken is None else list(broken)
        self.listed, self.fail, self.repaired = list(listed), fail, []

    def remote_check(self, addr, timeout=3):
        return None if self.broken is None else [dict(r) for r in self.broken]

    def api(self, addr, path, timeout=3):
        return {"models": [{"name": n} for n in self.listed]}

    def remote_repair(self, addr, name, on_row=None, deep=False):
        if self.fail:
            raise self.EngineError(self.fail)
        self.repaired.append(name)
        if on_row:
            on_row({"status": "pulling x", "total": 10, "completed": 10})
        return {"name": name, "repaired": True, "source": "hf.co/o/r:Q4_K_M", "repointed": []}


class Endpoints:
    # a fake address: the release sanitizer rewrites this laptop's own engine port wherever it appears in a HOSTS
    # line, so a test that copied it could never build back to itself
    HOSTS = {"local": "127.0.0.1:65001", "desktop": ""}

    @staticmethod
    def split(spec):
        return tuple(spec.rsplit("@", 1)) if "@" in spec else (spec, "local")

    @staticmethod
    def is_cloud(host):
        return host in ("anthropic", "deepseek")


class Progress:
    def __init__(self):
        self.rows, self.done = [], []

    def start(self, label):
        self.label = label

    def row(self, r):
        self.rows.append(r)

    def stop(self, done=None):
        self.done.append(done)


class Privacy:
    def __init__(self, local=False):
        self.local = local

    def local_only(self):
        return self.local


class Spin:
    label = ""

    def start(self, *a, **k):
        pass

    def stop(self):
        pass


class ChatSide(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-repair-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state = os.path.join(self.tmp, "model-repair.json")
        self.out, self.answers, self.asked = [], [], []
        self.roles = {"lead": "hf.co/o/big:Q4_K_M", "worker": "qwen3:8b"}
        del R.PENDING[:]

    def ask(self, prompt):
        self.asked.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    def chat(self, engine, when="start", local=False, interactive=True, **kw):
        with mock.patch.object(R, "chat_progress", return_value=Progress()):
            return R.chat(when, engine=engine, endpoints=Endpoints, role_spec=self.roles.get, say=self.out.append,
                          ask=self.ask, spin=Spin(), privacy=Privacy(local), color=None, state_path=self.state,
                          interactive=interactive, **kw)

    def text(self):
        return "\n".join(map(str, self.out))

    BIG = {"name": "hf.co/o/big:Q4_K_M", "why": "its model file is missing (blobs/sha256-x)", "size": 14_100_000_000,
           "source": "hf.co/o/big:Q4_K_M"}

    def test_the_error_the_user_saw_is_read_for_its_model_and_host(self):
        err = ('hf.co/unsloth/Qwen4-35B-A3B-GGUF:BF16@local: HTTP 410 '
               '{"error": "hf.co/unsloth/Qwen4-35B-A3B-GGUF:BF16: '
               'model files are missing or damaged (its model file is missing (blobs/sha256-ab)). Erase ..."}')
        self.assertEqual(R.in_error(err), ("hf.co/unsloth/Qwen4-35B-A3B-GGUF:BF16", "local"))
        self.assertIsNone(R.in_error("HTTP 507 needs about 105.9 GB"))

    def test_only_a_files_failure_is_queued_and_once(self):
        R.note("m", "local", "CUDA error")
        self.assertEqual(R.PENDING, [])
        R.note("m:latest", "local", "x: model files are missing or damaged (y)")
        R.note("m", "local", "x: model files are missing or damaged (y)")
        self.assertEqual(len(R.pending()), 1)
        self.assertEqual(R.PENDING, [])

    def test_at_start_a_broken_lead_is_named_and_repaired_on_enter(self):
        eng = FakeEngine(broken=[self.BIG], listed=["hf.co/o/big:Q4_K_M", "qwen3:8b"])
        self.assertEqual(self.chat(eng), 1)
        self.assertIn("lead hf.co/o/big:Q4_K_M: its model file is missing", self.text())
        self.assertIn("Erase what is left and download it again? [Y/n]", self.asked[0])
        self.assertIn("14.1 GB, from hf.co/o/big:Q4_K_M", self.text())
        self.assertEqual(eng.repaired, ["hf.co/o/big:Q4_K_M"])

    def test_one_model_used_by_both_roles_is_offered_once(self):
        self.roles["worker"] = self.roles["lead"]
        eng = FakeEngine(broken=[self.BIG])
        self.chat(eng)
        self.assertEqual(len(self.asked), 1)
        self.assertIn("lead and worker", self.text())

    def test_a_role_model_never_downloaded_is_offered_when_its_name_says_from_where(self):
        eng = FakeEngine(broken=[], listed=["hf.co/o/big:Q4_K_M"])
        self.chat(eng)
        self.assertIn("worker qwen3:8b: it is not downloaded", self.text())
        self.assertIn("Download it? [Y/n]", self.asked[0])
        self.assertIn("size not known, from qwen3:8b", self.text())

    def test_a_custom_name_that_is_not_downloaded_is_not_guessed_at(self):
        self.roles = {"lead": "my-alias", "worker": "my-alias"}
        self.assertEqual(self.chat(FakeEngine(broken=[], listed=[])), 0)
        self.assertEqual((self.out, self.asked), ([], []))

    def test_no_is_remembered_for_a_day_at_start_but_not_for_a_typed_command(self):
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"])
        self.answers = ["n"]
        self.assertEqual(self.chat(eng), 0)
        self.assertIn("/model repair hf.co/o/big:Q4_K_M", self.text())
        self.asked.clear()
        self.assertEqual(self.chat(eng), 0)
        self.assertEqual(self.asked, [])                       # the next start does not ask again
        self.assertEqual(self.chat(eng, when="failed", failures=[("hf.co/o/big:Q4_K_M", "local", "x")]), 1)
        self.assertEqual(len(self.asked), 1)                   # a turn that just failed on it does

    def test_a_repair_clears_the_cannot_start_mark_so_the_next_turn_uses_the_model(self):
        marks = {"hf.co/o/big:Q4_K_M@local": "x", "other@local": "y"}
        at = {"hf.co/o/big:Q4_K_M@local": 1.0, "other@local": 1.0}
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"])
        self.chat(eng, on_repaired=lambda n, h: R.forget_broken(marks, at, n, h))
        self.assertEqual((list(marks), list(at)), (["other@local"], ["other@local"]))

    def test_local_only_never_asks_and_never_downloads(self):
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"])
        self.assertEqual(self.chat(eng, local=True), 0)
        self.assertEqual((self.asked, eng.repaired), ([], []))
        self.assertIn("local-only mode is on", self.text())

    def test_without_a_terminal_it_names_the_command_and_does_not_ask(self):
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"])
        self.chat(eng, interactive=False)
        self.assertEqual((self.asked, eng.repaired), ([], []))
        self.assertIn("gnoc engine repair hf.co/o/big:Q4_K_M", self.text())

    def test_an_ollama_or_an_older_engine_is_not_asked_about(self):
        self.assertEqual(self.chat(FakeEngine(broken=None)), 0)
        self.assertEqual(self.out, [])

    def test_a_cloud_lead_and_another_computer_are_not_checked_at_start(self):
        self.roles = {"lead": "claude-opus-5-5@anthropic", "worker": "big@desktop"}
        eng = FakeEngine(broken=[{"name": "big", "why": "missing"}])
        self.assertEqual(self.chat(eng), 0)
        self.assertEqual(self.out, [])

    def test_an_engine_from_before_repair_says_to_restart_it(self):
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"], fail="no such endpoint: POST /api/gnoc/repair")
        self.assertEqual(self.chat(eng), 0)
        self.assertIn("gnoc engine restart", self.text())

    def test_a_failed_download_is_said(self):
        eng = FakeEngine(broken=[self.BIG], listed=["qwen3:8b"], fail="not enough disk space for big")
        self.assertEqual(self.chat(eng), 0)
        self.assertIn("was not repaired: not enough disk space", self.text())

    def test_a_check_that_crashes_never_stops_the_chat(self):
        eng = FakeEngine()
        eng.remote_check = mock.Mock(side_effect=RuntimeError("boom"))
        self.assertEqual(self.chat(eng), 0)
        self.assertIn("could not be checked", self.text())

    def command(self, arg, eng):
        with mock.patch.object(R, "chat_progress", return_value=Progress()):
            return R.chat_command(arg, engine=eng, endpoints=Endpoints, role_spec=self.roles.get, say=self.out.append,
                                  ask=self.ask, spin=Spin(), color=None, interactive=True)

    def test_the_typed_command_by_role_by_name_and_all(self):
        eng = FakeEngine(broken=[self.BIG, {"name": "other:latest", "why": "damaged", "source": "hf.co/x/y:Q8_0"}],
                         listed=["qwen3:8b", "hf.co/o/big:Q4_K_M", "other:latest"])
        self.assertEqual(self.command("lead", eng), 1)
        self.assertEqual(self.command("other", eng), 1)
        self.assertEqual(eng.repaired, ["hf.co/o/big:Q4_K_M", "other:latest"])
        eng.repaired.clear()
        self.assertEqual(self.command("all", eng), 2)

    def test_the_typed_command_on_a_whole_or_unknown_model(self):
        eng = FakeEngine(broken=[], listed=["qwen3:8b", "hf.co/o/big:Q4_K_M"])
        self.assertEqual(self.command("qwen3:8b", eng), 0)
        self.assertIn("qwen3:8b is whole", self.text())
        self.assertEqual(self.command("my-alias", eng), 0)
        self.assertIn("does not say where to download it from", self.text())
        self.assertEqual(self.command("", eng), 0)
        self.assertIn("every model on this computer is whole", self.text())
        self.assertEqual(eng.repaired, [])

    def test_the_typed_command_refuses_a_cloud_model(self):
        self.assertEqual(self.command("claude-opus-5-5@anthropic", FakeEngine()), 0)
        self.assertIn("no model files on this computer", self.text())


class InTheChat(unittest.TestCase):
    """/model repair is the user's own act: only a line read from the keyboard runs it."""

    def setUp(self):
        import gnoc_agent as G
        self.G = G
        self.out = []
        self.agent = G.Agent.__new__(G.Agent)
        self.agent.s = {"sid": "repair-test", "history": []}
        self.agent.ctx = G.Ctx(self.agent.s)
        self.agent.interactive = True
        self.agent.interrupted = False
        self.agent.save = lambda: None

    def slash(self, line, typed=True):
        self.agent._typed_line = line if typed else None
        with mock.patch.object(self.G, "say", lambda t: self.out.append(str(t))), \
                mock.patch.object(R, "chat_command", return_value=0) as cc:
            self.G.handle_slash(self.agent, line, {})
        return cc

    def test_a_line_that_was_not_typed_is_refused(self):
        cc = self.slash("/model repair all", typed=False)
        cc.assert_not_called()
        self.assertIn("runs only from a line you typed", "\n".join(self.out))

    def test_a_typed_line_runs_it_with_its_argument(self):
        cc = self.slash("/model repair lead")
        self.assertEqual(cc.call_args[0][0], "lead")

    def test_a_turn_ending_on_missing_files_queues_the_offer(self):
        del R.PENDING[:]
        with mock.patch.object(self.G, "_release_dead_runner"), \
                mock.patch.object(self.G, "BROKEN_LOG", os.path.join(tempfile.mkdtemp(prefix="gnoc-repair-"), "b.log")):
            self.G.mark_broken("hf.co/o/big:Q4_K_M", "local", "x: model files are missing or damaged (y)")
        self.assertEqual([p[0] for p in R.pending()], ["hf.co/o/big:Q4_K_M"])
        self.assertTrue(self.G._PERMANENT_FAIL.search("x: model files are missing or damaged (y)"))


if __name__ == "__main__":
    unittest.main()
