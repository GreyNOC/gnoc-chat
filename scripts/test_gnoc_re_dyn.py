#!/usr/bin/env python3
"""Tests for gnoc_re_dyn.py - emulation that issues no syscall, and a sandbox that refuses to weaken.

The emulator tests are the proof of the whole idea: shellcode that WOULD run `execve('/bin/sh')` is
emulated, the trace names the syscall and the string, and the host is untouched. The sandbox tests
watch the argv: no network, read-only root, caps dropped, limits present, sample mounted read-only.
"""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_re_dyn as D  # noqa: E402


def _have(*mods):
    """The reverse-engineering lab's packages are optional (requirements.txt lists none of them): without one the
    code says so in a note, and a test of what it finds has nothing to check."""
    import importlib.util
    return all(importlib.util.find_spec(m) for m in mods)


def _execve_shellcode(msg=b"/bin/sh\x00"):
    # mov rax,59 (7) | lea rdi,[rip+disp] (7) | xor rsi,rsi (3) | xor rdx,rdx (3) | syscall (2) | msg
    disp = (7 + 7 + 3 + 3 + 2) - (7 + 7)      # the string starts after the syscall
    return (b"\x48\xc7\xc0\x3b\x00\x00\x00"
            + b"\x48\x8d\x3d" + disp.to_bytes(4, "little", signed=True)
            + b"\x48\x31\xf6\x48\x31\xd2\x0f\x05" + msg)


def _write_shellcode(msg=b"hello from the emulator\n"):
    # mov rax,1 (7) | mov rdi,1 (7) | lea rsi,[rip+disp] (7) | mov rdx,len (7) | syscall (2) | msg
    n = len(msg)
    disp = (7 + 7 + 7 + 7 + 2) - (7 + 7 + 7)  # the puffer starts after the syscall
    return (b"\x48\xc7\xc0\x01\x00\x00\x00"
            b"\x48\xc7\xc7\x01\x00\x00\x00"
            + b"\x48\x8d\x35" + disp.to_bytes(4, "little", signed=True)
            + b"\x48\xc7\xc2" + n.to_bytes(4, "little") + b"\x0f\x05" + msg)


class Emulation(unittest.TestCase):
    @unittest.skipUnless(_have("unicorn"), "needs unicorn")
    def test_execve_is_traced_with_its_path_and_never_issued(self):
        res = D.emulate_code(_execve_shellcode())
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["arch"], "x86-64")
        self.assertTrue(res["syscalls"], res)
        first = res["syscalls"][0]
        self.assertEqual(first["nr"], 59)
        self.assertEqual(first["name"], "execve")
        self.assertIn("/bin/sh", " ".join(first.get("strings") or []))
        self.assertIn("execve", res["stop"])

    @unittest.skipUnless(_have("unicorn"), "needs unicorn")
    def test_write_syscall_records_the_buffer(self):
        res = D.emulate_code(_write_shellcode())
        self.assertTrue(res["syscalls"], res)
        sc = res["syscalls"][0]
        self.assertEqual((sc["nr"], sc["name"]), (1, "write"))
        self.assertIn("hello from the emulator", " ".join(sc.get("strings") or []))

    @unittest.skipUnless(_have("unicorn"), "needs unicorn")
    def test_an_infinite_loop_stops_on_the_budget(self):
        res = D.emulate_code(b"\xeb\xfe", max_ins=500)          # jmp -2
        self.assertEqual(res["insns"], 501)
        self.assertIn("budget", res["stop"])

    @unittest.skipUnless(_have("unicorn"), "needs unicorn")
    def test_a_return_ends_cleanly(self):
        res = D.emulate_code(b"\xc3")                            # ret
        self.assertEqual(res["stop"], "returned")

    @unittest.skipUnless(_have("unicorn"), "needs unicorn")
    def test_unmapped_memory_is_reported_not_crashed(self):
        res = D.emulate_code(b"\x48\xa1\x00\x00\x00\x00\x00\x00\x00\x00")  # mov rax,[0]
        self.assertTrue(res["unmapped"])
        self.assertIn("unmapped", res["stop"])

    def test_the_emulator_does_not_import_socket_or_run_the_sample(self):
        src = open(os.path.join(HERE, "gnoc_re_dyn.py"), encoding="utf-8").read()
        self.assertNotIn("import socket", src.replace("socket\",", ""))
        # the only subprocess use is the container run, which is explicitly argued well
        self.assertNotIn("shell=True", src)
        self.assertNotIn("os.system(", src)


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gnoc-dyn-")
        self.sample = os.path.join(self.dir, "drop")
        with open(self.sample, "wb") as fh:
            fh.write(b"#!/bin/sh\ntouch /out/PWNED\n")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_no_runtime_means_no_run(self):
        old = D.shutil.which
        D.shutil.which = lambda _n: None
        try:
            self.assertEqual(D.runtime(), ("", D.runtime()[1]))
            res = D.sandbox(self.sample, image="x:1", consent="i own it")
        finally:
            D.shutil.which = old
        self.assertFalse(res["ok"])
        self.assertIn("no docker or podman", res["note"])

    def test_it_refuses_without_consent_and_without_a_local_image(self):
        old_rt, old_img = D.runtime, D.images
        D.runtime = lambda: ("docker", "")
        D.images = lambda rt=None: ["alpine:3.20"]
        try:
            self.assertIn("consent", D.sandbox(self.sample, image="alpine:3.20")["note"])
            self.assertIn("not on this machine", D.sandbox(self.sample, image="ghost:1", consent="ok")["note"])
        finally:
            D.runtime, D.images = old_rt, old_img

    def test_a_short_image_name_resolves_to_the_local_tag(self):
        cat = ["docker.io/searxng/searxng:latest", "localhost/greyeye:q"]
        self.assertEqual(D.resolve_image("searxng/searxng:latest", cat), "docker.io/searxng/searxng:latest")
        self.assertEqual(D.resolve_image("localhost/greyeye:q", cat), "localhost/greyeye:q")
        self.assertEqual(D.resolve_image("ghost:1", cat), "")
        old_rt, old_img, old_run = D.runtime, D.images, D.subprocess.run

        class R:
            returncode = 0
            stdout = b"ok\n"
            stderr = b""

        D.runtime = lambda: ("docker", "")
        D.images = lambda rt=None: cat
        D.subprocess.run = lambda cmd, *a, **kw: R()
        try:
            res = D.sandbox(self.sample, image="searxng/searxng:latest", consent="fixture",
                            out_dir=os.path.join(self.dir, "out2"))
        finally:
            D.runtime, D.images, D.subprocess.run = old_rt, old_img, old_run
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["image"], "docker.io/searxng/searxng:latest")

    def test_the_isolation_flags_are_all_there_and_the_sample_is_read_only(self):
        old_rt, old_img, old_run = D.runtime, D.images, D.subprocess.run
        calls = []

        class R:
            returncode = 0
            stdout = b"hello\n"
            stderr = b""

        def fake(cmd, *a, **kw):
            calls.append(list(cmd))
            return R()

        D.runtime = lambda: ("docker", "")
        D.images = lambda rt=None: ["alpine:3.20"]
        D.subprocess.run = fake
        out = os.path.join(self.dir, "out")
        try:
            res = D.sandbox(self.sample, image="alpine:3.20", consent="i own it", out_dir=out)
        finally:
            D.runtime, D.images, D.subprocess.run = old_rt, old_img, old_run
        self.assertTrue(res["ok"], res)
        argv = res["argv"]
        joined = " ".join(argv)
        for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                     "--memory 256m", "--pids-limit 128", "--ipc none", "--ulimit nofile=1024:1024",
                     "--tmpfs /tmp:rw,noexec,nosuid,size=64m"):
            self.assertIn(flag, joined, flag)
        self.assertIn(f"{self.sample}:/sample:ro", joined)
        self.assertIn(":/out:rw", joined)
        self.assertEqual(argv[-1], "alpine:3.20")
        self.assertIn("--entrypoint /sample", joined, "the image's ENTRYPOINT must not win")
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["stdout"], "hello\n")
        self.assertTrue(calls)

    def test_artifacts_the_sample_dropped_are_hashed(self):
        old_rt, old_img, old_run = D.runtime, D.images, D.subprocess.run
        out = os.path.join(self.dir, "out")
        os.makedirs(out, exist_ok=True)

        class R:
            returncode = 0
            stdout = b""
            stderr = b""

        def fake(cmd, *a, **kw):
            with open(os.path.join(out, "PWNED"), "wb") as fh:
                fh.write(b"dropped")
            return R()

        D.runtime = lambda: ("docker", "")
        D.images = lambda rt=None: ["alpine:3.20"]
        D.subprocess.run = fake
        try:
            res = D.sandbox(self.sample, image="alpine:3.20", consent="i own it", out_dir=out)
        finally:
            D.runtime, D.images, D.subprocess.run = old_rt, old_img, old_run
        self.assertTrue(res["ok"], res)
        self.assertEqual([a["name"] for a in res["artifacts"]], ["PWNED"])
        self.assertEqual(res["artifacts"][0]["size"], 7)

    def test_a_directory_is_not_a_sample(self):
        res = D.sandbox(self.dir, image="alpine:3.20", consent="i own it")
        self.assertFalse(res["ok"])
        self.assertIn("no such sample", res["note"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
