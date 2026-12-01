#!/usr/bin/env python3
"""gnoc_gui: the desktop window's server. A fake agent stands in for gnoc_agent, so no model is needed.

    python -m pytest -q scripts/test_gnoc_gui.py
"""
import json
import os
import sys
import threading
import time
import types
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_gui  # noqa: E402


class FakeAgent:
    sids = iter(range(1, 1 << 30))

    def __init__(self):
        self.s = {"history": [], "sid": f"s{next(self.sids)}"}
        self.ctx = types.SimpleNamespace(remote_approver=None, remote_denied=frozenset())

    def turn(self, text):
        print("thinking about", text)
        if text == "delete":
            ok = self.ctx.remote_approver("bash", "rm -rf build")
            return "deleted" if ok else "left it alone"
        if text == "slow":
            for _ in range(200):
                time.sleep(0.05)
            return "finished"
        return "echo: " + text


def fake_hub():
    hub = gnoc_gui.Hub()
    hub.G = types.SimpleNamespace(INTERRUPT=threading.Event(), Agent=lambda interactive=False: FakeAgent())
    hub.agent = FakeAgent()
    return hub


def wait_for(hub, kind, start=0, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        for e in hub.events[start:]:
            if e["kind"] == kind:
                return e
        time.sleep(0.02)
    raise AssertionError(f"no {kind} event: {[(e['kind'], e.get('text', '')) for e in hub.events]}")


class TheHub(unittest.TestCase):
    def test_a_turn_answers(self):
        hub = fake_hub()
        self.assertEqual(hub.submit("hi"), "ok")
        e = wait_for(hub, "answer")
        self.assertEqual(e["text"], "echo: hi")
        self.assertIn("thinking about hi", e["log"])

    def test_approval_allow_and_deny(self):
        for yes, said in ((True, "deleted"), (False, "left it alone")):
            hub = fake_hub()
            hub.submit("delete")
            ask = wait_for(hub, "approval")
            self.assertEqual(ask["tool"], "bash")
            self.assertIn("rm -rf build", ask["detail"])
            self.assertTrue(hub.answer(ask["id"], yes))
            self.assertEqual(wait_for(hub, "answer")["text"], said)
            self.assertEqual(wait_for(hub, "approval_done")["yes"], yes)

    def test_only_exactly_true_allows(self):
        hub = fake_hub()
        hub.submit("delete")
        ask = wait_for(hub, "approval")
        hub.answer(ask["id"], "yes")   # a truthy string is not a yes
        self.assertEqual(wait_for(hub, "answer")["text"], "left it alone")

    def test_one_turn_at_a_time_and_stop(self):
        hub = fake_hub()
        hub.submit("slow")
        self.assertEqual(hub.submit("again"), "busy")
        time.sleep(0.2)
        self.assertTrue(hub.stop())
        self.assertEqual(wait_for(hub, "error")["text"], "stopped")
        self.assertTrue(hub.G.INTERRUPT.is_set())
        wait_for(hub, "status", start=len(hub.events) - 1)
        self.assertFalse(hub.busy)

    def test_stop_denies_an_open_approval(self):
        hub = fake_hub()
        hub.submit("delete")
        wait_for(hub, "approval")
        hub.stop()
        self.assertEqual(wait_for(hub, "approval_done")["yes"], False)

    def test_new_chat(self):
        hub = fake_hub()
        first = hub.agent
        hub.submit("/new")
        self.assertIn("new conversation", wait_for(hub, "answer")["text"])
        self.assertIsNot(hub.agent, first)

    def test_terminal_output_is_cleaned(self):
        self.assertEqual(gnoc_gui._clean("\x1b[1;32mok\x1b[0m\nworking 10%\rworking 100%"), "ok\nworking 100%")


class CodeModeWithTheRealAgent(unittest.TestCase):
    """Code mode is /repo underneath: the real agent opens a folder, and the page is told it is in Code mode."""

    def test_open_and_close_a_folder(self):
        import tempfile
        hub = gnoc_gui.Hub()
        folder = tempfile.mkdtemp()
        with open(os.path.join(folder, "app.py"), "w") as f:
            f.write("print('hi')\n")
        hub.submit("/repo " + folder)
        e = wait_for(hub, "repo", timeout=120)
        self.assertTrue(e["code"])
        self.assertEqual(os.path.realpath(e["path"]), os.path.realpath(folder))
        self.assertTrue(wait_for(hub, "answer", timeout=60)["mono"])
        n = len(hub.events)
        while hub.busy:
            time.sleep(0.05)
        hub.submit("/repo off")
        self.assertFalse(wait_for(hub, "repo", start=n, timeout=60)["code"])


class Onboarding(unittest.TestCase):
    def test_cloud_setup_refuses_before_saving_anything_wrong(self):
        G = types.SimpleNamespace(set_role=lambda role, spec: None)
        self.assertEqual(gnoc_gui._cloud_setup(G, "nosuch", "k")[0], False)
        self.assertIn("paste the API key", gnoc_gui._cloud_setup(G, "anthropic", "  ")[1])

    def test_setup_slash_opens_the_panel(self):
        hub = fake_hub()
        hub.submit("/setup")
        wait_for(hub, "onboard")
        self.assertIn("panel", wait_for(hub, "answer")["text"])


class TheServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import http.server
        cls.hub = fake_hub()
        cls.token = "t0ken"
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), None)
        port = cls.srv.server_address[1]
        cls.srv.RequestHandlerClass = gnoc_gui.make_handler(cls.hub, cls.token, {f"127.0.0.1:{port}"})
        cls.base = f"http://127.0.0.1:{port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, path, body=None, token=None, host=None):
        r = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                                   method="GET" if body is None else "POST")
        if token:
            r.add_header("X-Gnoc-Token", token)
        if host:
            r.add_header("Host", host)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_the_page_needs_the_token(self):
        self.assertEqual(self.req("/")[0], 403)
        code, body = self.req("/?t=" + self.token)
        self.assertEqual(code, 200)
        self.assertIn(b"gnoc chat", body)

    def test_the_api_needs_the_token_and_the_host(self):
        self.assertEqual(self.req("/api/send", {"text": "hi"})[0], 403)
        self.assertEqual(self.req("/api/send", {"text": "hi"}, token="wrong")[0], 403)
        self.assertEqual(self.req("/api/send", {"text": "hi"}, token=self.token, host="evil.example:80")[0], 403)
        self.assertEqual(self.req("/?t=" + self.token, host="evil.example")[0], 403)

    def test_send_and_poll(self):
        code, body = self.req("/api/send", {"text": "ping"}, token=self.token)
        self.assertEqual(json.loads(body)["result"], "ok")
        seen, after = [], 0
        end = time.time() + 10
        while time.time() < end and not any(e["kind"] == "answer" for e in seen):
            code, body = self.req(f"/api/events?after={after}", token=self.token)
            d = json.loads(body)
            seen += d["events"]
            after = d["last"]
        self.assertTrue(any(e["kind"] == "answer" and e["text"] == "echo: ping" for e in seen), seen)


class QaRegressions(unittest.TestCase):
    """Defects found by driving the window end to end (QA 2026-12-01), one test each."""

    def test_first_agent_load_does_not_leave_the_window_busy(self):
        # the page's first call loads the agent outside any turn; its "starting gnoc" busy was never cleared, so
        # every launch showed Stop instead of Send and swallowed what was typed
        hub = gnoc_gui.Hub()
        fake = types.ModuleType("gnoc_agent")
        fake.WS = os.path.dirname(HERE)
        fake.Agent = lambda interactive=False: FakeAgent()
        runner = types.SimpleNamespace(configure=lambda G, d: None)
        pkg = types.ModuleType("gnoc_gateway")
        pkg.runner = runner
        saved = {k: sys.modules.get(k) for k in ("gnoc_agent", "gnoc_gateway", "gnoc_gateway.runner")}
        sys.modules.update({"gnoc_agent": fake, "gnoc_gateway": pkg, "gnoc_gateway.runner": runner})
        try:
            hub._load()
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        st = [e for e in hub.events if e["kind"] == "status"]
        self.assertTrue(st[0]["busy"])
        self.assertFalse(st[-1]["busy"])

    def test_the_page_follows_the_servers_busy_flag(self):
        # a lost status event must not freeze the page: every poll reconciles with the server's flag
        self.assertIn("r.busy!==busy", gnoc_gui.PAGE)

    def test_a_long_command_output_is_whole(self):
        hub = fake_hub()
        body = "".join(f"line {i:05d} " + "x" * 50 + "\n" for i in range(800))   # about 50,000 characters

        def slash(a, line, out):
            print(body, end="")
            return out.all_text
        hub._slash = slash
        hub.submit("/help")
        text = wait_for(hub, "answer")["text"]
        self.assertTrue(text.startswith("line 00000"), text[:40])
        self.assertIn("line 00799", text)

    def test_the_real_help_is_whole(self):
        # the real /help through the real command handler (it is about 26,000 characters)
        hub = fake_hub()
        hub.submit("/help")
        text = wait_for(hub, "answer", timeout=60)["text"]
        self.assertGreater(len(text), gnoc_gui._Stream.KEEP)
        self.assertTrue(text.startswith("GNOC CHAT"), text[:80])   # from its first line, not mid-sentence

    def test_the_stream_caps_what_it_keeps(self):
        out = gnoc_gui._Stream(lambda t: None)
        out.write("a" * (gnoc_gui._Stream.KEEP_ALL + 10))
        out.write("b")
        self.assertEqual(len(out.all_text), gnoc_gui._Stream.KEEP_ALL)
        self.assertEqual(len(out.text), gnoc_gui._Stream.KEEP)

    def test_new_chat_tells_the_page_to_show_the_new_conversation(self):
        hub = fake_hub()
        hub.agent.s["history"] = [{"role": "user", "content": "old question"},
                                  {"role": "assistant", "content": None, "tool_calls": [{}]},
                                  {"role": "tool", "content": "tool output"},
                                  {"role": "assistant", "content": "old answer"}]
        self.assertEqual([m["role"] for m in hub._transcript()], ["user", "assistant"])
        hub.submit("/new")
        self.assertEqual(wait_for(hub, "transcript")["messages"], [])
        kinds = [e["kind"] for e in hub.events]
        self.assertLess(kinds.index("transcript"), kinds.index("answer"))

    def test_a_command_that_keeps_the_conversation_does_not_redraw_it(self):
        hub = fake_hub()
        hub._slash = lambda a, line, out: "ok"
        hub.submit("/status")
        wait_for(hub, "answer")
        self.assertFalse(any(e["kind"] == "transcript" for e in hub.events))

    def test_stop_twice_ends_the_turn_once_and_cleanly(self):
        hub = fake_hub()
        hub.submit("slow")
        time.sleep(0.2)
        self.assertTrue(hub.stop())
        hub.stop()   # a second click while the first interrupt is being handled
        wait_for(hub, "error")
        hub.worker.join(5)
        self.assertFalse(hub.worker.is_alive())
        self.assertEqual(sum(e["kind"] == "error" for e in hub.events), 1)
        self.assertFalse(hub.events[-1]["busy"])
        self.assertFalse(hub._armed)

    def test_stop_after_the_turn_finished_sends_nothing(self):
        hub = fake_hub()
        hub.submit("hi")
        wait_for(hub, "answer")
        hub.worker.join(5)
        self.assertFalse(hub.stop())
        n = len(hub.events)
        self.assertEqual(hub.submit("hi again"), "ok")
        self.assertEqual(wait_for(hub, "answer", start=n)["text"], "echo: hi again")

    def test_the_setup_check_never_swaps_stdout_under_a_turn(self):
        hub = fake_hub()
        hub._setup_status = lambda: (print("probing"), {"ready": True})[1]
        real = sys.stdout
        hub.submit("slow")
        time.sleep(0.2)
        self.assertEqual(hub.setup_status(), {"ready": True})   # runs while the turn owns stdout
        hub.stop()
        hub.worker.join(5)
        self.assertIs(sys.stdout, real)
        self.assertEqual(hub.setup_status(), {"ready": True})   # and quietly when nothing runs
        self.assertIs(sys.stdout, real)

    def test_setup_is_refused_while_a_turn_runs(self):
        hub = fake_hub()
        hub.submit("slow")
        self.assertEqual(hub.setup("local"), "busy")
        hub.stop()

    def test_an_unknown_setup_kind_says_so(self):
        hub = fake_hub()
        hub.G.role_spec = lambda r: ""
        sys.modules.setdefault("gnoc_setup", __import__("gnoc_setup"))
        hub.setup("sideways")
        e = wait_for(hub, "setup")
        self.assertFalse(e["ok"])
        self.assertIn("unknown setup", e["text"])

    def test_old_progress_bodies_are_dropped_without_rewalking_the_list(self):
        hub = gnoc_gui.Hub()
        for i in range(4100):
            hub.emit("progress", text=f"p{i}")
        hub.emit("answer", text="kept")
        self.assertEqual(hub.events[0]["text"], "")
        self.assertEqual(hub.events[100]["text"], "")
        self.assertEqual(hub.events[101]["text"], "p101")
        self.assertEqual(hub._trimmed, 101)
        self.assertEqual(hub.events[-1]["n"], 4101)

    def test_a_bad_port_is_a_message_not_a_traceback(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(gnoc_gui.main(["--no-window", "--port"]), 2)
            self.assertEqual(gnoc_gui.main(["--no-window", "--port", "http"]), 2)
            self.assertEqual(gnoc_gui.main(["--no-window", "--port", "70000"]), 2)
        self.assertIn("--port needs a number", err.getvalue())


class CloudKeyIsNotLost(unittest.TestCase):
    """A key that fails its check is taken back out: the key that worked before stays, or none stays."""

    def setUp(self):
        import tempfile
        import gnoc_cloud
        self.c = gnoc_cloud
        self.dir = tempfile.mkdtemp()
        self.saved = (gnoc_cloud.SECRETS, gnoc_cloud.check, os.environ.get("ANTHROPIC_API_KEY"))
        gnoc_cloud.SECRETS = os.path.join(self.dir, "secrets.env")
        os.environ.pop("ANTHROPIC_API_KEY", None)
        gnoc_cloud.check = lambda provider, *a, **k: (False, "401 unauthorized")
        self.G = types.SimpleNamespace(set_role=lambda role, spec: self.fail("roles set after a failed check"))

    def tearDown(self):
        self.c.SECRETS, self.c.check, env = self.saved
        if env is None:
            os.environ.pop("ANTHROPIC_API_KEY", None)
        else:
            os.environ["ANTHROPIC_API_KEY"] = env

    def test_the_working_key_stays(self):
        good = "sk-ant-good-0123456789abcdef"
        self.assertTrue(self.c.save_key("anthropic", good)[0])
        with open(self.c.SECRETS) as fh:
            before = fh.read()
        ok, msg = gnoc_gui._cloud_setup(self.G, "anthropic", "sk-ant-typo-0123456789abcdef")
        self.assertFalse(ok)
        self.assertIn("did not work", msg)
        self.assertEqual(self.c.key_for("anthropic"), good)
        with open(self.c.SECRETS) as fh:
            self.assertEqual(fh.read(), before)

    def test_no_key_stays_when_there_was_none(self):
        ok, _ = gnoc_gui._cloud_setup(self.G, "anthropic", "sk-ant-typo-0123456789abcdef")
        self.assertFalse(ok)
        self.assertEqual(self.c.key_for("anthropic"), "")
        self.assertFalse(os.path.exists(self.c.SECRETS))

    def test_a_key_from_the_environment_is_not_written_to_disk(self):
        os.environ["ANTHROPIC_API_KEY"] = "sk-ant-from-env-0123456789abcdef"
        gnoc_gui._cloud_setup(self.G, "anthropic", "sk-ant-typo-0123456789abcdef")
        self.assertEqual(os.environ["ANTHROPIC_API_KEY"], "sk-ant-from-env-0123456789abcdef")
        self.assertFalse(os.path.exists(self.c.SECRETS))

    def test_a_working_key_is_kept(self):
        self.c.check = lambda provider, *a, **k: (True, "ok")
        roles = {}
        G = types.SimpleNamespace(set_role=lambda role, spec: roles.__setitem__(role, spec))
        ok, _ = gnoc_gui._cloud_setup(G, "anthropic", "sk-ant-good-0123456789abcdef")
        self.assertTrue(ok)
        self.assertEqual(self.c.key_for("anthropic"), "sk-ant-good-0123456789abcdef")
        self.assertEqual(set(roles), {"lead", "worker"})


if __name__ == "__main__":
    unittest.main()
