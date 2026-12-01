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
    def __init__(self):
        self.s = {"history": []}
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


class TheWindowsPage(unittest.TestCase):
    def test_info_lists_models_folder_and_saved_conversations(self):
        hub = fake_hub()
        hub.G.role_spec = lambda r: "lead-model" if r == "lead" else "worker-model"
        hub.G.WS, hub.G._ACTIVE_ROOT = HERE, [None]
        hub.G.list_sessions = lambda n=15: [{"sid": "s1", "title": "first \x1b[31mred\x1b[0m", "n": 4, "updated": "2026-12-01T10:00"},
                                            {"sid": "s2", "title": "empty", "n": 0, "updated": ""}]
        hub._load = lambda: hub.agent
        got = hub.info()
        self.assertEqual((got["model"], got["worker"], got["code"]), ("lead-model", "worker-model", False))
        self.assertEqual([s["sid"] for s in got["sessions"]], ["s1"])   # a conversation with no messages is not listed
        self.assertEqual(got["sessions"][0]["title"], "first red")       # terminal colours dropped

    def test_info_survives_a_missing_agent(self):
        hub = gnoc_gui.Hub()
        hub._load = lambda: (_ for _ in ()).throw(RuntimeError("no model"))
        self.assertEqual(hub.info()["sessions"], [])

    def test_transcript_keeps_only_what_was_said(self):
        hub = fake_hub()
        hub.G._own_text = lambda c: "" if c.startswith("[harness]") else c
        hub.agent.s["history"] = [{"role": "system", "content": "rules"}, {"role": "user", "content": "hello"},
                                  {"role": "assistant", "content": "", "tool_calls": [{}]},
                                  {"role": "assistant", "content": "calling", "tool_calls": [{}]},
                                  {"role": "tool", "content": "output"}, {"role": "user", "content": "[harness] tests failed"},
                                  {"role": "assistant", "content": "hi there"}]
        hub._emit_transcript()
        ev = wait_for(hub, "transcript")
        self.assertEqual(ev["messages"], [{"role": "user", "text": "hello"}, {"role": "assistant", "text": "hi there"}])

    def test_new_chat_sends_an_empty_transcript(self):
        hub = fake_hub()
        hub.G.WS, hub.G._ACTIVE_ROOT = HERE, [None]
        hub.submit("/new")
        self.assertEqual(wait_for(hub, "transcript")["messages"], [])

    def test_first_load_does_not_leave_the_page_busy(self):
        hub = gnoc_gui.Hub()
        hub.G = None
        fake_g = types.SimpleNamespace(WS=HERE, Agent=lambda interactive=False: FakeAgent())
        sys.modules["gnoc_agent"] = fake_g
        gw = types.ModuleType("gnoc_gateway")
        gw.runner = types.SimpleNamespace(configure=lambda *a: None)
        saved = {k: sys.modules.get(k) for k in ("gnoc_gateway", "gnoc_gateway.runner")}
        sys.modules["gnoc_gateway"], sys.modules["gnoc_gateway.runner"] = gw, gw.runner
        try:
            hub._load()
        finally:
            del sys.modules["gnoc_agent"]
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        states = [e["busy"] for e in hub.events if e["kind"] == "status"]
        self.assertEqual(states, [True, False])

    def test_the_page_is_one_file_with_one_script_and_no_inline_handlers(self):
        import re
        self.assertEqual(gnoc_gui.PAGE.count("<script"), 1)
        self.assertIn("__TOKEN__", gnoc_gui.PAGE)
        self.assertFalse(re.search(r"\son[a-z]+=\"", gnoc_gui.PAGE.split("<script")[0]))
        self.assertNotRegex(gnoc_gui.PAGE, r"(src|href)=\"(https?:)?//(?!console|platform|aistudio)")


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

    def test_info_needs_the_token(self):
        self.assertEqual(self.req("/api/info")[0], 403)
        self.cls_info = self.req("/api/info", token=self.token, host="evil.example")[0]
        self.assertEqual(self.cls_info, 403)


if __name__ == "__main__":
    unittest.main()
