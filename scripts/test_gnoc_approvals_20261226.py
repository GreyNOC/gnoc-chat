"""When auto-approve is on, a hunt does not stop to ask, however it was switched on.

Customers, 2026-12-26: container hunts kept asking under -s-p. The image's config and layers are target data, and after
reading any of it -s-p, "hunt X on auto", /mission <target> and an [a]uto answer all went back to asking for every
step; only /approvals off, /auto on and /redteam did not. A delegated helper asked even under /approvals off.
"""
import contextlib
import inspect
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402

IMG = "registry.test/acme/app:1"
STEPS = [("bash", {"command": c}) for c in (
    f"docker pull {IMG}", f"docker save {IMG} -o a.tar", f"docker run --rm --network none {IMG} id",
    f"skopeo copy docker://{IMG} dir:x", f"crane export {IMG} x.tar", f"trivy image {IMG}", "tar xf a.tar -C x")] + [
    ("write_file", {"path": "notes.md", "content": "n"}),
    ("http_request", {"url": "https://registry.test/v2/", "method": "POST", "body": "a"})]
ALWAYS = [("bash", {"command": "git commit -m x"}), ("git", {"action": "commit", "message": "x"}),
          ("scan", {"tool": "nuclei", "url": "https://a.test"}), ("desktop", {"action": "request"}),
          ("gnoc", {"args": "stop"}), ("bash", {"command": "nmap 8.8.8.0/24"})]
SECRET = "copied-out-of-the-image-config-0123456789-abcdefghij"


class AutoApprove(unittest.TestCase):
    def setUp(self):
        self.addCleanup(G.SKIP_PERMS.__setitem__, 0, G.SKIP_PERMS[0])
        G.SKIP_PERMS[0] = False
        live = mock.patch.object(G, "repo_is_live", return_value=False)
        live.start()
        self.addCleanup(live.stop)

    @staticmethod
    def hunt(**s):
        """A session that has already read the image: tainted, with its text remembered."""
        return G.Ctx({"history": [], "_tainted": ["container_probe"], "_untrusted_text": [SECRET], **s})

    def runs(self, ctx):
        for name, args in STEPS + [("bash", {"command": f"echo {SECRET} > x"})]:
            self.assertFalse(G._needs_approval(name, args, ctx), (name, args))
        for name, args in ALWAYS:
            self.assertTrue(G._needs_approval(name, args, ctx), ("must still ask", name, args))

    def test_nothing_switched_on_still_asks(self):
        for name, args in STEPS:
            self.assertTrue(G._needs_approval(name, args, self.hunt()), (name, args))

    def test_skip_permissions(self):
        G.SKIP_PERMS[0] = True
        self.runs(self.hunt())

    def test_slash_switches(self):
        for on, off in (("/auto on", "/auto off"), ("/approvals off", "/approvals on"),
                        ("/skipperms on", "/skipperms off")):
            with self.subTest(on):
                ctx = self.hunt()
                agent = type("A", (), {"ctx": ctx, "s": ctx.s, "save": lambda self: None})()
                with contextlib.redirect_stdout(io.StringIO()):
                    G.handle_slash(agent, on, {})
                    self.runs(ctx)
                    G.handle_slash(agent, off, {})
                self.assertTrue(G._needs_approval(*STEPS[0], ctx), off)

    def test_answering_auto_covers_the_rest_of_the_session(self):
        ctx = self.hunt()
        with mock.patch.object(G, "_approve", lambda *a, **k: "a"):
            G._plan_call("write_file", {"path": "notes.md", "content": "n"}, ctx, True, None)
        self.runs(ctx)

    def test_a_helper_runs_under_the_operators_switch(self):
        self.runs(self.hunt(_child=True, approvals_off=True))

    def test_every_order_that_says_auto_sets_the_whole_switch(self):
        from gnoc_core import cli, commands, dispatch
        for mod in (cli, commands, dispatch):
            for ln in inspect.getsource(mod).splitlines():
                if '.s["auto"] = True' in ln:
                    i = inspect.getsource(mod).splitlines().index(ln)
                    near = "\n".join(inspect.getsource(mod).splitlines()[i:i + 2])
                    self.assertIn('approvals_off', near, f"{mod.__name__}: {ln.strip()} sets half of the switch")


class TheFlagReachesTheHunt(unittest.TestCase):
    """Every shell command that starts a hunt passes -s-p on, wherever it is typed."""

    def setUp(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("gnoc_cli_approvals", os.path.join(HERE, "gnoc"))
        self.C = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(self.C)

    def test_mission_and_redteam(self):
        for flag in self.C.SKIP_FLAGS:
            for args in ([IMG, "find", "secrets", flag], [flag, IMG, "find", "secrets"]):
                skip, rest = self.C._hunt_args(args)
                self.assertEqual(rest, [IMG, "find", "secrets"])
                f = self.C._parse_chat_flags(skip + ["-x", "/mission " + " ".join(rest)])
                self.assertTrue(f["skip"])
                self.assertEqual(f["message"], f"/mission {IMG} find secrets")
                f = self.C._parse_chat_flags(skip + ["--redteam"] + rest)
                self.assertTrue(f["skip"])
                self.assertEqual((f["redteam"], f["message"]), (IMG, "find secrets"))
        self.assertEqual(self.C._hunt_args([IMG]), ([], [IMG]))
        with open(os.path.join(HERE, "gnoc"), encoding="utf-8") as fh:
            src = fh.read()
        for cmd in ("mission", "redteam"):
            line = next(ln for ln in src.splitlines() if ln.strip().startswith(f'"{cmd}": lambda'))
            self.assertIn("_hunt_args(args)[0]", line)

    def test_redteam_keeps_the_flag_on_its_second_pass(self):
        seen, real = [], self.C.do_chat

        def second(args):
            seen.append(args)
            return 0
        self.C.do_chat = second
        self.assertEqual(real(["-s-p", "--redteam", IMG]), 0)
        self.assertEqual(seen, [["-s-p", "-x", f"/redteam {IMG}"]])

    def test_code_turns_on_opencodes_own_switch_only_when_asked(self):
        for flags, want in ((["-s-p"], True), ([], False)):
            calls = []
            with mock.patch.multiple(self.C, _code_update_line=lambda **k: False, _roles=lambda: {},
                                     _ensure_opencode_provider=lambda on: "p",
                                     _ensure_opencode_model=lambda p, m: None), \
                    mock.patch.object(self.C.shutil, "which", lambda n: "opencode"), \
                    mock.patch.object(self.C.subprocess, "call", lambda a, **k: calls.append(a) or 0), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.C.do_code(flags + ["--model", "m"])
            self.assertEqual(["--auto" in c for c in calls], [want])
            self.assertNotIn("-s-p", calls[0])


class UnattendedRunsStayStrict(unittest.TestCase):
    def test_a_messenger_turn_clears_both_halves(self):
        # by path: a second checkout keeps the main one first on sys.path, and `import gnoc_gateway` read that copy
        import importlib.util
        spec = importlib.util.spec_from_file_location("gateway_runner_here", os.path.join(HERE, "gnoc_gateway", "runner.py"))
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        seen = []

        class FakeAgent:
            def __init__(self, interactive=False):
                self.s = {"auto": True, "approvals_off": True}
                self.ctx = G.Ctx(self.s)

            def turn(self, text):
                seen.append(self.ctx.auto)
                self.s["auto"] = self.s["approvals_off"] = True      # a turn that switches it on
                return "ok"

        fake = type("Facade", (), {"SKIP_PERMS": [False], "Agent": FakeAgent})
        r = runner.AgentRunner(fake)
        self.assertEqual(r.turn("hi"), "ok")
        self.assertEqual({k: r.agent.s.get(k) for k in ("auto", "approvals_off")}, {"auto": False, "approvals_off": None})
        self.assertFalse(r.agent.ctx.auto)
        r.turn("again")
        self.assertEqual(seen, [False, False])

    def test_scheduled_and_batch_runs_clear_both_halves(self):
        for fn in ("gnoc_schedule.py", "gnoc_trajectories.py"):
            with open(os.path.join(HERE, fn), encoding="utf-8") as fh:
                src = fh.read()
            self.assertIn('agent.s.pop("approvals_off", None)', src[src.index('agent.s["auto"] = False'):][:120], fn)


if __name__ == "__main__":
    unittest.main()
