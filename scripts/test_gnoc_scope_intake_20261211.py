#!/usr/bin/env python3
"""Regressions from the 2026-12-11 Windows drive: "C:\\...\\acme-<date>.json C:\\...\\scopes_for_acme_at_<date>.csv
please intake and begin hunting" never hunted. There was no intake without bash and a platform API, so the lead
hand-wrote a markdown "workspace" into Downloads, every hunt tool refused for want of a program, typed-ahead "a"
keys were answered as chat, and every long web page failed with a cp1252 UnicodeEncodeError.
Stdlib unittest, temp dirs only, no model, no network.

    python3 -m pytest -q scripts/test_gnoc_scope_intake_20261211.py
"""
import inspect
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_hunt  # noqa: E402
import gnoc_scope_import as I  # noqa: E402
from bbtools import lib_scope  # noqa: E402

CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,\
confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
*.example.com,WILDCARD,"Main web properties, no DoS",true,true,,,,critical,,,
*.example.net,WILDCARD,,true,true,,,,critical,,,
https://example.com/exchange,URL,,true,true,,,,critical,,,
web.example.com,URL,,true,true,,,,high,,,
https://explorer.example.org/token/0x2e53,SMART_CONTRACT,,true,true,,,,critical,,,
com.example.musician,GOOGLE_PLAY_APP_ID,,false,true,,,,high,,,
Intellectual Property on Public Domains,URL,,true,true,,,,low,,,
blog.example.com,URL,third party,false,false,,,,none,,,
https://app.example.io/*,OTHER,,true,true,,,,critical,,,
"""
BURP = ('{"target":{"scope":{"advanced_mode":true,'
        '"exclude":[{"enabled":true,"host":"^status\\\\.example\\\\.com$","file":"^/.*"}],'
        '"include":[{"enabled":true,"file":"^/.*","host":"^.*\\\\.example\\\\.com$"},'
        '{"enabled":true,"file":"^/.*","host":"^shop\\\\.example\\\\.biz$"},'
        '{"enabled":true,"file":"^/api/v2.*","host":"^pay\\\\.example\\\\.biz$"},'
        '{"enabled":false,"file":"^/.*","host":"^off\\\\.example\\\\.biz$"},'
        '{"enabled":true,"file":"^/(a|b).*","host":"^odd\\\\.example\\\\.biz$"}]}}}')


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-intake-")
        self.ws = os.path.join(self.tmp, "ws")
        self.dl = os.path.join(self.tmp, "Downloads")
        os.makedirs(os.path.join(self.ws, "targets"))
        os.makedirs(self.dl)
        self.csv = os.path.join(self.dl, "scopes_for_example_at_2026-12-12_00_12_19_UTC.csv")
        self.burp = os.path.join(self.dl, "example-2026-12-12T00_12_26Z.json")
        with open(self.csv, "w", encoding="utf-8") as fh:
            fh.write(CSV)
        with open(self.burp, "w", encoding="utf-8") as fh:
            fh.write(BURP)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scope(self, name="SCOPE.txt"):
        with open(os.path.join(self.ws, "targets", "example", name), encoding="utf-8") as fh:
            return fh.read()


class IntakeFromDownloadedScopeFiles(Workspace):
    def test_both_exports_make_a_scope_the_gate_reads(self):
        handle, report, ok = I.intake(self.ws, [self.burp, self.csv])
        self.assertTrue(ok, report)
        self.assertEqual(handle, "example")
        for sub in I.SUBDIRS:
            self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", "example", sub)))
        allow = lambda h: lib_scope.program_allows(h, "example", root=self.ws)  # noqa: E731
        self.assertEqual(allow("api.example.com"), (True, "ok"))         # wildcard covers subdomains
        self.assertEqual(allow("x.example.net"), (True, "ok"))
        self.assertEqual(allow("web.example.com"), (True, "ok"))
        self.assertEqual(allow("shop.example.biz"), (True, "ok"))        # Burp-only host
        self.assertEqual(allow("status.example.com"), (False, "noscope"))  # Burp exclude, even under the wildcard
        self.assertEqual(allow("blog.example.com"), (False, "noscope"))  # not eligible for submission
        self.assertEqual(allow("evil.example.org"), (False, "not-in-scope"))
        self.assertEqual(allow("off.example.biz"), (False, "not-in-scope"))  # disabled Burp row
        self.assertEqual(allow("odd.example.biz"), (False, "not-in-scope"))  # unreadable path regex: not added
        self.assertIn("odd", report)                                      # ... and said so

    def test_exact_hosts_stay_exact_and_paths_stay_paths(self):
        I.intake(self.ws, [self.csv, self.burp])
        tokens = lib_scope.parse_scope(os.path.join(self.ws, "targets", "example", "SCOPE.txt"))
        self.assertIn("=web.example.com", tokens)     # a URL row is that host only
        self.assertIn("*.example.com", tokens)
        text = self.scope()
        self.assertRegex(text, r"URL +example\.com\t\[bounty; max=critical; PATH-ONLY: /exchange\]")
        self.assertRegex(text, r"URL +pay\.example\.biz\t\[burp-config; bounty=\?; max=\?; PATH-ONLY: /api/v2\]")
        self.assertIn("https://example.com/exchange", text.split("=== OUT OF SCOPE")[0])  # restated in the banner
        # an OTHER-typed URL is a host, "/*" is the whole host, and it says how the programme filed it
        self.assertRegex(text, r"URL +app\.example\.io\t\[bounty; max=critical\]  # filed by the programme as OTHER")

    def test_non_hosts_and_prose_stay_below_the_divider(self):
        I.intake(self.ws, [self.csv])
        above, below = self.scope().split("# === OUT OF SCOPE", 1)
        for thing in ("explorer.example.org", "com.example.musician", "Intellectual Property"):
            self.assertNotIn(thing, above)
            self.assertIn(thing, below)
        tokens = lib_scope.parse_scope(os.path.join(self.ws, "targets", "example", "SCOPE.txt"))
        self.assertFalse([t for t in tokens if "explorer" in t or "Intellectual" in t or "musician" in t])

    def test_an_existing_scope_is_never_overwritten(self):
        tdir = os.path.join(self.ws, "targets", "example")
        os.makedirs(tdir)
        with open(os.path.join(tdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("URL            hand.example.com\t[hand-curated]\n")
        _, report, ok = I.intake(self.ws, [self.csv])
        self.assertTrue(ok)
        self.assertEqual(self.scope(), "URL            hand.example.com\t[hand-curated]\n")
        self.assertIn("*.example.com", self.scope("SCOPE.txt.new"))
        self.assertIn("SCOPE.txt.new", report)

    def test_noscope_rows_are_only_ever_added(self):
        tdir = os.path.join(self.ws, "targets", "example")
        os.makedirs(tdir)
        with open(os.path.join(tdir, "NOSCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("URL            legacy.example.com\t[mine]\n")
        I.intake(self.ws, [self.burp])
        I.intake(self.ws, [self.burp])   # twice: no duplicate rows
        text = self.scope("NOSCOPE.txt")
        self.assertIn("legacy.example.com", text)
        self.assertEqual(text.count("status.example.com"), 1)

    def test_the_handle_comes_from_the_file_names_or_is_asked_for(self):
        self.assertEqual(I.handle_from_files([self.burp]), "example")
        self.assertEqual(I.handle_from_files([self.csv]), "example")
        odd = os.path.join(self.dl, "scope.csv")
        shutil.copy(self.csv, odd)
        _, report, ok = I.intake(self.ws, [odd])
        self.assertFalse(ok)
        self.assertIn("name the program", report)
        handle, _, ok = I.intake(self.ws, [odd], program="Example Corp")
        self.assertTrue(ok)
        self.assertEqual(handle, "example-corp")

    def test_a_bad_handle_or_a_missing_file_writes_nothing(self):
        for prog in ("../evil", "..", "/tmp/x"):
            _, report, ok = I.intake(self.ws, [self.csv], program=prog)
            self.assertFalse(ok, prog)
        _, report, ok = I.intake(self.ws, [os.path.join(self.dl, "nope.csv")])
        self.assertFalse(ok)
        self.assertIn("no such file", report)
        self.assertEqual(os.listdir(os.path.join(self.ws, "targets")), [])


class AChatMessageThatHandsOverScopeFiles(Workspace):
    def test_the_windows_drive_message(self):
        line = f"{self.burp}   {self.csv}      please intake and begin hunting. set up a workspace if needed"
        files, hunt, rest = I.request(line)
        self.assertEqual(set(files), {self.burp, self.csv})
        self.assertTrue(hunt)
        self.assertEqual(rest, "please intake and begin hunting. set up a workspace if needed")

    def test_windows_paths_are_found_in_the_line(self):
        line = r"C:\Users\someone\Downloads\x-2026-12-12T00_12_26Z.json  C:\Users\someone\Downloads\y.csv intake"
        found = [next(g for g in m.groups() if g) for m in I._PATHS.finditer(line)]
        self.assertEqual(found, [r"C:\Users\someone\Downloads\x-2026-12-12T00_12_26Z.json",
                                 r"C:\Users\someone\Downloads\y.csv"])

    def test_intake_without_a_hunt(self):
        files, hunt, rest = I.request(f"intake @{self.burp} but don't start hunting yet, it's late")
        self.assertEqual(files, [self.burp])
        self.assertFalse(hunt)
        self.assertIn("don't start hunting", rest)   # apostrophes are not quotes around a path

    def test_a_question_about_the_file_is_a_normal_turn(self):
        self.assertIsNone(I.request(f"what does {self.csv} say?"))
        self.assertIsNone(I.request("hunt example.com"))
        other = os.path.join(self.dl, "notes.csv")
        with open(other, "w", encoding="utf-8") as fh:
            fh.write("name,when\nx,y\n")
        self.assertIsNone(I.request(f"{other} intake this"))   # a CSV that is not a scope export

    def test_the_repl_runs_intake_then_the_hunt_loop(self):
        from gnoc_core import cli
        agent = mock.Mock()
        agent.ctx.program = None

        def fake_intake(ctx, files):
            agent.ctx.program = "example"
            return "intaken example: 3 in-scope host row(s)\nactive program -> example\n\nNext: recon"
        with mock.patch.object(G, "t_intake", fake_intake), mock.patch.object(G, "say"):
            self.assertTrue(cli.intake_then_hunt(agent, ([self.csv], True, "")))
        agent.hunt.assert_called_once_with("example", "")
        agent.hunt.reset_mock()
        with mock.patch.object(G, "t_intake", fake_intake), mock.patch.object(G, "say"):
            cli.intake_then_hunt(agent, ([self.csv], False, ""))
        agent.hunt.assert_not_called()
        with mock.patch.object(G, "t_intake", lambda ctx, files: "not run: no such file: x"), \
                mock.patch.object(G, "say"):
            self.assertFalse(cli.intake_then_hunt(agent, (["x"], True, "")))
        agent.hunt.assert_not_called()

    def test_both_entry_points_check_for_an_intake_first(self):
        from gnoc_core import cli
        src = inspect.getsource(cli.handle_line)
        self.assertLess(src.index("elif intake_req:"), src.index("elif auto_hunt_request(line):"))
        self.assertLess(src.index("else intake_request(line)"), src.index("expand_mentions(line)"))
        src = inspect.getsource(cli.repl)
        self.assertIn("handle_line(agent, line, legacy)", src)
        self.assertLess(src.index("elif intake_request(one_shot):"), src.index("elif auto_hunt_request(one_shot):"))


class AMessageThatNamesNoFile(Workspace):
    """Second Windows drive: "please begin by setting up the /targets folder and moving the scope their, then begin
    hunting the scope". No file on the line; the exports were in Downloads."""

    MSG = "please begin by setting up the /targets folder and moving the scope their, then begin hunting the scope"

    def test_the_newest_exports_are_found(self):
        files, hunt, _ = I.request(self.MSG, dirs=[self.ws, self.dl])
        self.assertEqual(set(files), {self.csv, self.burp})
        self.assertTrue(hunt)

    def test_only_the_newest_program_and_only_recent_files(self):
        old = os.path.join(self.dl, "scopes_for_oldco_at_2026-01-01_00_00_00_UTC.csv")
        shutil.copy(self.csv, old)
        os.utime(old, (1, 1))                                    # downloaded long ago: not this hunt
        newer = os.path.join(self.dl, "newco-2026-12-13T00_00_00Z.json")
        shutil.copy(self.burp, newer)
        os.utime(newer, (os.path.getmtime(self.csv) + 60,) * 2)  # the newest download names the program
        self.assertEqual(I.request(self.MSG, dirs=[self.dl])[0], [newer])
        os.remove(newer)
        self.assertNotIn(old, I.request(self.MSG, dirs=[self.dl])[0])

    def test_questions_and_other_requests_are_normal_turns(self):
        for msg in ("what is in scope for this program?", "hunt the scope", "move the button to the left",
                    "set up the targets folder"):
            got = I.request(msg, dirs=[self.dl])
            if msg == "set up the targets folder":
                self.assertIsNotNone(got)    # targets + set up: the exports are the scope to set up
            else:
                self.assertIsNone(got, msg)
        self.assertIsNone(I.request(self.MSG, dirs=[self.ws]))   # nothing downloaded: a normal turn

    def test_the_tool_finds_them_too(self):
        ctx = G.Ctx({"sid": "intake-test"})
        with mock.patch.object(G, "WS", self.ws), mock.patch.object(G, "root", lambda: self.dl), \
                mock.patch.object(I, "default_dirs", lambda cwd=None: [self.dl]), \
                mock.patch.object(G, "t_set_program", return_value="active program -> example"):
            self.assertIn("intaken example", G.t_intake(ctx))
        with mock.patch.object(G, "WS", self.ws), mock.patch.object(I, "default_dirs", lambda cwd=None: [self.ws]):
            self.assertIn("none downloaded", G.t_intake(ctx))


class APollThatNeverChangesIsALoop(unittest.TestCase):
    """Same drive: jobs(tail='3') 55 times in one turn, every answer "no jobs yet"; jobs was exempt from the
    repeat guard because polling a RUNNING job is normal."""

    def test_the_same_answer_three_times_is_refused_then_switched_off(self):
        from gnoc_core import rails
        ctx = G.Ctx({"sid": "poll"})
        for _ in range(rails.POLL_SAME_LIMIT):
            self.assertIsNone(rails._repeat_note(ctx, "jobs", {"tail": "3"}))
            rails.note_poll_result(ctx, "jobs", {"tail": "3"}, "no jobs yet")
        self.assertIn("same answer", rails._repeat_note(ctx, "jobs", {"tail": "3"}))
        self.assertIn("switched off", rails._repeat_note(ctx, "jobs", {"tail": "3"}))
        self.assertIn("jobs", ctx.s["_turn_off"])
        rails._reset_turn_rails(ctx.s)
        self.assertIsNone(rails._repeat_note(ctx, "jobs", {"tail": "3"}))

    def test_a_poll_whose_answer_moves_is_never_refused(self):
        from gnoc_core import rails
        ctx = G.Ctx({"sid": "poll"})
        for i in range(12):
            self.assertIsNone(rails._repeat_note(ctx, "jobs", {}))
            rails.note_poll_result(ctx, "jobs", {}, f"== job RUNNING line {i}")

    def test_the_result_is_counted_where_every_tool_runs(self):
        ctx = G.Ctx({"sid": "poll"})
        with mock.patch.dict(G.TOOLS, {"jobs": (lambda c, tail=15: "no jobs yet",) + tuple(G.TOOLS["jobs"][1:])}):
            for _ in range(3):
                G._exec("jobs", {"tail": "3"}, ctx)
        self.assertEqual(list(ctx.s["_poll_same"].values())[0][1], 3)


class TheHuntWorkspaceCanBeChosen(unittest.TestCase):
    """Third Windows drive: "please set up the hunt workspace in Hunting on drive B". The lead changed directory to
    B:\\ five times and asked for a skill named change_dir; nothing could move the workspace off %USERPROFILE%."""

    def setUp(self):
        import gnoc_wspointer as W
        self.W = W
        self.tmp = tempfile.mkdtemp(prefix="gnoc-wsptr-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        p = mock.patch.object(W, "data_dir", lambda: self.data)
        p.start()
        self.addCleanup(p.stop)

    def test_the_drive_sentence_names_the_folder(self):
        with mock.patch.object(self.W, "WIN", True):
            for msg in ("please set up the hunt workspace in Hunting on drive B",
                        "please set up the hunt workspace in Hunting on the B drive",
                        "use B:\\Hunting as the workspace"):
                self.assertEqual(self.W.request(msg), "B:\\Hunting", msg)
            self.assertEqual(self.W.request("make the hunting workspace at \"D:\\My Hunts\""), "D:\\My Hunts")
        for msg in ("where is the workspace?", "set up a folder for notes", "please set up the hunt"):
            self.assertIsNone(self.W.request(msg), msg)

    def test_saving_makes_the_folder_and_remembers_it(self):
        ws = os.path.join(self.tmp, "B", "Hunting")
        ok, msg = self.W.save(ws, current=os.path.join(self.tmp, "old"))
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.isdir(os.path.join(ws, "targets")))
        self.assertEqual(self.W.saved(), ws)
        self.assertIn("next time gnoc starts", msg)
        self.assertIn("already", self.W.save(ws, current=ws)[1])

    def test_a_whole_drive_or_a_file_is_refused(self):
        ok, msg = self.W.save("/", current="")
        self.assertFalse(ok)
        self.assertIn("whole drive", msg)
        f = os.path.join(self.tmp, "afile")
        open(f, "w").close()
        self.assertFalse(self.W.save(f)[0])
        self.assertEqual(self.W.saved(), "")

    def test_the_launcher_starts_in_the_saved_workspace(self):
        import importlib.util
        lp = os.path.join(HERE, "gnoc_release_files", "gnoc-launcher.py")
        if not os.path.isfile(lp):
            lp = os.path.join(os.path.dirname(HERE), "gnoc-launcher.py")
        spec = importlib.util.spec_from_file_location("gnoc_launcher_under_test", lp)
        L = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(L)
        ws = os.path.join(self.tmp, "hunts")
        self.W.save(ws)
        env = {k: v for k, v in os.environ.items() if k not in ("GNOC_WORKSPACE", "GNOC_WORKSPACE_FROM")}
        with mock.patch.object(L, "DATA", self.data), mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(L.choose_workspace(), ws)
            self.assertEqual(os.environ["GNOC_WORKSPACE_FROM"], "saved")
        with mock.patch.object(L, "DATA", self.data), mock.patch.dict(os.environ, dict(env, GNOC_WORKSPACE="/x"),
                                                                       clear=True):
            self.assertEqual(L.choose_workspace(), "/x")       # the environment still wins
            self.assertEqual(os.environ["GNOC_WORKSPACE_FROM"], "env")
        shutil.rmtree(ws)
        with mock.patch.object(L, "DATA", self.data), mock.patch.dict(os.environ, env, clear=True):
            self.assertTrue(L.choose_workspace().endswith(".gnoc"))   # a folder that is gone falls back

    def test_the_posix_launcher_reads_it_too(self):
        lp = os.path.join(HERE, "gnoc_release_files", "gnoc-launcher")
        if not os.path.isfile(lp):
            lp = os.path.join(os.path.dirname(HERE), "gnoc-launcher")
        with open(lp, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('"$HOME/.local/share/gnoc-chat/workspace"', src)
        self.assertLess(src.index("saved_ws="), src.index(': "${GNOC_WORKSPACE:=$HOME/.gnoc}"'))

    def test_the_chat_and_the_model_can_set_it(self):
        from gnoc_core import cli
        src = inspect.getsource(cli.handle_line)
        self.assertLess(src.index("elif ws_req:"), src.index("elif intake_req:"))
        self.assertIn("workspace", G.TOOLS)
        self.assertIn("workspace", G.HUNT_TOOLS)
        self.assertIn("workspace", G.CODE_TOOLS)
        ctx = G.Ctx({"sid": "ws"})
        self.assertIn("hunt workspace:", G.t_workspace(ctx))
        target = os.path.join(self.tmp, "fromtool")
        self.assertIn("hunt workspace ->", G.t_workspace(ctx, target))
        self.assertEqual(self.W.saved(), target)


class TheIntakeTool(Workspace):
    def test_registered_where_a_hunt_and_a_chat_can_reach_it(self):
        self.assertIn("intake", G.TOOLS)
        self.assertIn("intake", G.HUNT_TOOLS)
        self.assertIn("intake", G.CODE_TOOLS)
        self.assertIn("intake", G.ACTING_TOOLS)   # it writes files: asked for like any other write

    def test_it_intakes_then_sets_the_program(self):
        ctx = G.Ctx({"sid": "intake-test"})
        with mock.patch.object(G, "WS", self.ws), \
                mock.patch.object(G, "t_set_program", return_value="active program -> example\nScope rows:") as sp:
            out = G.t_intake(ctx, f"{self.csv}, {self.burp}")
        sp.assert_called_once_with(ctx, "example")
        self.assertIn("intaken example", out)
        self.assertIn("recon", out)
        self.assertTrue(os.path.isfile(os.path.join(self.ws, "targets", "example", "SCOPE.txt")))

    def test_set_program_points_at_the_intake_tool(self):
        ctx = G.Ctx({"sid": "intake-test"})
        with mock.patch.object(G, "WS", self.ws):
            out = G.t_set_program(ctx, "nothere")
        self.assertIn("the intake tool", out)


class ADomainNamesItsProgram(Workspace):
    def test_acme_dot_com_is_the_acme_program(self):
        I.intake(self.ws, [self.csv])
        with mock.patch.object(G, "WS", self.ws):
            self.assertEqual(G.resolve_program("example.com"), "example")
            self.assertEqual(G.resolve_program("www.example.com"), "example")
            self.assertEqual(G.resolve_program("example.com", strict=True), "example")
            self.assertIsNone(G.resolve_program("example.md", strict=True))   # a file name is not a site
            self.assertEqual(G._goal_program("continue hunting example.com until we have a high CVSS report"),
                             "example")


class AFreshProgramStartsWithRecon(Workspace):
    def directive(self, peek=False):
        with mock.patch.object(gnoc_hunt, "WS", self.ws):
            return gnoc_hunt.directive("example", peek=peek)

    def test_recon_then_inventory_then_comprehend(self):
        I.intake(self.ws, [self.csv])
        first = self.directive(peek=True)
        self.assertIn("PHASE RECON", first)
        self.assertIn("recon(domain='example.com')", first)
        self.assertIn("host_sweep", first)
        self.assertLess(first.index("RECON:"), first.index("INVENTORY:"))
        os.makedirs(os.path.join(self.ws, "targets", "example", "recon", "gnoc-1"), exist_ok=True)
        with open(os.path.join(self.ws, "targets", "example", "recon", "gnoc-1", "in-scope.txt"), "w") as fh:
            fh.write("api.example.com\n")
        self.assertIn("PHASE COMPREHEND", self.directive(peek=True))

    def test_recon_is_capped_and_peek_spends_nothing(self):
        I.intake(self.ws, [self.csv])
        for _ in range(3):
            self.directive(peek=True)
        with mock.patch.object(gnoc_hunt, "WS", self.ws):
            self.assertFalse(gnoc_hunt.load("example").get("recon_turns"))
        for _ in range(gnoc_hunt.RECON_TURNS):
            self.assertIn("PHASE RECON", self.directive())
        # recon that wrote nothing (no tools, every log down) does not hold the hunt there for ever
        self.assertIn("PHASE COMPREHEND", self.directive())

    def test_an_exact_host_program_gets_inventory_without_recon(self):
        tdir = os.path.join(self.ws, "targets", "example")
        os.makedirs(tdir)
        with open(os.path.join(tdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("URL            api.example.com\t[bounty; max=critical]\n")
        d = self.directive(peek=True)
        self.assertIn("PHASE RECON", d)
        self.assertNotIn("recon(domain=", d)
        self.assertIn("host_sweep over the in-scope hosts of the program: api.example.com", d)


class WindowsTextIsUtf8(unittest.TestCase):
    def test_a_long_tool_output_is_written_as_utf8(self):
        from gnoc_core import paths
        tmp = tempfile.mkdtemp(prefix="gnoc-spill-")
        self.addCleanup(shutil.rmtree, tmp, True)
        real_open, seen = open, []

        def spy(path, mode="r", *a, **kw):
            if "w" in mode and str(path).endswith(".tmp"):
                seen.append(kw.get("encoding"))
            return real_open(path, mode, *a, **kw)
        with mock.patch.object(paths.STATE, "out_dir", tmp), mock.patch.object(paths.STATE, "ws", tmp), \
                mock.patch("builtins.open", spy):
            out = paths._spill("→ " * (paths.TOOL_CHARS + 10), "web")
        self.assertEqual(seen, ["utf-8"])
        self.assertIn("full output", out)

    def test_gnoc_runs_in_utf8_mode_on_windows(self):
        with open(os.path.join(HERE, "gnoc"), encoding="utf-8") as fh:
            src = fh.read()
        head = src[:src.index("import gnoc_compat")]
        self.assertRegex(head, r'if \(os\.name == "nt" and __name__ == "__main__" and not sys\.flags\.utf8_mode')
        self.assertIn('"-X", "utf8"', head)
        # the source tree keeps it with the release templates; a release has it at the top
        for p in (os.path.join(HERE, "gnoc_release_files", "gnoc-launcher.py"),
                  os.path.join(os.path.dirname(HERE), "gnoc-launcher.py")):
            if os.path.isfile(p):
                break
        with open(p, encoding="utf-8") as fh:
            launcher = fh.read()
        main = launcher[launcher.index("def main(argv):"):]
        self.assertLess(main.index('os.environ.setdefault("PYTHONUTF8", "1")'), main.index("target = "))


class AStrayApprovalKeyIsNotAMessage(unittest.TestCase):
    def test_typed_ahead_a_is_dropped(self):
        from gnoc_core import cli
        src = inspect.getsource(cli.repl)
        block = src[src.index("line = staged.strip()"):src.index("say(echo_prompt(prompt_for(), line))")]
        self.assertIn('re.fullmatch(r"[aA]{1,4}", line)', block)
        self.assertIn("continue", block)


if __name__ == "__main__":
    unittest.main()
