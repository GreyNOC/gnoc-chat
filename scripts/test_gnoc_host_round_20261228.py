"""/hunt runs recon in code and works through the live hosts of a target one at a time (2026-12-28).

A customer asked whether /hunt moves on to the subdomains by itself. It left that to the model. These tests pin the
order, the moves, what is said about a host nobody tested, and the real hunt loop with the network and model replaced.
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_hunt as H  # noqa: E402
from gnoc_core import hostround as R  # noqa: E402

MAIN = "round-demo.net"
API, WWW, OLD = "api." + MAIN, "www." + MAIN, "old." + MAIN


def sweep_text(up, down=()):
    return "\n".join(["HOST SWEEP demo GET /: 3 host(s) answered the sender, 0 refused by the gate"]
                     + [f"{h:48} {{'status': 200, 'headers': {{'server': 'nginx'}}" for h in up]
                     + [f"{h:48} FAILED: HostUnreachable: timed out after 15s" for h in down]
                     + ["Next: pick the hosts that answered with an app"])


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-round-"), ".gnoc")
        os.makedirs(os.path.join(self.ws, "targets"))
        for mod in (G, E, H):
            p = mock.patch.object(mod, "WS", self.ws)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, os.path.dirname(self.ws), True)
        self.said, self.swept, self.mined = [], [], []
        self.up = {MAIN, API, WWW}

    def endpoint(self, subs=(WWW, OLD, API), line=""):
        got = E.authorize("https://" + MAIN + "/", line=line or "hunt " + MAIN, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.p = got["program"]
        if subs:
            self.adopt(subs)
        return self.p

    def adopt(self, subs):
        res = E.adopt_subdomains(self.p, list(subs), self.ws,
                                 resolve=lambda names, *a: {n: {"ips": ["93.184.216.34"], "cname": ""} for n in names})
        if len(res["added"]) != len(subs):      # the resolver's shape is gnoc_endpoint's business, not this test's
            data = E.profile(self.p, self.ws)
            E._save_adopted(self.p, self.ws, data, list(subs), "recon")

    def sweep(self, hosts):
        self.swept.append(list(hosts))
        return sweep_text([h for h in hosts if h in self.up], [h for h in hosts if h not in self.up])

    def step(self, goal=""):
        return R.step(self.p, goal, self.said.append, self.sweep, self.mined.append)

    def ideas(self, host, *statuses, **kw):
        def add(d):
            for s in statuses:
                n = len(d["hypotheses"]) + 1
                d["hypotheses"].append({"id": f"H{n}", "title": "t", "violation": "GET /v1/orders", "assumption": "a",
                                        "prediction": "p", "status": s, "crown": "ato", "probes": 9, "evidence": [],
                                        "host": host, **kw})
        H.modify(self.p, add)

    def close_all(self):
        H.modify(self.p, lambda d: [h.update(status="dead") for h in d["hypotheses"]])


class Order(Base):
    def test_the_named_host_first_then_applications_and_silent_hosts_never(self):
        self.endpoint()
        seen = []
        while True:
            host = self.step()
            if not host:
                break
            seen.append(host)
            self.assertEqual(self.step(), host, "it stays until the host is dry")
            self.ideas(host, "dead", "dead", "unfired")
        self.assertEqual(seen, [MAIN, API, WWW])
        self.assertEqual(self.mined, [f"https://{h}/" for h in seen])
        self.assertEqual(len(self.swept), 1)
        self.assertTrue(any("host 2 of 3: " + API in s for s in self.said), self.said)
        self.assertEqual(sum("every live host has had its turn" in s for s in self.said), 1)
        self.assertEqual(self.step(), "")
        self.assertEqual(R.summary(self.p), "3 done, 1 did not answer")

    def test_an_open_idea_or_a_lead_keeps_the_host(self):
        self.endpoint()
        self.assertEqual(self.step(), MAIN)
        self.ideas(MAIN, "dead", "dead", "dead", "open")
        self.assertEqual(self.step(), MAIN)
        self.close_all()
        self.ideas(MAIN, "lead")
        for _ in range(R.MAX_TURNS + 1):
            R.tick(self.p, MAIN, "PROBE")
        self.assertEqual(self.step(), MAIN)
        H.modify(self.p, lambda d: d["hypotheses"][-1].update(escalation="exhausted"))
        self.assertEqual(self.step(), API)

    def test_turns_without_an_idea_move_on_and_say_it_was_not_tested(self):
        self.endpoint()
        self.step()
        for _ in range(R.DRY_TURNS):
            R.tick(self.p, MAIN, "ESCALATE")          # not a turn on this host
            R.tick(self.p, MAIN, "PROBE", tools=0)    # nothing was called
        self.assertEqual(self.step(), MAIN)
        for _ in range(R.DRY_TURNS):
            R.tick(self.p, MAIN, "HYPOTHESIZE")
        self.assertEqual(self.step(), API)
        self.assertTrue(any("NOT tested" in s for s in self.said), self.said)

    def test_one_host_cannot_hold_the_hunt_for_ever(self):
        self.endpoint()
        self.step()
        self.ideas(MAIN, "probing")
        for _ in range(R.MAX_TURNS):
            R.tick(self.p, MAIN, "PROBE")
        self.assertEqual(self.step(), API)
        self.assertEqual(H.load(self.p)["hypotheses"][0]["status"], "probing", "its idea is left open, not killed")

    def test_the_state_survives_a_restart_and_a_late_host_joins(self):
        self.endpoint(subs=(API,))
        self.step()
        self.ideas(MAIN, "dead", "dead", "dead")
        self.assertEqual(self.step(), API)
        self.assertEqual(self.step(), API)
        self.ideas(API, "dead", "dead", "dead")
        self.assertEqual(self.step(), "")
        self.adopt((WWW,))
        self.assertEqual(self.step(), WWW)
        self.assertEqual(self.swept, [[MAIN, API], [WWW]])

    def test_no_order_for_one_host_and_none_when_nothing_answers(self):
        self.endpoint(subs=())
        self.assertEqual(self.step(), "")
        self.assertEqual(self.swept, [])
        self.adopt((API,))
        self.up = set()
        self.assertEqual((self.step(), self.step()), ("", ""))
        self.assertEqual(len(self.swept), 1, "a sweep nobody answered is not repeated every turn")
        self.assertEqual(R.summary(self.p), "", "our own dead connection writes no host off")

    def test_a_goal_that_names_one_host_stays_there(self):
        self.endpoint()
        self.assertEqual(self.step("hunt https://" + MAIN + "/ and test " + API), API)
        self.assertEqual(self.swept, [])
        self.assertEqual(self.step("hunt https://" + MAIN + "/"), MAIN)

    def test_an_idea_belongs_to_the_host_its_request_names(self):
        self.endpoint()
        self.step()
        self.ideas(None, "open", violation=f"GET https://{API}/v1/orders?id=2 as A")
        self.ideas(None, "open", routes={WWW + "/a": {"200:1": 1}})
        self.ideas(None, "open")
        self.step()
        self.assertEqual([h["host"] for h in H.load(self.p)["hypotheses"]], [API, WWW, MAIN])

    def test_a_host_outside_the_scope_is_never_offered(self):
        self.endpoint()
        run = os.path.join(self.ws, "targets", self.p, "recon", "gnoc-1")
        os.makedirs(run)
        with open(os.path.join(run, "in-scope.txt"), "w") as fh:
            fh.write("elsewhere-demo.org\n" + API + "\n")
        self.assertEqual(R.candidates(self.p), [MAIN, API, WWW, OLD])


class Directive(Base):
    def test_the_focus_picks_the_idea_and_asks_for_one_when_the_host_has_none(self):
        self.endpoint()
        H.modify(self.p, lambda d: (d["model"].update(boundaries=["B1: x"]), d.update(recon_turns=2)))
        self.ideas(MAIN, "open", "open", "open")
        got = H.directive(self.p, briefed=True, peek=True, focus=API)
        self.assertIn("PHASE HYPOTHESIZE", got)
        self.assertIn(f"HOST FOR THIS TURN: {API}", got)
        self.assertIn(f"focus='{API}'", got)
        self.ideas(API, "open")
        self.assertIn("PHASE PROBE H4", H.directive(self.p, briefed=True, peek=True, focus=API))
        self.assertEqual([i for i, _ in H.probe_briefs(self.p, 3, API)], ["H4"])
        plain = H.directive(self.p, briefed=True, peek=True)
        self.assertIn("PHASE PROBE", plain)
        self.assertNotIn("HOST FOR THIS TURN", plain)


class Loop(Base):
    """Agent.hunt itself. Only the network tools and the model are replaced."""

    def hunt(self, turns, recon=None, goal=""):
        prompts, calls = [], []
        test = self

        class Fake(G.Agent):
            def __init__(self):                       # no session file, no screen
                self.s = {"program": test.p, "hunt_fanout": False}
                self.ctx, self.interactive, self.interrupted = G.Ctx(self.s), False, False

            def save(self, *a, **k):
                pass

            def turn(self, prompt, *a, **k):
                prompts.append(prompt)
                self.s["_turn_tools_last"] = 1
                self.s.setdefault("briefed", {})[test.p] = True
                return turns(len(prompts))

        def fake_recon(ctx, domain, program=None, crawl=None):
            calls.append(domain)
            return (recon or (lambda: ""))()
        tools = dict(G.TOOLS)
        tools["recon"] = (fake_recon,) + tuple(tools["recon"][1:])
        with mock.patch.object(G, "TOOLS", tools), \
                mock.patch.object(G, "t_host_sweep", lambda ctx, hosts, program=None: self.sweep(hosts)), \
                mock.patch.object(G, "t_js_mine", lambda ctx, url, program=None: self.mined.append(url) or ""), \
                mock.patch.object(G, "say", lambda *a, **k: self.said.append(" ".join(map(str, a)))):
            Fake().hunt(None, goal)
        return prompts, calls

    def test_recon_runs_before_the_model_and_the_hunt_moves_to_the_next_host(self):
        self.endpoint(subs=())

        def recon():
            self.adopt((API, OLD))
            return "scope: 2 subdomain(s) found by recon"

        def turns(n):
            if n == 2:
                self.ideas(MAIN, "dead", "dead", "dead")
            return "NEEDS: stop here" if n == 3 else f"did step {n}\nNEXT: step {n + 1}"
        prompts, calls = self.hunt(turns, recon)
        self.assertEqual(calls, [MAIN])
        self.assertEqual(sorted(self.swept[0]), sorted([MAIN, API, OLD]))
        self.assertNotIn("PHASE RECON", "".join(prompts))
        self.assertIn(f"HOST FOR THIS TURN: {MAIN}", prompts[0])
        self.assertIn(f"HOST FOR THIS TURN: {API}", prompts[2])
        self.assertTrue(any("hosts: 1 done, 1 being tested, 1 did not answer" in s for s in self.said), self.said)

    def test_when_no_host_answers_the_model_still_gets_the_recon_turn(self):
        self.endpoint(subs=())
        self.up = set()
        prompts, _ = self.hunt(lambda n: "NEEDS: stop here")
        self.assertIn("PHASE RECON", prompts[0])

    def test_a_fault_in_the_order_does_not_stop_the_hunt(self):
        self.endpoint()
        with mock.patch.object(R, "step", side_effect=RuntimeError("boom")):
            prompts, _ = self.hunt(lambda n: "NEEDS: stop here")
        self.assertEqual(len(prompts), 1)
        self.assertNotIn("HOST FOR THIS TURN", prompts[0])

    def test_someones_own_inventory_notes_are_kept(self):
        self.endpoint(subs=())
        rdir = os.path.join(self.ws, "targets", self.p, "recon")
        os.makedirs(rdir, exist_ok=True)
        with open(os.path.join(rdir, "INVENTORY.md"), "w") as fh:
            fh.write("my notes\n")
        self.hunt(lambda n: "NEEDS: stop here")
        kept = [f for f in os.listdir(rdir) if f.startswith("INVENTORY.") and f != "INVENTORY.md"]
        self.assertEqual(len(kept), 1)
        with open(os.path.join(rdir, kept[0])) as fh:
            self.assertEqual(fh.read(), "my notes\n")


if __name__ == "__main__":
    unittest.main()
