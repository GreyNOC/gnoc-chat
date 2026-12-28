"""`gnoc chat -s-p` runs a scanner without asking when every target is in the active hunt's scope, 10 a minute at most.

A customer started with -s-p and was still asked for each scanner (2026-12-28). Everything that cannot be read off the
command text still asks, and so does every scanner without -s-p. No command is run here.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_scan as S  # noqa: E402
from bbtools import lib_scope  # noqa: E402

IN = "app.example.com"
OUT = "other.example.org"


def _allows(target, program, *a, **k):
    host = lib_scope.extract_host(target or "")
    return (host == IN and program == "demo", "test")


class Base(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(lib_scope, "program_allows", _allows),
                  mock.patch.object(S, "scanner_ban", lambda program: [])):
            p.start()
            self.addCleanup(p.stop)
        was = G.SKIP_PERMS[0]
        self.addCleanup(lambda: G.SKIP_PERMS.__setitem__(0, was))
        G.SKIP_PERMS[0] = True

    def asks(self, command, name="bash", **s):
        return G._approval_required(name, {"command": command}, G.Ctx({"program": "demo", **s}))


class Clearance(Base):
    def test_in_scope_scans_run(self):
        for cmd in (f"nmap -sV -p 80,443 {IN}", f"nmap -p- -T4 {IN} -oN out.txt", f"httpx -u https://{IN}",
                    f"ffuf -u https://{IN}/FUZZ -w /usr/share/w.txt -mc 200,301 -t 10",
                    f"nuclei -u https://{IN} -severity high,critical", f"sqlmap -u 'https://{IN}/a?x=1&y=2' --batch",
                    f"ffuf -u https://{IN}/FUZZ -w w.txt -H 'Cookie: a=b'", f"katana -u https://{IN} -fs fqdn",
                    f"nmap {IN} 2>&1 | tee out.txt", f"cd /tmp && timeout 60 nmap {IN} > out.txt"):
            self.assertFalse(self.asks(cmd), cmd)
            self.assertFalse(self.asks(cmd, name="bg"), cmd)
            self.assertFalse(self.asks(cmd, _tainted=["http_request"]), cmd)

    def test_anything_else_still_asks(self):
        for cmd in (f"nmap {OUT}", f"nmap {IN} {OUT}", f"nmap {IN}; nmap {OUT}", f"nmap {IN}\nnmap {OUT}",
                    f"nmap {IN} 10.0.0.0/24", f"nmap {IN} 10.0.0-255.1", f"nmap {IN} 2130706433", f"nmap {IN} intranet",
                    f"nmap {IN} $T", f"nmap {IN} $(cat t)", f"nmap {IN} `cat t`", "nmap -iL t.txt", f"nmap {IN} -iL t.txt",
                    f"nmap -iR 10 {IN}", "cat hosts.txt | httpx", "nuclei -l hosts.txt", f"nuclei -u https://{IN} -l h.txt",
                    f"nmap --script=dos {IN}", f"sqlmap -u https://{IN}/?a=1 --dump", f"sqlmap -u https://{IN}/ --os-shell",
                    f"sqlmap -uhttps://{OUT}/ -u https://{IN}/", f"httpx --url=https://{OUT} -u https://{IN}",
                    f"ffuf -u https://{IN}/ -H 'Host: {OUT}'", f"ffuf -x http://{OUT}:8080 -u https://{IN}/FUZZ",
                    f"hydra -l a -P p.txt {IN}", f"hping3 --flood {IN}", f"katana -u https://{IN}",
                    f"nmap {IN} && echo 'x", f"nmap {IN} <(nmap {OUT})", f"nmap {{{IN},{OUT}}}", f"nmap {IN}\\\n {OUT}",
                    f"nmap {IN} > a.txt {OUT}", f"nmap {IN} --proxies http://{OUT}", "nmap"):
            self.assertTrue(self.asks(cmd), cmd)

    def test_only_with_skip_permissions_a_program_and_no_ban(self):
        cmd = f"nmap {IN}"
        G.SKIP_PERMS[0] = False
        self.assertTrue(self.asks(cmd))
        self.assertTrue(self.asks(cmd, auto=True, approvals_off=True))
        G.SKIP_PERMS[0] = True
        self.assertTrue(self.asks(cmd, program=None))
        with mock.patch.object(S, "scanner_ban", lambda program: ["no automated scanning"]):
            self.assertTrue(self.asks(cmd))
        self.assertTrue(self.asks(f"nmap {IN} && git commit -m x"))

    def test_the_scan_tool(self):
        ctx = G.Ctx({"program": "demo"})
        self.assertFalse(G._approval_required("scan", {"tool": "nuclei", "url": f"https://{IN}"}, ctx))
        self.assertTrue(G._approval_required("scan", {"tool": "nuclei", "url": f"https://{OUT}"}, ctx))
        self.assertTrue(G._approval_required("scan", {"tool": "nuclei", "url": f"https://{IN}", "program": "x"}, ctx))
        G.SKIP_PERMS[0] = False
        self.assertTrue(G._approval_required("scan", {"tool": "nuclei", "url": f"https://{IN}"}, ctx))


class Limit(unittest.TestCase):
    def setUp(self):
        S._RUNS.clear()
        self.addCleanup(S._RUNS.clear)
        self.now = 1000.0

    def _sleep(self, s):
        self.now += s

    def take(self, n=1, stop=None):
        return S.take_slot(n, stop=stop, clock=lambda: self.now, sleep=self._sleep)

    def test_the_eleventh_waits_for_the_first_to_age_out(self):
        for _ in range(10):
            self.assertEqual(self.take(), "")
        self.assertEqual(self.now, 1000.0)
        self.assertEqual(self.take(), "")
        self.assertGreaterEqual(self.now, 1060.0)

    def test_too_many_in_one_line_is_refused_and_a_stop_ends_the_wait(self):
        self.assertIn("refused", self.take(11))
        self.assertEqual(self.take(10), "")
        self.assertIn("stopped", self.take(1, stop=lambda: True))
        self.assertEqual(len(S._RUNS), 10)

    def test_the_shell_gate_uses_a_slot_only_for_a_scan(self):
        from gnoc_tools import proc
        ctx = G.Ctx({"program": "demo"})
        with mock.patch.dict(proc.__dict__):
            with mock.patch.object(proc, "_scan_slot", return_value="held") as slot, \
                    mock.patch.object(proc, "bind", lambda *n: tuple(
                        mock.Mock(search=lambda *a: None, shell_secret_why=lambda *a, **k: "", return_value="")
                        if x != "root" else (lambda: "/tmp") for x in n) if len(n) > 1 else (lambda: "/tmp",)):
                self.assertEqual(proc._bash_gates(ctx, f"nmap {IN} && httpx -u {IN}"), "held")
                slot.assert_called_once_with(2)
                self.assertIsNone(proc._bash_gates(ctx, "ls"))
                slot.assert_called_once()


if __name__ == "__main__":
    unittest.main()
