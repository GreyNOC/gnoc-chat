#!/usr/bin/env python3
"""2026-12-15: the internal-IP safety floor must hold for EVERY spelling libc accepts.

`ipaddress.ip_address` rejects the inet_aton numeric forms (127.1, 0177.0.0.1, 0x7f000001,
0x7f.0.0.1, 2130706433, 127.000.000.001, 0) but getaddrinfo / curl / httpx resolve them to
127.0.0.1 or 0.0.0.0. Before this fix:

  * lib_scope.program_allows() classified them by SCOPE.txt only, so an in-scope row for such a
    spelling came back (True, "ok") instead of (False, "internal-ip") - a loopback reach that the
    safety floor and the "a leg never lifts internal-ip" rule did not cover;
  * gnoc_endpoint._host_floor() accepted 127.1 / 0177.0.0.1 as an endpoint host and could mint a
    loopback engagement;
  * gnoc_secrets.reaches_gnoc_code() missed them, so the bash guard let a model reach gnoc code's
    local API on its live port through `curl http://2130706433:<port>/`;
  * gnoc_missing.bash_scope_check() allowed them when a scope row named the spelling.

    python3 -m pytest -q scripts/test_gnoc_obfuscated_ip_20261215.py
"""
import importlib
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from bbtools import lib_scope  # noqa: E402
import gnoc_endpoint  # noqa: E402
import gnoc_missing  # noqa: E402

FORMS = ("127.1", "127.0.1", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "2130706433",
         "127.000.000.001", "0")
PORT = 45123


class TheFloorHoldsForEverySpelling(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="gnoc-ip-floor-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "targets", "p"))
        # a SCOPE.txt that names every spelling on purpose: the internal floor must still win
        with open(os.path.join(self.root, "targets", "p", "SCOPE.txt"), "w") as fh:
            fh.write("".join("=" + h + "\n" for h in FORMS) + "=example.test\n")

    def test_legacy_ipv4_parser_maps_the_libc_forms(self):
        import ipaddress
        for h in FORMS:
            got = lib_scope.legacy_ipv4(h)
            self.assertIsNotNone(got, h)
            want = ipaddress.IPv4Address("0.0.0.0" if h == "0" else "127.0.0.1")
            self.assertEqual(got, want, h)
        self.assertEqual(lib_scope.legacy_ipv4("0x08080808"), ipaddress.IPv4Address("8.8.8.8"))
        self.assertIsNone(lib_scope.legacy_ipv4("example.test"))
        self.assertIsNone(lib_scope.legacy_ipv4("1234.5678"))
        self.assertIsNone(lib_scope.legacy_ipv4("::1"))

    def test_program_allows_refuses_every_spelling_as_internal_ip(self):
        for h in FORMS:
            ok, why = lib_scope.program_allows("http://" + h + "/", "p", self.root)
            self.assertFalse(ok, h)
            self.assertEqual(why, "internal-ip", h)
        # an ordinary in-scope host is still allowed
        self.assertEqual(lib_scope.program_allows("https://example.test/", "p", self.root), (True, "ok"))

    def test_endpoint_floor_refuses_a_numeric_ip_literal(self):
        for h in FORMS:
            why = gnoc_endpoint._host_floor(h)
            self.assertTrue(why, h)
            self.assertIn("IP literal", why, h)
        self.assertEqual(gnoc_endpoint._host_floor("example.test"), "")

    def test_public_bash_fallback_refuses_obfuscated_loopback_even_in_scope(self):
        client = re.compile(r"\b(curl|wget|http)\b", re.I)
        for h in ("127.1", "0177.0.0.1", "0x7f.0.0.1"):
            cmd = f"curl http://{h}:3000/x"
            why = gnoc_missing.bash_scope_check(cmd, "p", self.root, client,
                                                lib_scope.program_allows, lib_scope.extract_host)
            self.assertTrue(why, cmd)
            self.assertIn("internal-ip", why, cmd)
        # canonical loopback is still the allowed local dev-server case
        self.assertIsNone(gnoc_missing.bash_scope_check(
            "curl http://127.0.0.1:3000/x", "p", self.root, client,
            lib_scope.program_allows, lib_scope.extract_host))


class _Server(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="gnoc-code-home-ip-")
        self.addCleanup(shutil.rmtree, self.home, True)
        with open(os.path.join(self.home, "server.json"), "w") as fh:
            json.dump({"pid": 1, "port": PORT, "token": "Zq3" + "k" * 40}, fh)
        env = mock.patch.dict(os.environ, {"GNOC_CODE_HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        import gnoc_secrets
        self.S = importlib.reload(gnoc_secrets)
        self.addCleanup(lambda: importlib.reload(gnoc_secrets))


class NothingReachesGnocCodeThroughAnotherSpelling(_Server):
    def test_obfuscated_loopback_at_the_live_port_is_refused(self):
        for h in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1", "0x7f.0.0.1",
                  "[::ffff:127.0.0.1]", "[0:0:0:0:0:0:0:1]", "localhost.", "0"):
            for cmd in (f"curl -s http://{h}:{PORT}/api/state",
                        f"wget -qO- http://{h}:{PORT}/api/auth",
                        f"python3 -c \"import urllib.request as u; u.urlopen('http://{h}:{PORT}/x')\""):
                self.assertTrue(self.S.reaches_gnoc_code(cmd), cmd)
                self.assertTrue(self.S.shell_reads_secret(cmd), cmd)

    def test_other_ports_and_remote_hosts_stay_open(self):
        for cmd in ("curl http://127.1:3000/", f"curl http://127.0.0.1:{PORT}1/",
                    f"curl http://example.com:{PORT}/", "curl http://2130706434:3000/",
                    "npm run dev"):
            self.assertFalse(self.S.reaches_gnoc_code(cmd), cmd)
            self.assertFalse(self.S.shell_reads_secret(cmd), cmd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
