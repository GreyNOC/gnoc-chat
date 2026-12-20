"""QAQC 2026-12-20: regressions for the defects the pre-release review proved.

1. A help token anywhere in a `gnoc` call made it read-only, so `gnoc endpoint add <url> help` minted a scope and
   `gnoc approvals approve <id> help` self-approved with no prompt.
2. A dot segment (/acme-public/../other-bucket) matched an asset row while the client sent the collapsed path.
3. A NOSCOPE host spelled host:port or host?query passed program_allows.
4. A numeric part with more than 16 characters (leading zeros) or a hosts-file loopback name passed the loopback
   and internal-address floors.
5. A delegated child inherits the lead's approvals_off (operator's rule), but not /auto.
6. A pinned release version that was built but never packaged could not be retried.
7. A stale dist.old/ was packed into the next release.
"""
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G
from gnoc_core import shellsafe
from gnoc_tools import hunt as hunt_tools
from bbtools import lib_scope
import gnoc_assets
import gnoc_secrets


class HelpTokenIsData(unittest.TestCase):
    def test_help_only_where_gnoc_honours_it(self):
        ro = shellsafe._gnoc_args_readonly
        for args in (["help"], ["-h"], ["--help"], ["endpoint", "help"], ["asset", "-h"], ["endpoint", "list"]):
            self.assertTrue(ro(args), args)
        for args in (["endpoint", "add", "https://x.test", "help"], ["endpoint", "add", "https://x.test", "-h"],
                     ["endpoint", "revoke", "acme", "help"], ["approvals", "approve", "3", "help"],
                     ["approvals", "deny", "3", "--help"], ["asset", "bucket", "put", "s3://x", "help"]):
            self.assertFalse(ro(args), args)

    def test_bash_tool_asks_for_a_trailing_help_write(self):
        self.assertFalse(G._bash_readonly("gnoc endpoint add https://x.test help"))
        self.assertTrue(G._bash_readonly("gnoc endpoint list"))

    def test_gnoc_tool_class(self):
        self.assertEqual(hunt_tools._gnoc_class("asset help")[0], "read")
        self.assertEqual(hunt_tools._gnoc_class("asset bucket put s3://x help")[0], "write")
        self.assertEqual(hunt_tools._gnoc_class("approvals approve 3 help")[0], "control")


class ScopeFiles(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        d = os.path.join(self.root, "targets", "acme")
        os.makedirs(d)
        with open(os.path.join(d, "SCOPE.txt"), "w") as fh:
            fh.write("*.acme-corp.test\nBUCKET s3://acme-public\nREPO https://github.com/acme/app\n"
                     "CONTAINER ghcr.io/acme/app\n")
        with open(os.path.join(d, "NOSCOPE.txt"), "w") as fh:
            fh.write("payments.acme-corp.test\n")

    def allows(self, x):
        return lib_scope.program_allows(x, "acme", root=self.root)

    def test_dot_segments_do_not_escape_the_asset(self):
        self.assertTrue(self.allows("https://s3.amazonaws.com/acme-public/key.txt")[0])
        for url in ("https://s3.amazonaws.com/acme-public/../other-bucket/secret.txt",
                    "https://s3.amazonaws.com/acme-public/%2e%2e/other-bucket/secret.txt",
                    "https://s3.amazonaws.com/acme-public/..%2fother-bucket/secret.txt",
                    "https://github.com/acme/app/../../someone/else",
                    "https://ghcr.io/v2/acme/app/manifests/../../../victim/img/manifests/latest"):
            self.assertFalse(self.allows(url)[0], url)

    def test_noscope_holds_for_every_spelling(self):
        self.assertEqual(self.allows("www.acme-corp.test:443"), (True, "ok"))
        for x in ("payments.acme-corp.test", "payments.acme-corp.test:443", "PAYMENTS.acme-corp.test:443",
                  "payments.acme-corp.test?x", "payments.acme-corp.test#f", "https://payments.acme-corp.test/"):
            self.assertEqual(self.allows(x), (False, "noscope"), x)

    def test_bare_ipv6_still_parses(self):
        noscope = os.path.join(self.root, "targets", "acme", "NOSCOPE.txt")
        self.assertFalse(lib_scope.url_in_scope("2001:db8::1", noscope))


class NumericSpellings(unittest.TestCase):
    LOOPBACK = ("127.0.0.1", "127.1", "0x7f000001", "2130706433", "0177.0.0.1", "00000000000000000177.0.0.1",
                "0x00000000000000007f000001")

    def test_every_loopback_spelling_is_internal(self):
        for h in self.LOOPBACK:
            self.assertEqual(lib_scope.internal_address_reason(h), "internal-ip", h)
            self.assertTrue(gnoc_secrets._loopback_literal(h), h)
            self.assertTrue(gnoc_assets._is_numeric_ip(h), h)

    def test_python_only_spellings_are_not_ips(self):
        # int() takes these, libc does not: they are hostnames, not addresses
        for h in ("1_0.0.0.1", "+1.0.0.1", "0x", "0x.0.0.1", "08.0.0.1", "9" * 40, "1" * 5000):
            self.assertIsNone(lib_scope.legacy_ipv4(h), h[:20])
        self.assertEqual(str(lib_scope.legacy_ipv4("8.8.8.8")), "8.8.8.8")

    def test_hosts_file_and_own_hostname_are_loopback(self):
        hosts = "127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n10.0.0.5 nas  # not loopback\n"
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(hosts)
        real_open = open

        def fake_open(path, *a, **k):
            return real_open(fh.name, *a, **k) if path == "/etc/hosts" else real_open(path, *a, **k)

        with mock.patch("builtins.open", fake_open), mock.patch.object(socket, "gethostname", lambda: "MyBox"):
            for h in ("ip6-localhost", "IP6-LOOPBACK", "mybox", "MyBox."):
                self.assertTrue(gnoc_secrets._loopback_literal(h), h)
                self.assertEqual(lib_scope.internal_address_reason(h), "internal-ip", h)
            for h in ("nas", "example.com"):
                self.assertFalse(gnoc_secrets._loopback_literal(h), h)
                self.assertEqual(lib_scope.internal_address_reason(h), "", h)
        os.unlink(fh.name)


class ChildApprovals(unittest.TestCase):
    def test_child_keeps_approvals_off_but_not_auto(self):
        """the user 2026-12-20: a delegated helper inherits /approvals off, so an unattended run is not held up by
        a child's prompt. /auto is still the lead's alone."""
        from gnoc_tools import agents
        seen = {}

        def fake_run(wctx, *a, **k):
            seen.update(wctx.s)
            return "ok"

        lead = G.Ctx({"auto": True, "approvals_off": True, "history": []})
        with mock.patch.object(G, "_run_worker", fake_run):
            agents.run_worker(lead, "task", model="m", host="h", extra={"_child": True})
        self.assertTrue(seen.get("approvals_off"), "the child runs with the operator's /approvals off")
        self.assertNotIn("auto", seen)


try:
    import gnoc_release as _gnoc_release  # the release builder stays in the workspace; the public tree has none
except ImportError:
    _gnoc_release = None


@unittest.skipIf(_gnoc_release is None, "the release builder is not shipped")
class ReleaseVersions(unittest.TestCase):
    def setUp(self):
        import gnoc_release
        self.R = gnoc_release
        self.rel, self.site = tempfile.mkdtemp(), tempfile.mkdtemp()
        self._saved = (gnoc_release.REL, gnoc_release.SITE_DL)
        gnoc_release.REL, gnoc_release.SITE_DL = self.rel, self.site

    def tearDown(self):
        self.R.REL, self.R.SITE_DL = self._saved

    def _manifest(self, d, v):
        import json
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "manifest.json"), "w") as fh:
            json.dump({"version": v}, fh)

    def test_pinned_retry_of_an_unpackaged_build(self):
        self._manifest(self.site, "2026.12.19.2")
        with open(os.path.join(self.rel, "VERSION"), "w") as fh:
            fh.write("2026.12.19.3\n")
        self.assertEqual(self.R.next_version(asked="2026.12.19.3"), "2026.12.19.3")
        with self.assertRaises(SystemExit):
            self.R.next_version(asked="2026.12.19.2")
        # the automatic bump still treats the built VERSION as a floor
        self.assertEqual(self.R.next_version(today="2026.12.19"), "2026.12.19.4")

    def test_pinned_version_must_beat_a_packaged_one(self):
        self._manifest(os.path.join(self.rel, "dist"), "2026.12.19.3")
        with self.assertRaises(SystemExit):
            self.R.next_version(asked="2026.12.19.3")

    def test_dist_old_is_never_packed(self):
        for rel in ("README.md", "dist.old/old.tar.gz", "dist/x.tar.gz"):
            p = os.path.join(self.rel, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()
        got = [r for r, _ in self.R._tree()] if self.R._tree() and isinstance(self.R._tree()[0], tuple) \
            else list(self.R._tree())
        self.assertFalse([g for g in got if str(g).startswith(("dist.old", "dist/"))], got)


if __name__ == "__main__":
    unittest.main()
