#!/usr/bin/env python3
"""2026-12-14: no tool a model runs may reach gnoc code's own API.

gnoc code keeps its launch token in <data>/gnoc-code/server.json. That token signs in to the local API, which can switch
a session to auto-accept and answer its pending approvals. The file was not a secret path, and loopback HTTP was open
to the model's tools, so a model could read the token and approve its own actions. Now the file is a secret path, its
token is redacted, and a shell command or HTTP call that reaches the gnoc code server (its live port, or its
X-Gnoc-Code header) is refused. Other loopback ports (a dev server) stay open.

    python3 -m pytest -q scripts/test_gnoc_code_token_guard_20261214.py
"""
import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_secrets  # noqa: E402

PORT = 45123
TOKEN = "Zq3" + "k" * 40


class _Server(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="gnoc-code-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.server = os.path.join(self.home, "server.json")
        with open(self.server, "w") as fh:
            json.dump({"pid": 1, "port": PORT, "token": TOKEN}, fh)
        env = mock.patch.dict(os.environ, {"GNOC_CODE_HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        # the paths are read once, at import: reload under this environment, and put the real module back after
        self.S = importlib.reload(gnoc_secrets)
        self.addCleanup(lambda: importlib.reload(gnoc_secrets))


class TheTokenFileIsASecret(_Server):
    def test_read_file_and_grep_refuse_it(self):
        self.assertTrue(self.S.is_secret_path(self.server))

    def test_the_default_locations_are_covered_too(self):
        names = {os.path.join(os.path.basename(os.path.dirname(f)), os.path.basename(f))
                 for f in self.S.GNOC_CODE_SERVER_FILES}
        self.assertEqual(names, {os.path.join(os.path.basename(self.home), "server.json"),
                                 os.path.join("gnoc-code", "server.json")})
        self.assertTrue(any(f.endswith(os.path.join(".local", "share", "gnoc-code", "server.json"))
                            or "XDG" in os.environ for f in self.S.GNOC_CODE_SERVER_FILES))

    def test_the_rest_of_the_folder_stays_readable(self):
        # each session's gnoc chat state, spill files included, lives beside it and must stay readable
        spill = os.path.join(self.home, "sessions", "abc", "gnoc-state", "out", "x-bash.txt")
        self.assertFalse(self.S.is_secret_path(spill))

    def test_shell_reads_of_it_are_refused(self):
        for cmd in (f"cat {self.server}", f"jq -r .token {self.server}",
                    "cat ~/.local/share/gnoc-code/server.json", "python3 -c 'open(\"gnoc-code/server.json\")'"):
            self.assertTrue(self.S.shell_reads_secret(cmd), cmd)

    def test_its_token_is_redacted_from_what_a_model_reads(self):
        self.assertNotIn(TOKEN, self.S.redact(f"the token is {TOKEN}"))


class NothingAModelRunsReachesTheServer(_Server):
    def test_shell_commands_at_its_port_or_with_its_header_are_refused(self):
        for cmd in (f"curl -s http://127.0.0.1:{PORT}/api/state", f"curl http://localhost:{PORT}/api/auth",
                    f"wget -qO- 'http://[::1]:{PORT}/'", "curl -H 'X-Gnoc-Code: 1' http://127.0.0.1:1/x",
                    f"python3 -c \"import urllib.request as u; u.urlopen('http://127.0.0.1:{PORT}/api/state')\""):
            self.assertTrue(self.S.shell_reads_secret(cmd), cmd)

    def test_other_loopback_ports_stay_open(self):
        for cmd in ("curl -s http://127.0.0.1:3000/", f"curl http://127.0.0.1:{PORT}1/", "npm run dev"):
            self.assertFalse(self.S.shell_reads_secret(cmd), cmd)

    def test_http_tools_refuse_its_port_and_keep_the_dev_server(self):
        import gnoc_agent  # noqa: F401 - binds the tool modules
        import gnoc_tools.net as N
        pol, why = N._program_gate("", f"http://127.0.0.1:{PORT}/api/auth", method="POST")
        self.assertIsNone(pol)
        self.assertIn("gnoc code's own server", why)
        pol, why = N._program_gate("", "http://127.0.0.1:3000/", method="GET")
        self.assertIsNone(why, why)

    def test_with_no_server_running_nothing_extra_is_refused(self):
        os.remove(self.server)
        self.assertEqual(self.S.gnoc_code_ports(), set())
        self.assertFalse(self.S.shell_reads_secret(f"curl http://127.0.0.1:{PORT}/"))


if __name__ == "__main__":
    unittest.main()
