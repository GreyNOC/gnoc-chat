"""Negative and happy-path tests for the local compute mesh (`gnoc nodes`). No real LAN is contacted: every
network test is a loopback stub, and every registry test writes its own temp file."""
import contextlib
import http.server
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from argparse import Namespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_engine as E  # noqa: E402
import gnoc_mesh as M  # noqa: E402
import gnoc_nodes as N  # noqa: E402
import llm_endpoints as L  # noqa: E402


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-nodes-")
        self.nodes = os.path.join(self.tmp, "nodes.json")
        self.disc = os.path.join(self.tmp, "discovered.json")
        self.saved = os.path.join(self.tmp, "hosts.json")
        self.roles = os.path.join(self.tmp, "models.json")
        self._saved_hosts = dict(L.HOSTS)
        self._patches = [
            mock.patch.object(M, "NODES_FILE", self.nodes),
            mock.patch.object(M, "DISCOVERED_FILE", self.disc),
            mock.patch.object(L, "SAVED_HOSTS", self.saved),
            mock.patch.object(L, "ROLES", self.roles),
            mock.patch.object(N, "ROLES_FILE", self.roles),
        ]
        for p in self._patches:
            p.start()
        N._clear_slot_cache()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        L.HOSTS.clear()
        L.HOSTS.update(self._saved_hosts)
        N._clear_slot_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def node(self, name="lab", addr="192.168.1.20:11434", kind="gnoc", machine=None):
        return M.save_node(name, addr, kind, machine or {"name": "lab-pc", "gpu": "nvidia", "vram": 16 * 2 ** 30,
                                                         "ram": 64 * 2 ** 30, "disk_free": 500 * 10 ** 9,
                                                         "models": 3, "llama_cpp": True})


# ============================================================================================ validation
class Validation(unittest.TestCase):
    def test_private_ipv4_only(self):
        for good in ("192.168.1.20", "10.1.2.3:11434", "172.16.0.9:11500", "100.64.0.5:11434"):
            self.assertIsNotNone(M.parse_addr(good), good)
        for bad in ("8.8.8.8:11434", "127.0.0.1:11434", "224.0.0.1:11434", "0.0.0.0:11434",
                    "http://192.168.1.20:11434", "a@192.168.1.20:11434", "192.168.1.20/x",
                    "192.168.1.20:0", "192.168.1.20:70000", "[fe80::1]:11434"):
            self.assertIsNone(M.parse_addr(bad), bad)

    def test_names_are_lowercase_and_reserved_names_are_kept_for_llm_endpoints(self):
        self.assertTrue(M.valid_name("office-pc"))
        self.assertTrue(M.valid_name("lab-2"))
        for bad in ("local", "desktop", "phone", "split", "Lab", "1lab", "-lab", "lab_pc", "a" * 25):
            self.assertFalse(M.valid_name(bad), bad)

    def test_a_gnoc_node_line_is_parsed_without_shell_interpolation(self):
        got = M.parse_node_line("preamble\nGNOC-NODE lab 192.168.1.20:11434 key_12345\ntrailing")
        self.assertEqual(got, {"name": "lab", "addr": "192.168.1.20:11434", "key": "key_12345"})
        for bad in ("GNOC-NODE local 192.168.1.20:11434 key_12345",
                    "GNOC-NODE lab 8.8.8.8:11434 key_12345",
                    "GNOC-NODE lab 192.168.1.20:11434 bad key",
                    "GNOC-NODE lab 192.168.1.20 key_12345",
                    "nothing here"):
            with self.assertRaises(ValueError, msg=bad):
                M.parse_node_line(bad)

    def test_remote_text_is_one_safe_line(self):
        self.assertEqual(M.safe_text("lab\nPC\x00\u202ehost", 40), "lab PC host")
        self.assertLessEqual(len(M.safe_text("x" * 300, 20)), 20)

    def test_a_private_network_is_bounded(self):
        self.assertEqual(str(M.private_network("192.168.1.0/24")), "192.168.1.0/24")
        for bad in ("8.8.8.0/24", "0.0.0.0/0", "10.0.0.0/8", "127.0.0.0/24", "224.0.0.0/24"):
            with self.assertRaises(ValueError, msg=bad):
                M.private_network(bad)


# ============================================================================================ registry
class Registry(Tmp):
    def test_a_node_is_saved_owner_only_and_reloaded(self):
        self.node()
        self.assertEqual(M.load_nodes()["lab"]["addr"], "192.168.1.20:11434")
        if os.name != "nt":   # Windows has no owner-only mode bits
            self.assertEqual(oct(os.stat(self.nodes).st_mode & 0o777), "0o600")
        self.assertEqual(M.node_hosts(), {"lab": "192.168.1.20:11434"})

    def test_a_record_edited_to_the_internet_is_ignored(self):
        os.makedirs(os.path.dirname(self.nodes), exist_ok=True)
        with open(self.nodes, "w") as f:
            json.dump({"lab": {"addr": "8.8.8.8:11434", "kind": "gnoc", "machine": {}}}, f)
        self.assertEqual(M.load_nodes(), {})

    def test_machine_snapshot_drops_control_text_and_bad_types(self):
        got = M.machine_snapshot({"name": "lab\nPC", "vram": "16", "ram": -1, "gpu": "nvidia",
                                  "llama_cpp": 1, "unknown": "x"})
        self.assertEqual(got["name"], "lab PC")
        self.assertEqual(got["vram"], 16)
        self.assertNotIn("ram", got)
        self.assertTrue(got["llama_cpp"])
        self.assertNotIn("unknown", got)

    def test_remove_returns_the_record_and_deletes_it(self):
        self.node()
        self.assertIsNotNone(M.remove_node("lab"))
        self.assertEqual(M.load_nodes(), {})
        self.assertIsNone(M.remove_node("lab"))


# ============================================================================================ discovery and probe
class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler's name
        routes = self.server.routes
        code, body = routes.get(self.path, (404, {"error": "no"}))
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        return


class _Server:
    def __init__(self, routes):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.routes = routes
        self.addr = f"127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Probe(unittest.TestCase):
    def test_a_gnoc_engine_is_identified_and_its_machine_read(self):
        srv = _Server({"/api/version": (200, {"engine": "gnoc", "version": "gnoc-engine 2.0", "release": "2026.12"}),
                       "/api/machine": (200, {"name": "lab\nPC", "gpu": "nvidia", "vram": 16, "models": 2})})
        self.addCleanup(srv.close)
        got = M.probe(srv.addr, allow_loopback=True)
        self.assertEqual(got["kind"], "gnoc")
        self.assertEqual(got["release"], "2026.12")
        self.assertEqual(got["machine"]["name"], "lab PC")

    def test_a_keyed_engine_is_reported_as_locked(self):
        srv = _Server({"/api/version": (401, {"error": "key"})})
        self.addCleanup(srv.close)
        got = M.probe(srv.addr, allow_loopback=True)
        self.assertEqual(got["kind"], "locked")
        self.assertIn("key", got["error"])

    def test_malformed_or_huge_responses_never_raise(self):
        srv = _Server({"/api/version": (200, b"x" * (M.MAX_RESPONSE + 10))})
        self.addCleanup(srv.close)
        got = M.probe(srv.addr, allow_loopback=True)
        self.assertEqual(got["kind"], "")
        self.assertTrue(got["error"])

    def test_probe_refuses_a_public_address_by_default(self):
        got = M.probe("8.8.8.8:11434")
        self.assertEqual(got["kind"], "")
        self.assertIn("private", got["error"])


class Discovery(Tmp):
    def test_only_open_model_ports_are_probed_and_ssh_only_is_inventoried(self):
        def open_port(host, port, _timeout):
            return (host == "192.168.1.2" and port in (11434, 22)) or (host == "192.168.1.1" and port == 22)

        def fake_probe(addr, _key="", timeout=1.5):
            self.assertEqual(addr, "192.168.1.2:11434")
            return {"addr": addr, "kind": "gnoc", "version": "gnoc-engine 2.0", "release": "", "machine": {},
                    "error": ""}

        with mock.patch.object(M, "_tcp_open", side_effect=open_port), \
                mock.patch.object(M, "probe", side_effect=fake_probe):
            got = M.discover("192.168.1.0/30", ports=(11434, 22), timeout=0.1)
        self.assertEqual(got["cidr"], "192.168.1.0/30")
        kinds = {row["addr"]: row["kind"] for row in got["hosts"]}
        self.assertEqual(kinds, {"192.168.1.2:11434": "gnoc", "192.168.1.1:22": "ssh"})

    def test_discovery_refuses_public_and_oversized_ranges_before_opening_a_socket(self):
        with mock.patch.object(M, "_tcp_open", side_effect=AssertionError("must not scan")):
            for bad in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24"):
                with self.assertRaises(ValueError, msg=bad):
                    M.discover(bad, ports=(11434,), timeout=0.1)


# ============================================================================================ bootstrap
class Bootstrap(unittest.TestCase):
    def test_the_block_is_python_compilable_and_has_no_sudo(self):
        text = M.bootstrap_text()
        self.assertIn("GNOC_NODE_BOOTSTRAP", text)
        self.assertIn("GNOC-NODE", text)
        self.assertIn("python3", text)
        self.assertNotIn("sudo", text)
        body = text.split("python3 - <<'GNOC_NODE_PY'\n", 1)[1].split("\nGNOC_NODE_PY", 1)[0]
        compile(body, "<bootstrap>", "exec")

    def test_writing_the_block_is_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bootstrap.sh")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(N.cmd_bootstrap(Namespace(out=path)), 0)
            if os.name != "nt":   # Windows has no owner-only mode bits
                self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            self.assertIn("GNOC_NODE_BOOTSTRAP", open(path).read())
            self.assertIn("wrote", out.getvalue())


# ============================================================================================ add / remove / test
class Enrollment(Tmp):
    def _add(self, **kw):
        args = Namespace(line="", name="lab", addr="192.168.1.20:11434", key="", force=False)
        for k, v in kw.items():
            setattr(args, k, v)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = N.cmd_add(args)
        return rc, out.getvalue()

    def test_a_keyed_node_saves_the_key_and_the_registry(self):
        with mock.patch.object(M, "probe", return_value={"kind": "gnoc", "version": "gnoc-engine 2.0", "machine":
                                                         {"gpu": "nvidia", "vram": 16, "models": 2}, "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=["qwen3:8b"]), \
                mock.patch.object(L, "save_host_key") as key, \
                mock.patch.object(L, "reload_hosts"):
            rc, text = self._add(key="key_12345")
        self.assertEqual(rc, 0)
        key.assert_called_once_with("192.168.1.20:11434", "key_12345")
        self.assertEqual(M.load_nodes()["lab"]["kind"], "gnoc")
        self.assertIn("qwen3:8b", text)

    def test_a_locked_node_is_not_enrolled_without_its_key(self):
        with mock.patch.object(M, "probe", return_value={"kind": "locked", "error": "key needed"}), \
                mock.patch.object(L, "save_host_key") as key:
            rc, text = self._add()
        self.assertEqual(rc, 1)
        self.assertIn("key", text)
        self.assertFalse(os.path.exists(self.nodes))
        key.assert_not_called()

    def test_a_public_address_is_refused_before_any_probe(self):
        with mock.patch.object(M, "probe", side_effect=AssertionError("must not probe")):
            rc, _text = self._add(addr="8.8.8.8:11434")
        self.assertEqual(rc, 2)

    def test_a_different_address_for_an_existing_name_needs_force(self):
        self.node()
        with mock.patch.object(M, "probe", side_effect=AssertionError("must not probe")):
            rc, text = self._add(addr="192.168.1.21:11434")
        self.assertEqual(rc, 2)
        self.assertIn("--force", text)

    def test_force_move_forgets_the_old_address_key(self):
        self.node()
        with mock.patch.object(M, "probe", return_value={"kind": "gnoc", "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=[]), \
                mock.patch.object(L, "save_host_key") as key, mock.patch.object(L, "reload_hosts"):
            rc, _text = self._add(addr="192.168.1.21:11434", key="newkey123", force=True)
        self.assertEqual(rc, 0)
        self.assertIn(mock.call("192.168.1.21:11434", "newkey123"), key.call_args_list)
        self.assertIn(mock.call("192.168.1.20:11434", ""), key.call_args_list)

    def test_force_replacing_an_address_removes_the_old_name(self):
        self.node("old", "192.168.1.20:11434")
        self.node("lab", "192.168.1.21:11434")
        with mock.patch.object(M, "probe", return_value={"kind": "gnoc", "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=[]), \
                mock.patch.object(L, "save_host_key"), mock.patch.object(L, "reload_hosts"):
            rc, text = self._add(addr="192.168.1.20:11434", force=True)
        self.assertEqual(rc, 0)
        self.assertNotIn("old", M.load_nodes())
        self.assertEqual(M.load_nodes()["lab"]["addr"], "192.168.1.20:11434")
        self.assertIn("replaced old", text)

    def test_remove_forgets_the_key_only_when_no_other_node_uses_the_address(self):
        self.node()
        with mock.patch.object(L, "save_host_key") as key, mock.patch.object(L, "reload_hosts"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(N.cmd_remove(Namespace(name="lab")), 0)
        key.assert_called_once_with("192.168.1.20:11434", "")
        self.assertEqual(M.load_nodes(), {})


# ============================================================================================ offload / slots
class Offload(Tmp):
    def test_a_role_is_pointed_at_a_model_on_the_node(self):
        self.node()
        with open(self.roles, "w") as f:
            json.dump({"lead": "old"}, f)
        with mock.patch.object(N, "_probe", return_value={"kind": "gnoc", "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=["qwen3:8b"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(N.cmd_offload(Namespace(role="worker", node="lab", model="")), 0)
        with open(self.roles) as f:
            roles = json.load(f)
        self.assertEqual(roles["worker"], "qwen3:8b@lab")
        self.assertEqual(roles["lead"], "old")
        self.assertIn("inference runs on lab", out.getvalue())

    def test_hunter_is_refused_here_so_opencode_is_not_left_stale(self):
        self.node()
        with mock.patch.object(N, "_probe", side_effect=AssertionError("must not probe")):
            self.assertEqual(N.cmd_offload(Namespace(role="hunter", node="lab", model="")), 2)

    def test_a_model_the_node_does_not_have_is_refused(self):
        self.node()
        with mock.patch.object(N, "_probe", return_value={"kind": "gnoc", "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=["qwen3:8b"]):
            self.assertEqual(N.cmd_offload(Namespace(role="worker", node="lab", model="other:7b")), 1)
        self.assertFalse(os.path.exists(self.roles))

    def test_fan_out_slots_prefer_the_worker_model_and_skip_dead_nodes(self):
        self.node()
        with mock.patch.object(L, "mesh_hosts", return_value={"lab": "192.168.1.20:11434"}), \
                mock.patch.object(N, "_probe", return_value={"kind": "gnoc", "error": ""}), \
                mock.patch.object(N, "_models_on", return_value=["other:7b", "qwen3:8b"]):
            self.assertEqual(N.worker_slots("qwen3:8b", ttl=0), [("qwen3:8b", "lab")])
        with mock.patch.object(L, "mesh_hosts", return_value={"lab": "192.168.1.20:11434"}), \
                mock.patch.object(N, "_probe", return_value={"kind": "", "error": "down"}):
            self.assertEqual(N.worker_slots("qwen3:8b", ttl=0), [])


# ============================================================================================ routing / engine
class Routing(Tmp):
    def test_an_enrolled_node_joins_llm_endpoints_hosts(self):
        self.node()
        L.reload_hosts()
        self.assertEqual(L.HOSTS["lab"], "192.168.1.20:11434")
        self.assertEqual(L.split("qwen3:8b@lab"), ("qwen3:8b", "lab"))
        self.assertEqual(L.mesh_hosts(), {"lab": "192.168.1.20:11434"})
        self.assertTrue(L.multi_machine())

    def test_the_engine_reports_the_extended_machine_snapshot(self):
        info = E.machine()
        for key in ("cpu_count", "arch", "load1", "variant", "release"):
            self.assertIn(key, info)
        self.assertIsInstance(info["cpu_count"], int)
        self.assertIsInstance(info["arch"], str)


# ============================================================================================ approval
class Approvals(unittest.TestCase):
    def test_node_discovery_and_enrollment_ask_even_under_skip_perms(self):
        import gnoc_agent as G
        saved = G.SKIP_PERMS[0]
        G.SKIP_PERMS[0] = True
        try:
            ctx = G.Ctx({})
            for command in ("gnoc nodes discover", "gnoc nodes bootstrap", "gnoc nodes add --line x",
                            "gnoc nodes remove lab", "gnoc nodes offload worker lab",
                            "python3 -c 'import gnoc_nodes'"):
                self.assertTrue(G._approval_required("bash", {"command": command}, ctx), command)
            self.assertFalse(G._approval_required("bash", {"command": "gnoc nodes status"}, ctx))
        finally:
            G.SKIP_PERMS[0] = saved


if __name__ == "__main__":
    unittest.main()
