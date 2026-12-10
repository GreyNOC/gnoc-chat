"""Drive 2026-12-10, turn 150: three http_request GETs to the local lab (127.0.0.1, no programme) came back 200 and the
answer quoted their bodies, but the end-of-turn block said "receipts (harness): 0 captured requests this turn (a
browser or js_mine fetch is not a captured request)". The loopback path (_local_page) never reached the receipt list,
so the harness's own count contradicted requests that really went out."""
import http.server
import os
import socket
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent  # noqa: E402,F401
import gnoc_modes  # noqa: E402
from gnoc_core import receipts  # noqa: E402
from gnoc_tools import hunt  # noqa: E402


class _Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the stdlib's name
        body = b'{"id": 1}' if self.path.startswith("/api") else b"nope"
        self.send_response(200 if self.path.startswith("/api") else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class LoopbackRequestsAreReceipted(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _Quiet)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        # the owner check asks the OS which cwd serves the port; this test's server is not a repo's dev server
        p = mock.patch.object(gnoc_modes, "_listener_cwd", return_value=None)
        p.start()
        self.addCleanup(p.stop)
        self.start = receipts.mark()

    def test_a_local_get_is_counted_with_its_status_and_length(self):
        out = hunt._local_page(f"http://127.0.0.1:{self.port}/api/user/1")
        self.assertIn("HTTP 200", out)
        got = receipts.since(self.start)
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["method"], got[0]["status"], got[0]["len"]), ("GET", 200, 9))
        block = receipts.lines(got, "done", probe_tools_ran=True)
        self.assertTrue(block[0].startswith("receipts (harness): 1 request this turn"), block[0])
        self.assertNotIn("0 captured", "\n".join(block))
        self.assertIn("raw=-", block[1])

    def test_an_error_status_is_counted_too(self):
        hunt._local_page(f"http://127.0.0.1:{self.port}/missing")
        got = receipts.since(self.start)
        self.assertEqual([e["status"] for e in got], [404])

    def test_a_refused_connection_is_receipted_as_an_error_not_a_status(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()   # nothing listens there now
        out = hunt._local_page(f"http://127.0.0.1:{dead}/")
        self.assertTrue(out.startswith("request failed"), out)
        got = receipts.since(self.start)
        self.assertEqual(len(got), 1)
        self.assertIsNone(got[0]["status"])
        self.assertTrue(got[0]["error"])

    def test_a_refused_method_sends_nothing_and_counts_nothing(self):
        out = hunt._local_page(f"http://127.0.0.1:{self.port}/api/user/1", method="POST")
        self.assertTrue(out.startswith("refused"), out)
        self.assertEqual(receipts.since(self.start), [])

    def test_a_bad_url_counts_nothing(self):
        out = hunt._local_page("http://127.0.0.1:notaport/")
        self.assertTrue(out.startswith("bad arguments"), out)
        self.assertEqual(receipts.since(self.start), [])


if __name__ == "__main__":
    unittest.main()
