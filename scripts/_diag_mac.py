"""DIAGNOSTIC (not for merge): why subprocess servers time out on the macOS runner."""
import glob
import os
import socket
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def probe(argv, port, label):
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    t0 = time.time()
    res = []
    for _ in range(40):
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=1)
            c.close()
            res.append(("ok", round(time.time() - t0, 2)))
            break
        except OSError as e:
            res.append((type(e).__name__, getattr(e, "errno", None), round(time.time() - t0, 2)))
        time.sleep(0.25)
    p.kill()
    out = p.communicate(timeout=5)[0]
    print(f"DIAG {label}: {res[-3:]} tries={len(res)} out={out[-400:]!r}", flush=True)


t0 = time.time()
try:
    print("DIAG getfqdn:", socket.getfqdn("127.0.0.1"), round(time.time() - t0, 2), flush=True)
except Exception as e:
    print("DIAG getfqdn err", e, round(time.time() - t0, 2), flush=True)
port = free_port()
probe([sys.executable, "-m", "http.server", "--bind", "127.0.0.1", str(port)], port, "python -m http.server")
port = free_port()
script = os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "srv.py")
with open(script, "w") as f:
    f.write("#!/usr/bin/env python3\nimport sys\nfrom http.server import HTTPServer, BaseHTTPRequestHandler\n"
            "HTTPServer(('127.0.0.1', int(sys.argv[1])), BaseHTTPRequestHandler).serve_forever()\n")
os.chmod(script, 0o755)
probe([script, str(port)], port, "#! script")
print("DIAG which python3:", subprocess.run(["/usr/bin/env", "which", "-a", "python3"], capture_output=True,
                                             text=True).stdout, flush=True)

import test_gnoc_engine as T  # noqa: E402

E = T.E


class Diag(T.TheApi):
    def setUp(self):
        super().setUp()
        self.addCleanup(self.dump)

    def dump(self):
        for f in glob.glob(os.path.join(E.HOME, "runners", "*")):
            with open(f, errors="replace") as fh:
                print(f"DIAG runner file {f}:\n{fh.read()[-3000:]}", flush=True)
        if os.path.exists(self.log):
            with open(self.log) as fh:
                print("DIAG fake log:", fh.read()[-2000:], flush=True)
        print("DIAG engine runners:", {k: (v.port, v.proc and v.proc.poll()) for k, v in
                                        getattr(E, "_RUNNERS", {}).items()} if hasattr(E, "_RUNNERS") else "?",
              flush=True)


suite = unittest.TestSuite([Diag("test_a_streamed_chat_has_ollamas_shape")])
unittest.TextTestRunner(verbosity=2).run(suite)
