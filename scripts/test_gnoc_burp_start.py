#!/usr/bin/env python3
r"""burp-start.sh's already-running check (2026-12-14).

pgrep takes an EXTENDED regex, where alternation is a bare `|`; the script spelled it `\|`, a literal pipe, so the
check matched nothing and a second Burp launched over the running one. The test reads the real pattern out of the
script and asks pgrep to match a process whose command line is what a running Burp shows.
"""
import os
import re
import shutil
import subprocess
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "burp-start.sh")


def process_pattern():
    with open(SCRIPT, encoding="utf-8") as fh:
        m = re.search(r"^BURP_PROC_RE='([^']+)'$", fh.read(), re.M)
    if not m:
        raise AssertionError("burp-start.sh has no BURP_PROC_RE='...' line to test")
    return m.group(1)


@unittest.skipIf(os.name == "nt" or not shutil.which("pgrep"), "pgrep and a POSIX shell are the launcher's platform")
class AlreadyRunning(unittest.TestCase):
    def test_the_pattern_matches_a_running_burpsuite_jar(self):
        # `exec -a` gives the dummy the argv a real install4j launch shows: .../burpsuite/burpsuite.jar
        p = subprocess.Popen(["bash", "-c", "exec -a 'burpsuite/burpsuite.jar' sleep 30"])
        try:
            time.sleep(0.25)
            r = subprocess.run(["pgrep", "-f", process_pattern()], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, "the running check did not match a live Burp command line")
            self.assertIn(str(p.pid), r.stdout.split())
        finally:
            p.kill()
            p.wait()

    def test_the_pattern_matches_the_community_launcher_too(self):
        p = subprocess.Popen(["bash", "-c", "exec -a 'burpsuite_community' sleep 30"])
        try:
            time.sleep(0.25)
            r = subprocess.run(["pgrep", "-f", process_pattern()], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, "the old Community process name is no longer matched")
            self.assertIn(str(p.pid), r.stdout.split())
        finally:
            p.kill()
            p.wait()


if __name__ == "__main__":
    unittest.main()
