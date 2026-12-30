#!/usr/bin/env python3
"""Regression tests for the 2026-11-29 production-hardening pass (docs/plans/production-hardening.md).

Each class pins one defect that pass found, with the refusal or failure case next to the working one. Every test
builds its own files in a temp dir and patches module paths there: nothing touches ~/.config/gnoc or the network.

    cd scripts && python3 -m pytest -q test_production_hardening_20261129.py
"""
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import gnoc_compat  # noqa: E402


def _load_script(name):
    """Import a hyphenated script (registry-mine.py) as a module without running its main()."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"),
                                                  os.path.join(HERE, name))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tracked(pattern_re):
    try:
        out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    return [os.path.join(ROOT, p) for p in out.split("\n") if p and re.search(pattern_re, p)]


class EveryPythonFileCompilesOnThisInterpreter(unittest.TestCase):
    """gnoc supports Python 3.10+. orch_brain.py used a 3.12-only f-string (an inner quote reusing the outer one),
    so on 3.10/3.11 the module did not even import. CI runs this on 3.10, where the old line fails here."""

    def test_all_tracked_python_compiles(self):
        files = _tracked(r"\.py$")
        if not files:
            self.skipTest("not a git checkout")
        bad = []
        for p in files:
            with open(p, encoding="utf-8") as fh:
                src = fh.read()
            try:
                compile(src, p, "exec", dont_inherit=True)
            except SyntaxError as e:
                bad.append(f"{os.path.relpath(p, ROOT)}:{e.lineno}: {e.msg}")
        self.assertEqual(bad, [], "files that do not compile on this Python:\n" + "\n".join(bad))

    def test_orch_brain_brief_line_uses_no_nested_same_quotes(self):
        with open(os.path.join(HERE, "orch_brain.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn('{LAST_CALL.get("model")', src)


class RegistryMineReadsTheProgramScope(unittest.TestCase):
    """terms_from_program called `fos.path.join` (NameError on every --program run) and its path had no f-prefix,
    so even fixed it looked for the literal folder targets/{prog}."""

    def setUp(self):
        self.ws = tempfile.mkdtemp(prefix="gnoc-rm-")
        self.addCleanup(shutil.rmtree, self.ws, True)
        self.mod = _load_script("registry-mine.py")

    def test_labels_come_from_the_scope_file(self):
        os.makedirs(os.path.join(self.ws, "targets", "acme"))
        with open(os.path.join(self.ws, "targets", "acme", "SCOPE.txt"), "w") as fh:
            fh.write("# comment\nweb https://app.acmecam.com/login\nweb *.acmehome.io\n\nnote nodot\n")
        with mock.patch.dict(os.environ, {"GNOC_WORKSPACE": self.ws}):
            self.assertEqual(self.mod.terms_from_program("acme"), ["acme", "acmecam", "acmehome"])

    def test_no_scope_file_falls_back_to_the_name(self):
        with mock.patch.dict(os.environ, {"GNOC_WORKSPACE": self.ws}):
            self.assertEqual(self.mod.terms_from_program("nobody"), ["nobody"])


class ScreenshotTempFilesArePrivate(unittest.TestCase):
    """tempfile.mktemp names a path without creating it: another local user can plant a file or symlink there
    first and read the screenshot. _private_tmp creates it 0600 atomically."""

    def test_private_tmp_is_owner_only_and_unique(self):
        import gnoc_computer as C
        a, b = C._private_tmp(suffix=".png"), C._private_tmp(suffix=".png")
        self.addCleanup(os.remove, a)
        self.addCleanup(os.remove, b)
        self.assertNotEqual(a, b)
        for p in (a, b):
            self.assertTrue(os.path.isfile(p))
            if os.name != "nt":   # Windows has no owner-only mode bits
                self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    def test_no_mktemp_left(self):
        with open(os.path.join(HERE, "gnoc_computer.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIsNone(re.search(r"tempfile\.mktemp\(", src))


class CloudKeyFilesAreNeverWorldReadable(unittest.TestCase):
    """save_key/clear_key/_write_custom wrote the key file with open("w") (0644 under the usual umask) and only
    then chmod'ed it: a window where any local user could read every API key."""

    def setUp(self):
        import gnoc_cloud
        self.C = gnoc_cloud
        self.d = tempfile.mkdtemp(prefix="gnoc-cloud-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.secrets = os.path.join(self.d, "conf", "secrets.env")
        self.custom = os.path.join(self.d, "conf", "cloud-providers.json")
        for name, val in (("SECRETS", self.secrets), ("CUSTOM", self.custom)):
            p = mock.patch.object(gnoc_cloud, name, val)
            p.start()
            self.addCleanup(p.stop)
        old = os.umask(0)          # the worst umask: anything not created private ends up 0666
        self.addCleanup(os.umask, old)

    def _mode(self, p):
        return stat.S_IMODE(os.stat(p).st_mode)

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_write_private_creates_owner_only_under_umask_zero(self):
        self.C._write_private(self.secrets, "K=v\n")
        self.assertEqual(self._mode(self.secrets), 0o600)
        self.assertEqual(self._mode(os.path.dirname(self.secrets)), 0o700)
        with open(self.secrets) as fh:
            self.assertEqual(fh.read(), "K=v\n")

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_a_loose_leftover_tmp_is_replaced_not_reused(self):
        os.makedirs(os.path.dirname(self.secrets))
        with open(self.secrets + ".tmp", "w") as fh:
            fh.write("stale")
        os.chmod(self.secrets + ".tmp", 0o666)
        self.C._write_private(self.secrets, "new\n")
        self.assertEqual(self._mode(self.secrets), 0o600)
        self.assertFalse(os.path.exists(self.secrets + ".tmp"))

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_save_and_clear_key_keep_the_file_private(self):
        prov = next(iter(self.C.providers()))
        env = self.C.providers()[prov][1]
        with mock.patch.dict(os.environ, {}, clear=False):
            ok, _ = self.C.save_key(prov, "k" * 24)
            self.assertTrue(ok)
            self.assertEqual(self._mode(self.secrets), 0o600)
            with open(self.secrets) as fh:
                self.assertIn(f"{env}={'k' * 24}", fh.read())
            removed, _ = self.C.clear_key(prov)
            self.assertTrue(removed)
            self.assertEqual(self._mode(self.secrets), 0o600)
            os.environ.pop(env, None)

    def test_a_malformed_key_writes_nothing(self):
        prov = next(iter(self.C.providers()))
        ok, _ = self.C.save_key(prov, "has spaces in it, not a key")
        self.assertFalse(ok)
        self.assertFalse(os.path.exists(self.secrets))

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_custom_provider_file_is_private(self):
        ok, msg = self.C.add_provider("mylab", "https://llm.example.org/v1", "m1", api_key="x" * 20)
        self.assertTrue(ok, msg)
        self.assertEqual(self._mode(self.custom), 0o600)


class CloudProviderFileProblemsAreNamed(unittest.TestCase):
    """A typo in cloud-providers.json used to make the provider vanish with no message. problems() names it and
    `gnoc doctor` shows it, while _custom_read keeps skipping it so the other providers still work."""

    def setUp(self):
        import gnoc_cloud
        self.C = gnoc_cloud
        self.d = tempfile.mkdtemp(prefix="gnoc-cloudp-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.custom = os.path.join(self.d, "cloud-providers.json")
        p = mock.patch.object(gnoc_cloud, "CUSTOM", self.custom)
        p.start()
        self.addCleanup(p.stop)

    def _write(self, text):
        with open(self.custom, "w") as fh:
            fh.write(text)

    def test_absent_file_is_fine(self):
        self.assertEqual(self.C.problems(), [])

    def test_a_good_file_has_no_problems(self):
        self._write(json.dumps({"lab": {"base_url": "https://x.example/v1", "default": "m"}}))
        self.assertEqual(self.C.problems(), [])
        self.assertIn("lab", self.C._custom_read())

    def test_broken_json_is_reported(self):
        self._write("{not json")
        out = self.C.problems()
        self.assertEqual(len(out), 1)
        self.assertIn("not readable JSON", out[0])

    def test_top_level_list_is_reported(self):
        self._write("[]")
        self.assertIn("top level must be an object", self.C.problems()[0])

    def test_each_bad_entry_is_named_and_the_good_one_still_loads(self):
        self._write(json.dumps({
            "good": {"base_url": "https://x.example/v1", "default": "m"},
            "Bad Name!": {"base_url": "https://x.example/v1", "default": "m"},
            "noscheme": {"base_url": "x.example/v1", "default": "m"},
            "nomodel": {"base_url": "https://x.example/v1"},
            "oddwire": {"base_url": "https://x.example/v1", "default": "m", "wire": "carrier-pigeon"},
            "notobj": "https://x.example",
        }))
        text = "\n".join(self.C.problems())
        for frag in ("'Bad Name!'", "noscheme: base_url", "nomodel: no default model", "oddwire: wire",
                     "notobj: settings must be an object"):
            self.assertIn(frag, text)
        self.assertNotIn(": good:", text)
        self.assertEqual(list(self.C._custom_read()), ["good"])

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_doctor_warns_on_a_readable_provider_file(self):
        import gnoc_doctor
        self._write(json.dumps({"lab": {"base_url": "https://x.example/v1", "default": "m", "api_key": "s" * 20}}))
        os.chmod(self.custom, 0o644)
        rows = []
        gnoc_doctor.check_config(rows)
        warn = [r for r in rows if r["label"] == "provider keys file"]
        self.assertEqual(len(warn), 1)
        self.assertEqual(warn[0]["status"], gnoc_doctor.WARN)
        os.chmod(self.custom, 0o600)
        rows = []
        gnoc_doctor.check_config(rows)
        self.assertEqual([r for r in rows if r["label"] == "provider keys file"], [])

    def test_doctor_lists_a_broken_provider_file(self):
        import gnoc_doctor
        self._write("{broken")
        rows = []
        gnoc_doctor.check_config(rows)
        self.assertTrue(any(r["status"] == gnoc_doctor.WARN and "not readable JSON" in r["detail"] for r in rows))


@unittest.skipIf(shutil.which("bash") is None, "needs bash")
class ImmunefiScopeUsesTheFetchedJson(unittest.TestCase):
    """`echo "$JSON" | python3 - <<'PY'` gives python two stdins; the heredoc (the script) wins, so json.load(stdin)
    always met an empty stream and the live-fetch path never wrote anything. The slug also went into a path
    unchecked."""

    FAKE = {"asset_count": 1, "launchDate": "2026-01-01", "kyc": False, "primacyOfImpact": True,
            "chains": {"ethereum": {"rpc": "https://eth.example.org", "count": 1}},
            "assets": [{"address": "0x" + "ab" * 20, "chain": "ethereum", "name": "Vault",
                        "url": "https://etherscan.io/address/0x" + "ab" * 20}],
            "payouts": [{"severity": "Critical", "assetType": "SC", "min": 1000, "max": 50000, "model": "fixed"}]}

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="gnoc-imm-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "scripts"))
        shutil.copy(os.path.join(HERE, "immunefi-scope.sh"), os.path.join(self.root, "scripts"))
        with open(os.path.join(self.root, "scripts", "immunefi-fetch.py"), "w") as fh:
            fh.write("import json\nprint(json.dumps(%r))\n" % (self.FAKE,))

    def _run(self, *args):
        return subprocess.run([gnoc_compat.BASH, os.path.join(self.root, "scripts", "immunefi-scope.sh"), *args],
                              capture_output=True, text=True, timeout=60)

    def test_fetched_assets_reach_scope_and_program(self):
        r = self._run("demo")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.root, "targets", "demo", "SCOPE.txt")) as fh:
            scope = fh.read()
        self.assertIn("0x" + "ab" * 20, scope)
        self.assertIn("eth.example.org", scope)
        with open(os.path.join(self.root, "targets", "demo", "PROGRAM.md")) as fh:
            self.assertIn("Critical / SC: $1,000 - $50,000", fh.read())

    def test_a_path_like_slug_is_refused_before_anything_is_written(self):
        for slug in ("../escape", "a/b", ".hidden", "sp ace"):
            r = self._run(slug)
            self.assertEqual(r.returncode, 2, slug)
            self.assertIn("invalid program slug", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "escape")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "targets")))


class RequirementsArePinnedHashedAndPatched(unittest.TestCase):
    """The installer uses --require-hashes. requests 2.32.3 (credential leak via .netrc, temp-file handling) and
    Pygments 2.18.0 (ReDoS) had published advisories; the floor below is the first fixed release."""

    FLOORS = {"requests": (2, 33, 1), "pygments": (2, 20, 0)}

    def setUp(self):
        # the release keeps it at the root; the workspace it is built from keeps it with the release templates
        path = os.path.join(ROOT, "requirements.txt")
        if not os.path.exists(path):
            path = os.path.join(ROOT, "scripts", "gnoc_release_files", "requirements.txt")
        with open(path, encoding="utf-8") as fh:
            self.text = fh.read()
        self.pins = dict((m.group(1).lower(), m.group(2)) for m in
                         re.finditer(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)", self.text, re.M))

    def test_every_pin_has_a_hash(self):
        blocks = re.split(r"\n(?=[A-Za-z0-9])", self.text)
        for b in blocks:
            if re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*==", b):
                self.assertIn("--hash=sha256:", b, b.split()[0])

    def test_patched_floors(self):
        for name, floor in self.FLOORS.items():
            got = tuple(int(x) for x in self.pins[name].split(".")[:3])
            self.assertGreaterEqual(got, floor, name)


if __name__ == "__main__":
    unittest.main()
