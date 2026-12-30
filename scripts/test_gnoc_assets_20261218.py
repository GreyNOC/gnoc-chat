#!/usr/bin/env python3
"""Asset hunts: buckets, container images, source repos, app packages, IPs/CIDRs and named assets.

Pins the three halves of the feature:
  * gnoc_assets parses/normalizes each kind, derives the scope rows and matches only that exact asset
    (a BUCKET row never opens another bucket on amazonaws.com; a CONTAINER row never opens a sibling repo);
  * gnoc_endpoint mints/promotes an asset target with a typed SCOPE.txt row + safe =host rows, one stable
    handle per asset (two spellings refresh one engagement; two repos on one registry do not collide), and
    refuses internal/private addresses, credentials, malformed specs and platform hosts with no asset;
  * lib_scope / bh.req and the new bucket_probe / container_probe tools use that scope, hide image env
    VALUES by default, never follow an off-host redirect, and keep writes behind approval.
No network: every tool case mocks _program_gate/_send or _fetch_bytes in a temp workspace.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_compat  # noqa: E402
import gnoc_assets as A  # noqa: E402
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_tools.assets as TA  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import lib_scope  # noqa: E402

BUCKET = "asset-hunt-demo-bucket"
CONTAINER = "ghcr.io/demo-org/demo-app:1.2"
REPO = "github.com/demo-org/demo-repo"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64


def _ws():
    root = tempfile.mkdtemp(prefix="gnoc-assets-")
    os.makedirs(os.path.join(root, "targets"))
    return root


def _ctx(program, auto=False):
    return G.Ctx({"program": program, "auto": auto, "s": {"program": program}})


class AssetParse(unittest.TestCase):
    def test_bucket_forms_parse_to_one_canonical_asset(self):
        forms = [
            "s3://asset-hunt-demo-bucket",
            "https://asset-hunt-demo-bucket.s3.amazonaws.com/",
            "https://asset-hunt-demo-bucket.s3.us-east-1.amazonaws.com/a/b",
            "https://s3.amazonaws.com/asset-hunt-demo-bucket/x",
            "https://s3.eu-west-1.amazonaws.com/asset-hunt-demo-bucket",
            "https://asset-hunt-demo-bucket.s3-website-us-east-1.amazonaws.com/",
            "bucket:asset-hunt-demo-bucket",
        ]
        for url in forms:
            a = A.parse_target(url, allow_bare=True)
            self.assertIsNotNone(a, url)
            self.assertEqual((a["kind"], a["provider"], a["bucket"]), ("bucket", "aws", BUCKET), url)
            self.assertEqual(A.key_identity(a), f"bucket:aws:{BUCKET}")
        regional = A.parse_target("https://asset-hunt-demo-bucket.s3.us-east-1.amazonaws.com/", allow_bare=True)
        self.assertEqual(regional["region"], "us-east-1")
        self.assertIn("=asset-hunt-demo-bucket.s3.us-east-1.amazonaws.com", A.scope_rows(regional))
        rows = A.scope_rows(regional)
        self.assertEqual(rows[0], "BUCKET s3://asset-hunt-demo-bucket?region=us-east-1")

    def test_gcs_and_azure_bucket_forms(self):
        g = A.parse_target("gs://gcs-hunt-demo-bucket/prefix", allow_bare=True)
        self.assertEqual((g["kind"], g["provider"], g["bucket"]), ("bucket", "gcp", "gcs-hunt-demo-bucket"))
        g2 = A.parse_target("storage.googleapis.com/gcs-hunt-demo-bucket/x", allow_bare=True)
        self.assertEqual(A.key_identity(g2), A.key_identity(g))
        az = A.parse_target("https://acctdemo.blob.core.windows.net/container-a/x", allow_bare=True)
        self.assertEqual((az["kind"], az["provider"], az["account"], az["container"]),
                         ("bucket", "azure", "acctdemo", "container-a"))
        az2 = A.parse_target("az://acctdemo/container-a", allow_bare=True)
        self.assertEqual(A.key_identity(az2), A.key_identity(az))

    def test_container_forms(self):
        a = A.parse_target(CONTAINER, allow_bare=True)
        self.assertEqual((a["kind"], a["registry"], a["repo"], a["ref"]),
                         ("container", "ghcr.io", "demo-org/demo-app", "1.2"))
        self.assertEqual(A.scope_rows(a), ["CONTAINER ghcr.io/demo-org/demo-app:1.2"])
        n = A.parse_target("docker://nginx:latest", allow_bare=True)
        self.assertEqual((n["registry"], n["repo"], n["ref"]), ("docker.io", "library/nginx", "latest"))
        d = A.parse_target("public.ecr.aws/abc123/demo@" + DIGEST_A, allow_bare=True)
        self.assertEqual((d["registry"], d["repo"], d["digest"]), ("public.ecr.aws", "abc123/demo", DIGEST_A))
        ecr = A.parse_target("123456789012.dkr.ecr.us-east-1.amazonaws.com/demo:latest", allow_bare=True)
        self.assertEqual(ecr["api_host"], "123456789012.dkr.ecr.us-east-1.amazonaws.com")
        port = A.parse_target("container:registry.hunt-demo.net:5000/team/app:1", allow_bare=True)
        self.assertEqual((port["api_host"], port["port"], port["repo"]), ("registry.hunt-demo.net", 5000, "team/app"))
        # a bare non-registry host/path is NOT an image: an order on it stays a web endpoint
        self.assertIsNone(A.parse_target("api.hunt-demo.net/v1/users/42", allow_bare=True))

    def test_repo_app_ip_cidr_asset_forms(self):
        r = A.parse_target("https://github.com/demo-org/demo-repo/issues/1", allow_bare=True)
        self.assertEqual((r["kind"], r["host"], r["path"]), ("repo", "github.com", "demo-org/demo-repo"))
        self.assertEqual(A.scope_rows(r), ["REPO github.com/demo-org/demo-repo"])
        gl = A.parse_target("gitlab.com/group/sub/repo/-/tree/main", allow_bare=True)
        self.assertEqual(gl["path"], "group/sub/repo")
        scp = A.parse_target("git@github.com:demo-org/demo-repo.git", allow_bare=True)
        self.assertEqual(scp["path"], "demo-org/demo-repo")
        ap = A.parse_target("app:com.huntdemo.app", allow_bare=True)
        self.assertEqual((ap["kind"], ap["provider"], ap["id"]), ("app", "android", "com.huntdemo.app"))
        ios = A.parse_target("ios:1234567890", allow_bare=True)
        self.assertEqual(ios["provider"], "apple")
        ip = A.parse_target("ip:93.184.216.34", allow_bare=True)
        self.assertEqual(A.scope_rows(ip), ["IP 93.184.216.34"])
        cidr = A.parse_target("cidr:93.184.216.0/24", allow_bare=True)
        self.assertEqual(A.scope_rows(cidr), ["CIDR 93.184.216.0/24"])
        other = A.parse_target("asset:H1-Some-Asset", allow_bare=True)
        self.assertEqual(A.scope_rows(other), ["ASSET H1-Some-Asset"])

    def test_plain_web_urls_are_not_assets_and_invalid_assets_say_why(self):
        for url in ("https://api.hunt-demo.net/v1/users/42", "https://hunt-demo.net/", "https://github.com/"):
            self.assertIsNone(A.parse_target(url, allow_bare=True), url)
        bad = A.parse_target("s3://Bad_Bucket", allow_bare=True)
        self.assertIsNone(bad)
        self.assertIn("not a valid bucket", A.invalid_reason("s3://Bad_Bucket"))
        self.assertIn("not a valid", A.invalid_reason("docker:bad ref"))
        self.assertIn("not a valid", A.invalid_reason("app:!!"))

    def test_floors_refuse_private_addresses_and_ranges(self):
        for spec, word in (("ip:10.0.0.1", "private"), ("ip:127.0.0.1", "private"),
                           ("cidr:10.0.0.0/8", "private"), ("cidr:93.184.0.0/15", "range")):
            a = A.parse_target(spec, allow_bare=True)
            self.assertIsNotNone(a, spec)
            self.assertIn(word, A.floor(a).lower(), spec)
        self.assertEqual(A.floor(A.parse_target("ip:93.184.216.34", allow_bare=True)), "")

    def test_matches_only_the_exact_asset(self):
        b = A.parse_target("s3://asset-hunt-demo-bucket", allow_bare=True)
        self.assertTrue(A.matches(b, "https://asset-hunt-demo-bucket.s3.amazonaws.com/x"))
        self.assertTrue(A.matches(b, "https://asset-hunt-demo-bucket.s3.eu-west-1.amazonaws.com/x"))
        self.assertTrue(A.matches(b, "https://s3.amazonaws.com/asset-hunt-demo-bucket?list-type=2"))
        self.assertFalse(A.matches(b, "https://another-bucket.s3.amazonaws.com/"))
        self.assertFalse(A.matches(b, "https://s3.amazonaws.com/"))
        c = A.parse_target(CONTAINER, allow_bare=True)
        self.assertTrue(A.matches(c, "https://ghcr.io/v2/demo-org/demo-app/manifests/1.2"))
        self.assertTrue(A.matches(c, "https://ghcr.io/v2/demo-org/demo-app/tags/list"))
        self.assertTrue(A.matches(c, "https://ghcr.io/v2/"))
        self.assertTrue(A.matches(c, "https://ghcr.io/token?scope=repository:demo-org/demo-app:pull&service=ghcr.io"))
        self.assertFalse(A.matches(c, "https://ghcr.io/v2/demo-org/other-app/manifests/1.2"))
        self.assertFalse(A.matches(c, "https://ghcr.io/v2/_catalog"))
        self.assertFalse(A.matches(c, "https://evil.test/token?scope=repository:demo-org/demo-app:pull"))
        r = A.parse_target(REPO, allow_bare=True)
        self.assertTrue(A.matches(r, "https://github.com/demo-org/demo-repo.git/info/refs?service=git-upload-pack"))
        self.assertTrue(A.matches(r, "https://github.com/demo-org/demo-repo/issues"))
        self.assertFalse(A.matches(r, "https://github.com/demo-org/demo-repo2"))
        self.assertFalse(A.matches(r, "https://github.com/demo-org/other-repo"))
        net = A.parse_target("cidr:93.184.216.0/24", allow_bare=True)
        self.assertTrue(A.matches(net, "http://93.184.216.34/"))
        self.assertFalse(A.matches(net, "http://93.184.217.1/"))


class ScopeGate(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        os.makedirs(os.path.join(self.ws, "targets", "p"))
        self.scope = os.path.join(self.ws, "targets", "p", "SCOPE.txt")
        with open(self.scope, "w", encoding="utf-8") as fh:
            fh.write(
                "# program p\n"
                f"BUCKET s3://{BUCKET}\n"
                f"={BUCKET}.s3.amazonaws.com\n"
                f"CONTAINER {CONTAINER}\n"
                f"REPO {REPO}\n"
                "CIDR 93.184.216.0/24\n"
                "APP com.huntdemo.app\n"
                "ASSET H1-Some-Asset\n"
                "URL https://url-row-bucket.s3.amazonaws.com\n"
                "APPLE_STORE_APP_ID com.apple.demo\n"
                "# === OUT OF SCOPE ===\n"
                "BUCKET s3://out-of-scope-bucket\n"
            )

    def tearDown(self):
        shutil.rmtree(self.ws, ignore_errors=True)

    def test_typed_rows_are_assets_not_host_tokens(self):
        tokens = lib_scope.parse_scope(self.scope)
        self.assertNotIn("=com.apple.demo", tokens, "an APPLE_STORE_APP_ID row must not become a fake host")
        self.assertNotIn("=s3://asset-hunt-demo-bucket", tokens)
        assets = lib_scope.parse_scope_assets(self.scope)
        kinds = [a["kind"] for a in assets]
        self.assertEqual(kinds, ["bucket", "container", "repo", "cidr", "app", "other", "bucket", "app"])
        self.assertNotIn("out-of-scope-bucket", [a.get("bucket") for a in assets])

    def test_program_allows_the_scoped_assets_and_nothing_else(self):
        cases = [
            ("https://asset-hunt-demo-bucket.s3.amazonaws.com/", True, "ok"),
            ("https://asset-hunt-demo-bucket.s3.eu-west-1.amazonaws.com/x", True, "ok"),
            ("https://s3.amazonaws.com/asset-hunt-demo-bucket?list-type=2", True, "ok"),
            ("https://another-bucket.s3.amazonaws.com/", False, "third-party"),
            ("https://url-row-bucket.s3.amazonaws.com/x", True, "ok"),
            ("https://ghcr.io/v2/demo-org/demo-app/manifests/1.2", True, "ok"),
            ("https://ghcr.io/v2/demo-org/other-app/manifests/1.2", False, "not-in-scope"),
            ("https://ghcr.io/token?scope=repository:demo-org/demo-app:pull", True, "ok"),
            ("https://github.com/demo-org/demo-repo/issues", True, "ok"),
            ("https://github.com/demo-org/other-repo", False, "third-party"),
            ("http://93.184.216.44/x", True, "ok"),
            ("http://93.184.217.44/x", False, "not-in-scope"),
            ("https://out-of-scope-bucket.s3.amazonaws.com/", False, "third-party"),
        ]
        for url, ok, why in cases:
            got = lib_scope.program_allows(url, "p", self.ws)
            self.assertEqual(got, (ok, why), url)

    def test_in_scope_is_url_aware(self):
        self.assertTrue(lib_scope.in_scope("https://asset-hunt-demo-bucket.s3.amazonaws.com/key", self.scope))
        self.assertTrue(lib_scope.in_scope("https://ghcr.io/v2/demo-org/demo-app/manifests/1.2", self.scope))
        self.assertFalse(lib_scope.in_scope("https://another-bucket.s3.amazonaws.com/", self.scope))
        self.assertFalse(lib_scope.in_scope("https://ghcr.io/v2/demo-org/other-app/manifests/1.2", self.scope))

    def test_noscope_wins_over_an_asset_row(self):
        ns = os.path.join(self.ws, "targets", "p", "NOSCOPE.txt")
        with open(ns, "w", encoding="utf-8") as fh:
            fh.write(f"BUCKET s3://{BUCKET}\n")
        self.assertEqual(lib_scope.program_allows(
            "https://asset-hunt-demo-bucket.s3.amazonaws.com/", "p", self.ws), (False, "noscope"))

    def test_a_wildcard_platform_row_never_opens_every_bucket(self):
        with open(self.scope, "w", encoding="utf-8") as fh:
            fh.write("WILDCARD *.s3.amazonaws.com\n")
        self.assertEqual(lib_scope.program_allows(
            "https://another-bucket.s3.amazonaws.com/", "p", self.ws), (False, "third-party"))
        self.assertEqual(lib_scope.program_allows(
            "https://s3.amazonaws.com/another-bucket", "p", self.ws), (False, "third-party"))

    def test_platform_scope_rows_are_read_as_assets(self):
        with open(self.scope, "w", encoding="utf-8") as fh:
            fh.write("SOURCE_CODE https://github.com/demo-org/demo-repo\n"
                     "URL https://hunt-demo-bucket.s3.amazonaws.com\n"
                     "# === OUT OF SCOPE ===\n"
                     "SOURCE_CODE https://github.com/demo-org/hidden-repo\n")
        self.assertEqual(lib_scope.program_allows(
            "https://github.com/demo-org/demo-repo.git/info/refs", "p", self.ws), (True, "ok"))
        self.assertEqual(lib_scope.program_allows(
            "https://github.com/demo-org/hidden-repo/issues", "p", self.ws), (False, "third-party"))
        self.assertEqual(lib_scope.program_allows(
            "https://hunt-demo-bucket.s3.amazonaws.com/x", "p", self.ws), (True, "ok"))


class EndpointMint(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved_ws = E.WS
        self.saved_state = G.STATE.ws
        self.saved_gws = G.WS
        E.WS = self.ws
        G.WS = self.ws
        G.STATE.ws = self.ws

    def tearDown(self):
        E.WS, G.STATE.ws, G.WS = self.saved_ws, self.saved_state, self.saved_gws
        shutil.rmtree(self.ws, ignore_errors=True)

    def _scope_rows(self, program):
        with open(os.path.join(self.ws, "targets", program, "SCOPE.txt"), encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]

    def _profile(self, program):
        with open(os.path.join(self.ws, "targets", program, "ENDPOINT.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_bucket_mint_writes_typed_and_safe_host_rows(self):
        got = E.authorize("s3://" + BUCKET, line="hunt s3://" + BUCKET, ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["program"], "endpoint-asset-hunt-demo-bucket.s3.amazonaws.com")
        self.assertEqual(got["asset_kind"], "bucket")
        self.assertEqual(self._scope_rows(got["program"]),
                         [f"BUCKET s3://{BUCKET}", f"={BUCKET}.s3.amazonaws.com"])
        prof = self._profile(got["program"])
        self.assertEqual(prof["asset"]["kind"], "bucket")
        self.assertEqual(prof["subdomains"], "exact")
        self.assertIn("bucket_probe", E.summary(got["program"], self.ws))
        # the second spelling of the same bucket refreshes that ONE engagement
        again = E.authorize(f"https://{BUCKET}.s3.us-east-1.amazonaws.com/", line="hunt again", ws=self.ws)
        self.assertTrue(again["ok"])
        self.assertEqual(again["program"], got["program"])
        self.assertTrue(again["existing"])
        self.assertIn(f"BUCKET s3://{BUCKET}?region=us-east-1", self._scope_rows(got["program"]))

    def test_container_mint_handles_do_not_collide_and_scope_is_one_repo(self):
        one = E.authorize(CONTAINER, line="hunt " + CONTAINER, ws=self.ws)
        two = E.authorize("ghcr.io/demo-org/other-app:latest", line="hunt it", ws=self.ws)
        self.assertTrue(one["ok"] and two["ok"])
        self.assertNotEqual(one["program"], two["program"])
        self.assertEqual(self._scope_rows(one["program"]), [f"CONTAINER {CONTAINER}"])
        prof = self._profile(one["program"])
        self.assertEqual(prof["seed"], "https://ghcr.io/v2/")
        self.assertIn("container_probe", E.summary(one["program"], self.ws))
        self.assertEqual(lib_scope.program_allows(
            "https://ghcr.io/v2/demo-org/demo-app/manifests/1.2", one["program"], self.ws), (True, "ok"))
        self.assertNotEqual(lib_scope.program_allows(
            "https://ghcr.io/v2/demo-org/other-app/manifests/latest", one["program"], self.ws)[0], True)

    def test_repo_app_ip_cidr_asset_mint(self):
        for target, kind, expected_row in (
                (REPO, "repo", f"REPO {REPO}"),
                ("app:com.huntdemo.app", "app", "APP com.huntdemo.app"),
                ("ip:93.184.216.34", "ip", "IP 93.184.216.34"),
                ("cidr:93.184.216.0/24", "cidr", "CIDR 93.184.216.0/24"),
                ("asset:H1-Some-Asset", "other", "ASSET H1-Some-Asset")):
            got = E.authorize(target, line="hunt " + target, ws=self.ws)
            self.assertTrue(got["ok"], (target, got))
            self.assertEqual(got["asset_kind"], kind)
            self.assertEqual(self._scope_rows(got["program"]), [expected_row], target)
            self.assertEqual(self._profile(got["program"])["subdomains"], "exact")

    def test_refusals_write_nothing(self):
        before = set(os.listdir(os.path.join(self.ws, "targets")))
        cases = [
            ("ip:10.0.0.1", "private"),
            ("cidr:10.0.0.0/8", "private"),
            ("s3://Bad_Bucket", "not a valid bucket"),
            ("https://ghcr.io/", "container registry"),
            ("https://acctdemo.blob.core.windows.net/", "azure blob account"),
            ("https://github.com/", "third-party"),
            ("https://user:pw@api.hunt-demo.net/x", "credentials"),
            ("s3://user:pw@" + BUCKET, "credentials"),
        ]
        for target, why in cases:
            got = E.authorize(target, line="hunt " + target, ws=self.ws)
            self.assertFalse(got["ok"], target)
            self.assertIn(why, got["reason"].lower(), f"{target}: {got['reason']}")
        self.assertEqual(set(os.listdir(os.path.join(self.ws, "targets"))), before)

    def test_existing_program_covering_the_asset_is_not_shadowed(self):
        pdir = os.path.join(self.ws, "targets", "existing")
        os.makedirs(pdir)
        with open(os.path.join(pdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write(f"BUCKET s3://{BUCKET}\n")
        got = E.authorize("s3://" + BUCKET, line="hunt s3://" + BUCKET, ws=self.ws)
        self.assertTrue(got["ok"])
        self.assertEqual(got["program"], "existing")
        self.assertTrue(got["existing"])
        self.assertFalse(os.path.exists(os.path.join(self.ws, "targets", "endpoint-asset-hunt-demo-bucket.s3.amazonaws.com")))

    def test_promote_makes_an_ordinary_program(self):
        got = E.promote("s3://" + BUCKET, handle="bucketprog", line="make a program from s3://" + BUCKET, ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["program"], "bucketprog")
        self.assertTrue(got["as_program"])
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", "bucketprog", "recon")))
        self.assertEqual(self._scope_rows("bucketprog")[0], f"BUCKET s3://{BUCKET}")

    def test_typed_orders_and_bare_targets(self):
        for line in ("hunt s3://" + BUCKET, "hunt " + CONTAINER, "hunt " + BUCKET + ".s3.amazonaws.com",
                     "hunt " + REPO, "hunt ip:93.184.216.34", "hunt app:com.huntdemo.app"):
            self.assertTrue(E.is_hunt_order(line), line)
            eps = E.endpoints(line)
            self.assertEqual(len(eps), 1, (line, eps))
            self.assertIn("asset", eps[0], line)
        self.assertTrue(E.bare_target("s3://" + BUCKET))
        self.assertTrue(E.bare_target(CONTAINER))
        self.assertTrue(E.bare_target("https://" + BUCKET + ".s3.amazonaws.com/"))
        self.assertTrue(E.wants_loop("hunt s3://" + BUCKET))
        for line in ("what is s3://" + BUCKET + "?", "s3://" + BUCKET + " is a bucket",
                     "the bucket s3://" + BUCKET + " holds logs"):
            self.assertFalse(E.is_hunt_order(line) or E.bare_target(line), line)

    def test_for_host_and_prompt_block_resolve_assets(self):
        got = E.authorize("s3://" + BUCKET, line="hunt s3://" + BUCKET, ws=self.ws)
        self.assertEqual(E.for_host(f"https://{BUCKET}.s3.amazonaws.com/x", self.ws), got["program"])
        c = E.authorize(CONTAINER, line="hunt " + CONTAINER, ws=self.ws)
        self.assertEqual(E.for_host("https://ghcr.io/v2/demo-org/demo-app/manifests/1.2", self.ws), c["program"])
        ctx = type("C", (), {"program": got["program"], "s": {}})()
        block = G._endpoint_block(ctx)
        self.assertIn("ASSET HUNT", block)
        self.assertIn(f"IN SCOPE: s3://{BUCKET}", block)
        self.assertIn("bucket_probe", block)
        ctx2 = type("C", (), {"program": c["program"], "s": {}})()
        block2 = G._endpoint_block(ctx2)
        self.assertIn("container_probe", block2)
        self.assertIn(CONTAINER, block2)

    def test_chat_orders_parse_assets(self):
        import gnoc_core.cli as CLI
        req = CLI.endpoint_hunt_request("hunt s3://" + BUCKET)
        self.assertIsNotNone(req)
        self.assertEqual(req["endpoints"][0]["asset"]["kind"], "bucket")
        self.assertTrue(req["loop"])
        req2 = CLI.endpoint_hunt_request("hunt " + CONTAINER)
        self.assertEqual(req2["endpoints"][0]["asset"]["kind"], "container")
        self.assertIsNone(CLI.endpoint_hunt_request("what is s3://" + BUCKET + "?"))
        self.assertEqual(CLI.mission_endpoint_request("mission s3://" + BUCKET), "s3://" + BUCKET)


class _FakeNet(unittest.TestCase):
    """Shared temp workspace + mocked gate/send for the two asset tools."""

    def setUp(self):
        self.ws = _ws()
        self.saved = (E.WS, G.WS, G.STATE.ws)
        E.WS = G.WS = G.STATE.ws = self.ws
        self.bucket_prog = E.authorize("s3://" + BUCKET + "?region=us-east-1", line="hunt bucket", ws=self.ws)["program"]
        self.container_prog = E.authorize(CONTAINER, line="hunt image", ws=self.ws)["program"]
        self.calls = []
        self.responses = {}
        self.pol = {"network_ok": True, "status": "OK", "rate": 1000.0, "evidence": "", "header": []}

    def tearDown(self):
        E.WS, G.WS, G.STATE.ws = self.saved
        shutil.rmtree(self.ws, ignore_errors=True)

    def _resp(self, status=200, body="", headers=None):
        return {"status": status, "len": len(body), "body": body, "headers": headers or {}, "via_used": "direct"}

    def _fake_send(self, program, pol, url, method="GET", headers=None, body=None, **kw):
        self.calls.append({"program": program, "url": url, "method": method, "headers": dict(headers or {}), "body": body})
        fn = self.responses.get(url)
        if callable(fn):
            return fn(url, method, headers or {}), "targets/%s/hunts/raw/fake.json" % program
        if fn is not None:
            return fn, "targets/%s/hunts/raw/fake.json" % program
        return self._resp(200, "{}"), "targets/%s/hunts/raw/fake.json" % program

    def _patch(self):
        return (mock.patch.object(N, "_program_gate", return_value=(self.pol, None)),
                mock.patch.object(N, "_send", side_effect=self._fake_send))


class BucketTool(_FakeNet):
    def test_check_sweep_is_get_only_and_reports_codes(self):
        base = f"https://{BUCKET}.s3.us-east-1.amazonaws.com/"
        self.responses.update({
            base + "?list-type=2&max-keys=10": self._resp(200, "<ListBucketResult><Contents/></ListBucketResult>"),
            base + "?policy": self._resp(403, "<Error><Code>AccessDenied</Code></Error>"),
            base + "?website": self._resp(404, "<Error><Code>NoSuchWebsiteConfiguration</Code></Error>"),
            base + "?acl": self._resp(200, "<AccessControlPolicy/>"),
        })
        p1, p2 = self._patch()
        with p1, p2:
            out = TA.t_bucket_probe(_ctx(self.bucket_prog), action="check")
        self.assertIn("HTTP 200", out)
        self.assertIn("policy", out)
        self.assertIn("[AccessDenied]", out)
        self.assertIn("[NoSuchWebsiteConfiguration]", out)
        self.assertEqual({c["method"] for c in self.calls}, {"GET"})
        self.assertEqual(len(self.calls), 14)
        self.assertTrue(all(c["url"].startswith(base) for c in self.calls))
        self.assertTrue(all(c["program"] == self.bucket_prog for c in self.calls))

    def test_list_get_put_and_refusals(self):
        base = f"https://{BUCKET}.s3.us-east-1.amazonaws.com/"
        self.responses[base + "?list-type=2&max-keys=5&prefix=logs%2F"] = self._resp(200, '{"keys":["a"]}')
        self.responses[base + "secret.txt"] = self._resp(200, "hello bucket")
        p1, p2 = self._patch()
        with p1, p2:
            out = TA.t_bucket_probe(_ctx(self.bucket_prog), action="list", prefix="logs/", max_keys=5)
            self.assertIn("HTTP 200", out)
            got = TA.t_bucket_probe(_ctx(self.bucket_prog), action="get", key="secret.txt")
            self.assertIn("hello bucket", got)
            put = TA.t_bucket_probe(_ctx(self.bucket_prog), action="put", key="gnoc-probe.txt", body="x")
            self.assertIn("PUT is a write", put)
            self.assertEqual(self.calls[-1]["method"], "PUT")
            self.assertEqual(self.calls[-1]["body"], "x")
            self.assertIn("key=<object key> is required", TA.t_bucket_probe(_ctx(self.bucket_prog), action="get"))
            self.assertIn("not an in-scope bucket",
                          TA.t_bucket_probe(_ctx(self.bucket_prog), target="other-bucket", action="list"))
            self.assertIn("needs an active hunt program",
                          TA.t_bucket_probe(_ctx("no-such-program"), action="list"))

    def test_put_requires_approval_and_reads_do_not(self):
        read = G._approval_required("bucket_probe", {"action": "check"}, _ctx(self.bucket_prog, auto=False))
        self.assertFalse(read)
        put = G._approval_required("bucket_probe", {"action": "put", "key": "k"}, _ctx(self.bucket_prog, auto=False))
        self.assertTrue(put)
        put_auto = G._approval_required("bucket_probe", {"action": "put", "key": "k"}, _ctx(self.bucket_prog, auto=True))
        self.assertFalse(put_auto)
        self.assertFalse(G._approval_required("container_probe", {"action": "inspect"},
                                              _ctx(self.container_prog, auto=False)))


class ContainerTool(_FakeNet):
    def _seed_container_responses(self):
        token = "TOKENVALUE_XYZ_12345"

        def guarded(body):
            def one(url, method, headers):
                if headers.get("Authorization", "").startswith("Bearer "):
                    return self._resp(200, body)
                return self._resp(401, "{}", {"WWW-Authenticate":
                                              'Bearer realm="https://ghcr.io/token",service="ghcr.io",'
                                              'scope="repository:demo-org/demo-app:pull"'})
            return one

        self.responses["https://ghcr.io/v2/"] = guarded("{}")
        self.responses["https://ghcr.io/token?service=ghcr.io&scope=repository%3Ademo-org%2Fdemo-app%3Apull"] = \
            self._resp(200, json.dumps({"token": token}))
        self.responses["https://ghcr.io/v2/demo-org/demo-app/tags/list"] = guarded(json.dumps({"tags": ["1.2", "latest"]}))
        self.responses["https://ghcr.io/v2/demo-org/demo-app/manifests/1.2"] = guarded(json.dumps({
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{"platform": {"os": "linux", "architecture": "amd64"}, "digest": DIGEST_A, "size": 10}]}))
        self.responses[f"https://ghcr.io/v2/demo-org/demo-app/manifests/{DIGEST_A}"] = guarded(json.dumps({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": DIGEST_B, "size": 123},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": 10, "digest": DIGEST_C}]}))
        self.responses[f"https://ghcr.io/v2/demo-org/demo-app/blobs/{DIGEST_B}"] = guarded(json.dumps({
            "created": "2026-01-01T00:00:00Z", "architecture": "amd64", "os": "linux",
            "config": {"User": "1000:1000", "Env": ["PATH=/bin", "API_TOKEN=supersecretvalue"],
                       "Entrypoint": ["/app"]},
            "history": [{"created_by": "RUN echo hi"}],
            "rootfs": {"diff_ids": ["sha256:zzz"]}}))
        return token

    def test_inspect_hides_env_values_by_default_and_never_prints_the_token(self):
        token = self._seed_container_responses()
        p1, p2 = self._patch()
        with p1, p2:
            out = TA.t_container_probe(_ctx(self.container_prog), action="inspect")
        self.assertNotIn(token, out)
        self.assertIn("tags: HTTP 200  count=2", out)
        self.assertIn("index/list resolved to linux/amd64", out)
        self.assertIn("layers: 1", out)
        self.assertIn("API_TOKEN=<16 chars redacted>", out)
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("1000:1000", out)
        self.assertIn("RUN echo hi", out)
        # token requested once, then ping and the repo calls used Bearer auth
        auth_calls = [c for c in self.calls if c["headers"].get("Authorization", "").startswith("Bearer ")]
        self.assertGreaterEqual(len(auth_calls), 4)
        token_calls = [c for c in self.calls if "ghcr.io/token" in c["url"]]
        self.assertTrue(token_calls)
        self.assertNotIn("Authorization", json.dumps([c["headers"] for c in token_calls]))

    def test_inspect_can_show_values_when_asked(self):
        self._seed_container_responses()
        p1, p2 = self._patch()
        with p1, p2:
            out = TA.t_container_probe(_ctx(self.container_prog), action="inspect", show_values=True)
        self.assertIn("API_TOKEN=supersecretvalue", out)
        self.assertIn("[secret-looking key]", out)

    def test_target_mismatch_and_bad_action(self):
        self._seed_container_responses()
        p1, p2 = self._patch()
        with p1, p2:
            self.assertIn("not an in-scope container",
                          TA.t_container_probe(_ctx(self.container_prog), target="ghcr.io/demo-org/other:1", action="inspect"))
            self.assertIn("action must be one of", TA.t_container_probe(_ctx(self.container_prog), action="push"))
            self.assertIn("needs an active hunt program",
                          TA.t_container_probe(_ctx("no-such-program"), action="inspect"))

    def test_layers_scans_in_memory_for_paths_and_secret_like_strings(self):
        self._seed_container_responses()
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w:gz") as tf:
            data = b"API_KEY=EXAMPLE_NOT_A_REAL_SECRET_123\n"
            ti = tarfile.TarInfo("app/.env")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
            blob = b"hello"
            ti2 = tarfile.TarInfo("app/index.js")
            ti2.size = len(blob)
            tf.addfile(ti2, io.BytesIO(blob))
        tar_bytes = layer.getvalue()
        p1, p2 = self._patch()
        with p1, p2, mock.patch.object(TA, "_fetch_bytes",
                                       return_value=(200, {"Content-Type": "application/gzip"}, tar_bytes, "u", "")):
            out = TA.t_container_probe(_ctx(self.container_prog), action="layers", max_layers=1, max_bytes=200000)
        self.assertIn("app/.env", out)
        self.assertIn("SECRET-LIKE [api-key-assignment]", out)
        self.assertIn("scanned", out)
        # nothing was extracted to disk
        self.assertEqual([n for n in os.listdir(self.ws) if n.endswith(".env")], [])

    def test_off_host_redirect_is_not_followed(self):
        self._seed_container_responses()
        p1, p2 = self._patch()
        with p1, p2, mock.patch.object(TA, "_fetch_bytes", return_value=(
                302, {"Location": "https://cdn.other-party.example/blob?x=1"}, b"", "u", "")):
            out = TA.t_container_probe(_ctx(self.container_prog), action="layers", max_layers=1)
        self.assertIn("redirects to https://cdn.other-party.example", out)
        self.assertIn("not followed", out)


class ToolWiring(unittest.TestCase):
    def test_asset_tools_are_registered_everywhere_they_belong(self):
        import gnoc_core.approval as approval
        import gnoc_core.receipts as receipts
        for name in ("bucket_probe", "container_probe"):
            self.assertIn(name, G.TOOLS)
            self.assertIn(name, G.HUNT_TOOLS)
            self.assertIn(name, G.WORKER_TOOLS)
            self.assertIn(name, G.ACTING_TOOLS)
            self.assertIn(name, approval.NETWORK_TOOLS)
            self.assertIn(name, receipts.RECEIPT_TOOLS)
            self.assertIn(name, G.TOOLS)   # schema/impl match is pinned by test_gnoc_agent too

    def test_a_hold_phrase_does_not_stop_a_read_but_does_stop_a_bucket_write(self):
        import gnoc_core.approval as approval
        ctx = G.Ctx({"program": "p", "auto": True, "_turn_text": "just tell me what it holds, do not do it"})
        self.assertIsNone(approval._told_not_to(ctx, "container_probe", {"action": "inspect"}))
        self.assertIsNone(approval._told_not_to(ctx, "bucket_probe", {"action": "check"}))
        self.assertIn("held, not run", approval._told_not_to(ctx, "bucket_probe", {"action": "put", "key": "x"}))



class AssetCLI(_FakeNet):
    """`gnoc asset ...`: the same bucket_probe / container_probe tools from a shell (gnoc code)."""

    def _run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = TA.cli(argv, ws=self.ws)
        return rc, buf.getvalue()

    def test_bucket_check_uses_the_patched_gate_and_prints_the_tool_output(self):
        p1, p2 = self._patch()
        with p1, p2:
            rc, out = self._run_cli(["bucket", "check", "--program", self.bucket_prog])
        self.assertEqual(rc, 0, out)
        self.assertIn("bucket_probe s3://" + BUCKET, out)
        self.assertEqual(len(self.calls), 14)
        self.assertTrue(all(c["program"] == self.bucket_prog for c in self.calls))

    def test_container_ping_uses_the_patched_gate(self):
        self.responses["https://ghcr.io/v2/"] = self._resp(200, "{}")
        p1, p2 = self._patch()
        with p1, p2:
            rc, out = self._run_cli(["container", "ping", "--program", self.container_prog])
        self.assertEqual(rc, 0, out)
        self.assertIn("container_probe ghcr.io/demo-org/demo-app:1.2", out)
        self.assertIn("ping: HTTP 200", out)

    def test_refusals_usage_and_the_wrong_asset_kind(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HUNT_TARGET", None)
            rc, out = self._run_cli(["bucket", "check"])
        self.assertEqual(rc, 1)
        self.assertIn("no asset program", out)
        rc, out = self._run_cli(["bucket", "frobnicate", "--program", self.bucket_prog])
        self.assertEqual(rc, 2)
        self.assertIn("action must be one of", out)
        rc, out = self._run_cli(["container", "ping", "--program", self.bucket_prog])
        self.assertEqual(rc, 1)
        self.assertIn("has no container", out)
        rc, out = self._run_cli(["bucket", "check", "--not-an-option", "x"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown option", out)

    def test_put_needs_a_terminal_and_explicit_confirmation(self):
        p1, p2 = self._patch()
        with p1, p2, mock.patch.object(sys, "stdin", io.StringIO()):   # not a tty
            rc, out = self._run_cli(["bucket", "put", "--program", self.bucket_prog, "--key", "x.txt"])
        self.assertEqual(rc, 1)
        self.assertIn("bucket put is a write", out)
        self.assertEqual(self.calls, [])

        class Tty(io.StringIO):
            def isatty(self):
                return True

        with p1, p2, mock.patch.object(sys, "stdin", Tty()), mock.patch("builtins.input", return_value="no"):
            rc, out = self._run_cli(["bucket", "put", "--program", self.bucket_prog, "--key", "x.txt"])
        self.assertEqual(rc, 1)
        self.assertIn("not confirmed", out)
        self.assertEqual(self.calls, [])

        with p1, p2, mock.patch.object(sys, "stdin", Tty()), mock.patch("builtins.input", return_value="put"):
            rc, out = self._run_cli(["bucket", "put", "--program", self.bucket_prog, "--key", "x.txt"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.calls[-1]["method"], "PUT")
        self.assertTrue(self.calls[-1]["url"].endswith("/x.txt"))

    def test_brief_prints_the_asset_guidance_and_the_gnoc_asset_commands(self):
        rc, out = self._run_cli(["brief", "--program", self.bucket_prog, "--goal", "check public access"])
        self.assertEqual(rc, 0, out)
        self.assertIn("ASSET HUNT", out)
        self.assertIn("BUCKET s3://" + BUCKET, out)
        self.assertIn("gnoc asset bucket check", out)
        self.assertIn("gnoc asset bucket get --key K", out)
        self.assertIn("OBJECT STORAGE BUCKET", out)
        self.assertIn("FOCUS: check public access.", out)
        rc, out = self._run_cli(["brief", "--program", self.container_prog])
        self.assertEqual(rc, 0, out)
        self.assertIn("CONTAINER ghcr.io/demo-org/demo-app:1.2", out)
        self.assertIn("gnoc asset container inspect", out)


class CodeAssetSyntax(unittest.TestCase):
    """`gnoc code --endpoint <asset>` carries the gnoc chat asset guidance and `gnoc asset` CLI."""

    def test_launcher_ships_the_asset_code_syntax(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "gnoc"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('for flag in ("--endpoint", "--hunt-endpoint", "--asset"):', src)
        self.assertIn('"asset": lambda: sys.exit(__import__("gnoc_tools.assets", fromlist=["cli"]).cli(args, WS))', src)
        self.assertIn("code_brief(got[\"asset\"], got[\"program\"], goal=goal)", src)
        self.assertIn("gnoc code [bugbounty|website|<path>] [--on desktop] [--model <name>] [--endpoint|--asset", src)
        self.assertIn("gnoc asset bucket <check|list|get|head>", src)
        self.assertIn("gnoc asset container <inspect|ping|tags|manifest|config|layers>", src)

    def test_code_brief_covers_every_asset_kind(self):
        samples = ["s3://" + BUCKET, CONTAINER, REPO, "app:com.example.demo", "ip:93.184.216.34",
                   "cidr:93.184.216.0/24", "asset:demo-asset"]
        for raw in samples:
            asset = A.from_any(raw)
            self.assertIsNotNone(asset, raw)
            text = TA.code_brief(asset, "endpoint-demo")
            self.assertIn("ASSET HUNT - one operator-authorized", text, raw)
            self.assertIn("SCOPE HANDLE: endpoint-demo", text, raw)
            self.assertIn("IN SCOPE: exactly this asset", text, raw)
            self.assertIn("FOCUS:", text, raw)
        self.assertIn("gnoc asset container", TA.code_brief(A.from_any(CONTAINER), "p"))
        self.assertIn("gnoc asset bucket", TA.code_brief(A.from_any("s3://" + BUCKET), "p"))



class ApprovalsOffAndNewFeatures(unittest.TestCase):
    """2026-12-19: /approvals off covers the new asset / endpoint / approvals features and the taint + copy walls."""

    def _ctx(self, **s):
        return G.Ctx({"program": "endpoint-z3namie-998.zendesk-staging.com", **s})

    def test_readonly_new_gnoc_commands_never_ask_even_after_taint(self):
        tainted = self._ctx(_tainted=["http_request"])
        for args in ("asset bucket check", "asset container inspect", "asset brief",
                     "approvals list", "approvals show 2", "endpoint status"):
            self.assertFalse(G._approval_required("gnoc", {"args": args}, tainted), args)
        for args in ("asset bucket put --key x", "approvals approve 3", "approvals deny 3"):
            self.assertTrue(G._approval_required("gnoc", {"args": args}, tainted), args)
        self.assertEqual(G._gnoc_class("asset bucket check")[0], "read")
        self.assertEqual(G._gnoc_class("approvals list")[0], "read")
        self.assertEqual(G._gnoc_class("approvals approve 3")[0], "control")
        self.assertEqual(G._gnoc_class("endpoint status")[0], "read")
        self.assertEqual(G._gnoc_class("endpoint add s3://demo-bucket")[0], "write")

    def test_readonly_new_bash_commands_are_read_only_and_writes_are_not(self):
        for cmd in ("gnoc asset bucket check", "gnoc asset bucket list --prefix logs/",
                    "gnoc asset container inspect", "gnoc asset brief", "gnoc approvals list",
                    "gnoc endpoint status"):
            self.assertTrue(G._bash_readonly(cmd), cmd)
        for cmd in ("gnoc asset bucket put --key x", "gnoc approvals approve 3", "gnoc endpoint add s3://b"):
            self.assertFalse(G._bash_readonly(cmd), cmd)

    def test_approvals_off_lifts_the_taint_and_copy_walls_for_the_new_work(self):
        cmd = ("cd /tmp/raw && python3 - <<'EOF'\n"
               "import json,glob\nfor f in sorted(glob.glob('*.json')):\n"
               "    d=json.load(open(f))\n    print(d['request']['url'])\nEOF\n")
        untrusted = '{"request":{"url":"https://z3namie-998.zendesk-staging.com/api/v2/voice"}}'
        off = self._ctx(auto=True, approvals_off=True, _tainted=["http_request"], _untrusted_text=[untrusted])
        self.assertFalse(G._approval_required("bash", {"command": cmd}, off),
                         "/approvals off must let the capture-inspection command run")
        self.assertFalse(G._approval_required(
            "bash", {"command": "echo https://z3namie-998.zendesk-staging.com/x"}, off))
        normal = self._ctx(_tainted=["http_request"], _untrusted_text=[untrusted])
        self.assertTrue(G._approval_required("bash", {"command": cmd}, normal),
                        "without /approvals off a tainted turn still asks")
        # always-ask rules stay under /approvals off
        self.assertTrue(G._approval_required("scan", {"url": "https://z3namie-998.zendesk-staging.com"}, off))
        self.assertTrue(G._approval_required("gnoc", {"args": "stop"}, off))
        self.assertTrue(G._approval_required("git", {"action": "commit", "message": "x"}, off))
        self.assertTrue(G._approval_required("gnoc", {"args": "approvals approve 3"}, off))
        self.assertTrue(G._approval_required("bucket_probe", {"action": "put", "key": "x"}, off) is False)
        # /approvals off / on and /auto on / off set and clear the session switch
        for line, want in (("/approvals off", True), ("/approvals on", False),
                           ("/auto on", True), ("/auto off", False)):
            ctx = self._ctx()
            agent = type("A", (), {"ctx": ctx, "s": ctx.s, "save": lambda self: None})()
            with contextlib.redirect_stdout(io.StringIO()):
                G.handle_slash(agent, line, {})
            self.assertIs(bool(ctx.s.get("approvals_off")), want, line)

    def test_skip_permissions_launch_has_approvals_off_from_the_start(self):
        """`gnoc chat -s-p` never asks where /approvals off would not, and saves nothing into the chat."""
        url = "https://example.com/api/v2/voice"
        taint = {"_tainted": ["http_request"], "_untrusted_text": ['{"url":"' + url + '"}']}
        calls = [("bash", {"command": "touch /tmp/x"}), ("write_file", {"path": "/tmp/x", "content": "x"}),
                 ("bash", {"command": f"echo {url} > /tmp/x"}), ("scan", {"url": url}),
                 ("gnoc", {"args": "stop"}), ("git", {"action": "commit", "message": "x"})]
        was = G.SKIP_PERMS[0]
        try:
            G.SKIP_PERMS[0] = False
            asked = [G._approval_required(n, a, self._ctx(auto=True, approvals_off=True, **taint)) for n, a in calls]
            G.SKIP_PERMS[0] = True
            ctx = self._ctx(**taint)
            got = [G._approval_required(n, a, ctx) for n, a in calls]
            self.assertTrue(ctx.auto)
            self.assertNotIn("approvals_off", ctx.s)   # saved with the chat: a later resume would inherit it
        finally:
            G.SKIP_PERMS[0] = was
        for (name, args), off, skip in zip(calls, asked, got):
            self.assertFalse(skip and not off, f"-s-p asks where /approvals off does not: {name} {args}")
        self.assertEqual(got, [False, False, False, True, True, True])

    def test_asking_a_scanner_for_its_version_is_not_a_scan(self):
        import gnoc_defend as D
        for cmd in ("nmap --version", "nuclei -version", "sqlmap --help", "nmap -V 2>/dev/null", "ffuf -h 2>&1",
                    "which nmap && nmap --version | head -1"):
            self.assertFalse(D.scans_remote(cmd), cmd)
        for cmd in ("nmap", "nmap --version example.com", "nmap --version $(nmap example.com)", "nmap -h -iL t.txt",
                    "nmap --version; nmap example.com", "nmap --version `nmap example.com`", "httpx -u example.com",
                    "nmap --version > /tmp/x example.com"):
            self.assertTrue(D.scans_remote(cmd), cmd)


class HookGate(unittest.TestCase):
    """The bash scope hook must not turn a typed asset row into a broad host allow.

    A BUCKET scope writes its own exact =host rows (so the hook allows that bucket's endpoints);
    a CONTAINER or CIDR row is path/range-scoped and is enforced by the Python gate, so the hook
    must NOT derive "=ghcr.io" or an IP from it.
    """

    def setUp(self):
        # Prefer the hooks this release SHIPS (harness/hooks in a release tree): the workspace copy in
        # .claude/hooks is refreshed by gnoc_setup, but a test that launches the operator's older installed
        # gnoc can clobber it mid-run with that release's hooks. The live workspace has no harness/ dir.
        hook_src = next((p for p in (os.path.join(HERE, "..", "harness", "hooks", "scope-gate.sh"),
                                     os.path.join(HERE, "..", ".claude", "hooks", "scope-gate.sh"))
                         if os.path.isfile(p)), "")
        if not hook_src:
            self.skipTest("scope-gate.sh is not installed in this workspace")
        if not shutil.which("jq"):
            self.skipTest("jq is not installed: the bash scope hook is installed inactive without it")
        with open(hook_src, encoding="utf-8") as fh:
            m = re.search(r"\.\*/([A-Za-z_.]+)\\\)", fh.read())
        name = m.group(1) if m else "the workspace"
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-assets-hook-"), name)
        os.makedirs(os.path.join(self.ws, "targets"))
        os.makedirs(os.path.join(self.ws, ".claude", "hooks"))
        shutil.copy(hook_src, os.path.join(self.ws, ".claude", "hooks", "scope-gate.sh"))
        self.hook = os.path.join(self.ws, ".claude", "hooks", "scope-gate.sh")
        self.bucket = E.authorize("s3://" + BUCKET, line="hunt bucket", ws=self.ws)["program"]
        self.container = E.authorize(CONTAINER, line="hunt image", ws=self.ws)["program"]
        self.ip = E.authorize("ip:93.184.216.34", line="hunt ip", ws=self.ws)["program"]
        self.cidr = E.authorize("cidr:93.184.216.0/24", line="hunt cidr", ws=self.ws)["program"]

    def tearDown(self):
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _run(self, program, cmd):
        payload = {"tool_name": "Bash", "tool_input": {"command": f"HUNT_TARGET={program} {cmd}"},
                   "cwd": self.ws, "session_id": "asset-hook-test"}
        env = {k: v for k, v in os.environ.items() if k != "HUNT_TARGET"}
        # a known-good PATH: another test in the same process can leave a stripped PATH behind, and the
        # hook fails OPEN when its jq call is not found (the exact reason this is asserted in setUp too)
        env["PATH"] = os.pathsep.join(["/usr/bin", "/bin", os.environ.get("PATH", "")])
        p = subprocess.run([gnoc_compat.BASH, self.hook], input=json.dumps(payload), capture_output=True, text=True,
                           env=env, cwd=self.ws, timeout=30)
        return p.returncode, (p.stderr or p.stdout).strip()

    def test_bucket_host_row_is_allowed_and_another_bucket_is_not(self):
        rc, msg = self._run(self.bucket, f"curl -s https://{BUCKET}.s3.amazonaws.com/")
        self.assertEqual(rc, 0, f"the scoped bucket host must pass the hook: {msg}")
        rc, msg = self._run(self.bucket, "curl -s https://another-bucket.s3.amazonaws.com/")
        self.assertEqual(rc, 2, f"another bucket must be blocked: {msg}")

    def test_container_and_cidr_rows_never_become_host_allows(self):
        for cmd in ("curl -s https://ghcr.io/v2/demo-org/demo-app/manifests/1.2",
                    "curl -s https://ghcr.io/anything"):
            rc, msg = self._run(self.container, cmd)
            self.assertEqual(rc, 2, f"a CONTAINER row must not open the registry host in bash: {msg}")
        rc, msg = self._run(self.cidr, "curl -s http://93.184.216.44/")
        self.assertEqual(rc, 2, f"a CIDR row is path/range-gated in Python, not in the hook: {msg}")

    def test_an_ip_row_still_matches_that_exact_ip_in_bash(self):
        rc, msg = self._run(self.ip, "curl -s http://93.184.216.34/")
        self.assertEqual(rc, 0, f"the exact scoped IP must pass the hook: {msg}")


if __name__ == "__main__":
    unittest.main()
