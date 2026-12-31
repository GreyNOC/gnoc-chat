#!/usr/bin/env python3
"""What the 2026-12-28 review of web reading, research and model freeing found. No outside request: a loopback server
and mocks."""
import http.server
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import TimeoutError as Late
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_research as R  # noqa: E402
import gnoc_web as W  # noqa: E402
from gnoc_core import llm, warm  # noqa: E402


class _Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/round" and "seen=1" not in (self.headers.get("cookie") or ""):
            self.send_response(302)
            for k, v in (("Set-Cookie", "seen=1; Path=/"), ("Location", "/round"), ("Content-Length", "0")):
                self.send_header(k, v)
            return self.end_headers()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        try:
            for _ in range({"/big": 100, "/drip": 60}.get(self.path, 1)):
                self.wfile.write(b"x" * 262144 if self.path == "/big" else "<p>café</p>".encode("latin-1"))
                if self.path == "/drip":
                    self.wfile.flush()
                    time.sleep(0.1)
        except OSError:
            pass


class Reading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]
        cls.site = f"http://pinned.invalid:{cls.port}"     # never resolves: only the checked address can reach it

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def read(self, path):
        with mock.patch.object(W.socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("127.0.0.1", 0))]), \
                mock.patch.object(W, "_public", lambda ip: True):
            return W.fetch(self.site + path)

    def test_it_connects_to_the_address_that_was_checked(self):
        ok, text = self.read("/")
        self.assertTrue(ok, text)
        self.assertIn("café", text)     # and a page that names no charset is not read as mojibake

    def test_a_site_that_sets_a_cookie_on_the_way_is_read(self):
        self.assertTrue(self.read("/round")[0])

    def test_a_huge_page_is_read_up_to_the_limit(self):
        ok, text = self.read("/big")
        self.assertTrue(ok)
        self.assertLess(len(text), W.MAX_PAGE + 200)
        self.assertIn("only its first", text)

    def test_a_page_that_trickles_is_given_up_on(self):
        W._here.ips = {"pinned.invalid": ["127.0.0.1"]}
        self.addCleanup(W._here.ips.clear)
        t0 = time.monotonic()
        with self.assertRaises(Exception):
            W._get(self.site + "/drip", 1)
        self.assertLess(time.monotonic() - t0, 4)

    def test_addresses_that_lead_inside_are_refused(self):
        for ip in ("127.0.0.1", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::", "fec0::1", "100.64.1.1", "a..b"):
            self.assertFalse(W.public_host(ip), ip)
        self.assertTrue(W.public_host("8.8.8.8"))

    def test_an_address_two_parsers_read_differently_is_refused(self):
        for url in ("http://good.invalid\\@127.0.0.1/", "http://a b/", "http://x:99999/", "http://[bad/"):
            self.assertIsNone(W._plain(url), url)
        self.assertEqual(W._plain("http://me:pw@Site.invalid./a"), "http://site.invalid/a")

    def test_a_hostile_page_cannot_hold_the_app(self):
        for bad in ("<" * 150000, "<script" * 40000, "<!--" * 40000, "<li" * 60000, "<br" + " " * 200000):
            t0 = time.monotonic()
            W.to_text(bad, "text/html")
            self.assertLess(time.monotonic() - t0, 2, bad[:10])

    def test_less_than_is_not_a_tag(self):
        self.assertEqual(W.to_text("<div>p < 0.05 and q > 3<script>a<b</script></div>", "text/html"), "p < 0.05 and q > 3")


def _paper(**kw):
    return {"title": "A trial of the green lamp in winter", "year": 2020, "authors": ["A B"], "venue": "", "url": "https://p.invalid/1",
            "open": "", "cited": 1, "retracted": False, "type": "article", "abstract": "green lamp winter trial", **kw}


class _Reply:
    status_code = 200

    def __init__(self, data):
        self.json = lambda: data


class Research(unittest.TestCase):
    def test_pages_in_other_scripts_are_read(self):
        for page, q in (("Квантовые компьютеры решают некоторые задачи быстрее обычных компьютеров в лаборатории.",
                         "квантовые компьютеры задачи"),
                        ("メニュー\n量子コンピュータは特定の計算を従来の計算機より高速に実行できると報告されています。", "量子コンピュータの計算速度"),
                        ("양자컴퓨터는 특정한 계산을 기존 컴퓨터보다 훨씬 빠르게 수행할 수 있다고 연구진이 여러 번 보고했습니다.",
                         "양자컴퓨터 계산")):
            self.assertTrue(R.passages(page, q), q)
            self.assertEqual(R.passages("Nothing here is about that at all, it is a page on gardening in the spring.", q), [])

    def test_a_long_sentence_is_not_cut_before_the_answer(self):
        page = "word " * 400 + "the zebrafish heart regrows after injury " + "word " * 50
        self.assertIn("zebrafish", " ".join(R.passages(page, "zebrafish heart")))

    def test_one_odd_row_does_not_lose_the_others(self):
        good = {"title": "Good", "id": "https://o.invalid/1", "authorships": [None, {"author": None}]}
        with mock.patch.object(W, "_api_get", lambda *a, **k: _Reply({"results": [None, "x", good]})):
            self.assertEqual([p["title"] for p in R._openalex("q", 5)[0]], ["Good"])
        item = {"title": ["T"], "DOI": "1/2", "author": [{"given": None, "family": "Li"}], "updated-by": [{"type": "withdrawal"}]}
        with mock.patch.object(W, "_api_get", lambda *a, **k: _Reply({"message": {"items": [None, item]}})), \
                mock.patch.object(R, "_wait", lambda *a: None):
            got = R._crossref("q", 5)[0]
        self.assertEqual((got[0]["authors"], got[0]["retracted"]), (["Li"], True))
        self.assertEqual(R._host("http://[broken/x"), "")

    def test_a_retraction_either_index_knows_of_counts(self):
        with mock.patch.object(R, "_openalex", lambda q, n: ([_paper()], "")), \
                mock.patch.object(R, "_europepmc", lambda q, n: ([], "")), \
                mock.patch.object(R, "_arxiv", lambda q, n: ([_paper(retracted=True)], "")):
            got, _ = R.papers("green lamp winter")
        self.assertEqual([p["retracted"] for p in got], [True])

    def test_an_outage_is_not_nothing_found(self):
        with mock.patch.object(W, "search", lambda *a: (None, "search failed: DNSError")), \
                mock.patch.object(R, "papers", lambda *a: ([], ["OpenAlex answered HTTP 503"])):
            text, read = R.research("anything at all")
        self.assertTrue(text.startswith(R.DID_NOT_WORK), text)
        self.assertEqual(read, [])
        with mock.patch.object(W, "search", lambda *a: ([], "")), mock.patch.object(R, "papers", lambda *a: ([], [])):
            self.assertEqual(R.research("anything at all"), ("", []))

    def test_a_slow_page_keeps_neither_the_others_nor_the_program(self):
        rows = [("Slow", "https://slow.invalid/", ""), ("Quick", "https://quick.invalid/", "")]

        def fetch(url, *a):
            if "slow" in url:
                time.sleep(30)
            return True, "200 x\n\nThe green lamp works well in the winter, as the trial has shown."

        def late(jobs, timeout):       # what as_completed raised before Python 3.11
            time.sleep(0.3)
            yield from [j for j in jobs if j.done()]
            raise Late()
        with mock.patch.object(W, "search", lambda *a: (rows, "")), mock.patch.object(W, "fetch", fetch), \
                mock.patch.object(R, "as_completed", late):
            text, read = R.research("green lamp winter", "web")
        self.assertEqual(read, ["https://quick.invalid/"])
        self.assertIn("slow.invalid", text)
        self.assertTrue(all(t.daemon for t in threading.enumerate() if t.name == "gnoc-research"))


class Links(unittest.TestCase):
    def test_the_same_link_written_another_way_is_not_made_up(self):
        seen = ["https://a.invalid/x?p=1&q=2 https://arxiv.org/abs/2401.01234v2 https://b.invalid/y"]
        for link in ("https://a.invalid/x?p=1&amp;q=2", "https://arxiv.org/pdf/2401.01234", "https://arxiv.org/abs/2401.01234",
                     "https://b.invalid/y。", "“https://b.invalid/y”", "https://b.invalid/y…", "{https://b.invalid/y}",
                     "http://localhost:3000/app", "http://127.0.0.1:8080/"):
            self.assertEqual(R.unseen_links(f"See {link}", seen), [], link)

    def test_a_page_that_was_not_there_is_not_shown(self):
        self.assertEqual(len(R.unseen_links("https://c.invalid/p", ["404 https://c.invalid/p\n\nnot found"])), 1)
        self.assertEqual(R.unseen_links("https://c.invalid/p", ["200 https://c.invalid/p\n\nhere"]), [])

    def test_links_of_results_long_gone_are_known(self):
        self.assertEqual(R.unseen_links("https://d.invalid/p", [], known=["d.invalid/p"]), [])


class Freeing(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gnoc-open-")
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)
        for m in (mock.patch.object(warm, "_open_dir", lambda: self.dir),):
            m.start()
            self.addCleanup(m.stop)
        self.other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(self.other.wait)
        self.addCleanup(self.other.kill)

    def put(self, name, text=""):
        with open(os.path.join(self.dir, name), "w") as fh:
            fh.write(text)

    def test_an_open_chat_counts_and_a_closing_one_does_not(self):
        self.put(str(self.other.pid), warm._born(self.other.pid))
        self.assertTrue(warm.others_open())
        os.replace(os.path.join(self.dir, str(self.other.pid)), os.path.join(self.dir, f"{self.other.pid}.closing"))
        self.assertFalse(warm.others_open())
        self.assertEqual(warm.closing(), {self.other.pid})

    def test_a_number_given_to_another_program_does_not_count(self):
        self.assertTrue(warm._born(self.other.pid))
        self.put(str(self.other.pid), "1")
        self.assertFalse(warm.others_open())
        self.assertEqual(os.listdir(self.dir), [])

    def test_nothing_is_loaded_after_closing(self):
        with mock.patch.dict(warm._OPEN, {}) if isinstance(warm._OPEN, dict) else mock.patch.object(warm, "_OPEN", [False]), \
                mock.patch.object(warm, "others_open", lambda: False), \
                mock.patch.object(llm, "_other_chats_open", lambda: False), \
                mock.patch.object(warm.urllib.request, "urlopen", side_effect=AssertionError("asked")):
            self.assertFalse(warm._load("m", "local"))

    @unittest.skipUnless(os.path.isdir("/proc/self"), "needs /proc")
    def test_a_wrapper_around_a_chat_is_not_a_chat(self):
        real = os.listdir
        lines = {"70001": b"timeout\x0020\x00gnoc\x00chat\x00", "70002": b"/bin/sh\x00/x/gnoc\x00chat\x00"}

        def opened(path, *a, **k):
            pid = str(path).split("/")[2] if str(path).startswith("/proc/7000") else ""
            return __import__("io").BytesIO(lines[pid]) if pid in lines else open(path, *a, **k)
        for pids, want in ((["70001"], False), (["70001", "70002"], True)):
            with mock.patch.object(llm.os, "listdir", lambda p, pids=pids: pids if p == "/proc" else real(p)), \
                    mock.patch.object(llm, "open", opened, create=True):
                self.assertEqual(llm._other_chats_open(), want)
            self.put("70002.closing")
            os.remove(os.path.join(self.dir, "70002.closing"))


class EverySystem(unittest.TestCase):
    """Wrong on Windows only, where these ran for the first time on 2026-12-28."""

    def test_the_secret_stores_are_secret(self):
        import gnoc_secrets
        home = os.path.realpath(os.path.expanduser("~"))
        for parts in ((".ssh", "known_hosts"), (".aws", "config"), (".config", "gh", "x"), (".docker", "config.json")):
            self.assertTrue(gnoc_secrets.is_secret_path(os.path.join(home, *parts)), parts)
        self.assertFalse(gnoc_secrets.is_secret_path(os.path.join(home, "project", "main.py")))

    def test_a_shell_read_of_a_store_is_refused_in_windows_spelling(self):
        from gnoc_secrets import shell_secret_why as why
        for c in (r"cat C:\Users\me\.ssh\id_rsa", r"Get-Content $env:USERPROFILE\.aws\credentials", r"type ~\.ssh\config",
                  "Get-ChildItem Env:", "gci env:* | sort", "dir env:\\"):
            self.assertTrue(why(c, windows=True), c)
        for c in (r"cat src\app.py", "echo $env:PATH", r"Get-ChildItem C:\Users\me\project", "ls envs", "git status"):
            self.assertFalse(why(c, windows=True), c)

    def test_a_locked_file_can_be_read(self):
        import gnoc_compat
        gnoc_compat.install()
        import fcntl
        with tempfile.TemporaryDirectory() as d, open(os.path.join(d, "x"), "w+") as fh:
            fh.write("4711")
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_EX)
            with open(fh.name) as other:
                self.assertEqual(other.read(), "4711")
            fcntl.flock(fh, fcntl.LOCK_UN)

    def test_a_script_is_started(self):
        import gnoc_compat
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "tool")
            with open(p, "w") as fh:
                fh.write("#!/usr/bin/env python3\nprint('ran')\n")
            os.chmod(p, 0o755)
            self.assertIn("ran", subprocess.run(gnoc_compat.script_argv([p]), capture_output=True, text=True).stdout)

    def test_paths_are_shown_with_slashes(self):
        from gnoc_core.paths import rel_path
        self.assertEqual(rel_path(os.path.join(HERE, "a", "b.py"), HERE), "a/b.py")


if __name__ == "__main__":
    unittest.main()
