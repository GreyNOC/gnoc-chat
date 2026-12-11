"""Tests for gnoc_exposure.py: self-exposure checks with no password in the chat.

Every network call is mocked. The tests prove the password never leaves the machine, the username
check refuses emails/phones/names, and the people-search tools are not a built-in lookup.
"""
import sys
import unittest
import urllib.request
from unittest import mock

HERE = __file__.rsplit("/", 1)[0]
sys.path.insert(0, HERE)
import gnoc_exposure as E  # noqa: E402

# The checks below are about what each lookup sends, so /privacy is pinned open for them: they must not pass or fail
# with this machine's own privacy settings. PrivacyHold tests the switch itself.
_HELD = mock.patch.object(E, "_held", return_value="")


def setUpModule():
    _HELD.start()


def tearDownModule():
    _HELD.stop()


class TheChatRules(unittest.TestCase):
    def test_a_host_account_question_is_not_a_handle_question(self):
        import gnoc_modes
        for q in ("check which accounts can use sudo on this machine", "find user accounts with empty passwords"):
            self.assertNotIn("12 developer/community sites", gnoc_modes.defend_rule_for(q) or "", q)
        for q in ("is my handle exposed on other sites", "check my username across sites"):
            self.assertIn("12 developer/community sites", gnoc_modes.defend_rule_for(q) or "", q)


class PrivacyHold(unittest.TestCase):
    """Written without a /privacy gate, the audit would have sent a password hash prefix, an email address and a
    handle off the machine in local-only mode (2026-12-11). Held, nothing is sent and no password is asked for."""

    WHY = "local-only mode is on, so nothing leaves this computer (/privacy local-only off to change it)"

    def test_each_lookup_is_held_and_sends_nothing(self):
        net = mock.Mock(side_effect=AssertionError("a request went out while held"))
        with mock.patch.object(E, "_held", return_value=self.WHY), \
                mock.patch.object(urllib.request, "urlopen", net), \
                mock.patch.dict("os.environ", {"HIBP_API_KEY": "k" * 32}):
            for out in (E.password_report("hunter2"), E.email_report("me@example.com"),
                        E.username_report("someone")):
                self.assertIn("held, not run", out)
                self.assertIn("local-only", out)
            self.assertIsNone(E._fetch("https://api.pwnedpasswords.com/range/ABCDE")[0], "the last gate holds too")
        net.assert_not_called()

    def test_held_it_never_asks_for_the_password(self):
        prompt = mock.Mock(side_effect=AssertionError("asked for a password it would not check"))
        with mock.patch.object(E, "_held", return_value=self.WHY), mock.patch.object(E.getpass, "getpass", prompt), \
                mock.patch.object(E.sys.stdin, "isatty", return_value=True):
            self.assertIn("held, not run", E.ask_password_and_check())
        prompt.assert_not_called()

    def test_the_real_switch_is_what_it_reads(self):
        import gnoc_privacy
        _HELD.stop()
        try:
            with mock.patch.object(gnoc_privacy, "why_not", return_value="web is switched off") as why:
                self.assertIn("web is switched off", E.username_report("someone"))
            why.assert_called_with("web")
        finally:
            _HELD.start()

    def test_privacy_names_these_lookups_under_the_web_switch(self):
        import gnoc_privacy
        what = dict(gnoc_privacy.FLOWS)["web"]
        for name in ("identity", "Pwned Passwords", "Have I Been Pwned", "handle"):
            self.assertIn(name, what)

    def test_the_broker_checklist_is_local_and_never_held(self):
        with mock.patch.object(E, "_held", return_value=self.WHY):
            self.assertNotIn("held", E.broker_removal_checklist())


class Password(unittest.TestCase):
    def test_digest_is_the_upper_sha1(self):
        self.assertEqual(E.password_digest("password"),
                         "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

    def test_range_request_sends_only_the_first_five_characters(self):
        digest = E.password_digest("correct horse battery staple")
        seen = {}

        def fake_fetch(url, **kwargs):
            seen["url"] = url
            return 200, {}, f"{digest[5:]}:12\r\n".encode("ascii")

        with mock.patch.object(E, "_fetch", side_effect=fake_fetch):
            count, err = E.pwned_password_count("correct horse battery staple")
        self.assertEqual((count, err), (12, ""))
        self.assertTrue(seen["url"].endswith(digest[:5]))
        self.assertNotIn(digest[5:], seen["url"])

    def test_not_found_is_zero_and_a_network_error_is_an_error(self):
        with mock.patch.object(E, "_fetch", return_value=(200, {}, b"AAAA:1\r\n")):
            self.assertEqual(E.pwned_password_count("a unique passphrase"), (0, ""))
        with mock.patch.object(E, "_fetch", return_value=(None, {}, b"offline")):
            count, err = E.pwned_password_count("a unique passphrase")
        self.assertIsNone(count)
        self.assertIn("no connection", err)

    def test_report_never_echoes_the_password(self):
        with mock.patch.object(E, "pwned_password_count", return_value=(3, "")):
            text = E.password_report("hunter2-do-not-print")
        self.assertNotIn("hunter2", text)
        self.assertIn("PASSWORD BREACHED", text)

    def test_failed_report_says_the_password_was_not_sent(self):
        with mock.patch.object(E, "pwned_password_count", return_value=(None, "rate limited (HTTP 429)")):
            text = E.password_report("hunter2-do-not-print")
        self.assertIn("password itself was never sent", text)
        self.assertNotIn("hunter2", text)

    def test_hidden_prompt_needs_a_terminal(self):
        with mock.patch.object(E.sys.stdin, "isatty", return_value=False):
            text = E.ask_password_and_check()
        self.assertIn("real terminal", text)


class Email(unittest.TestCase):
    def test_valid_and_invalid(self):
        self.assertTrue(E.valid_email("you@example.com"))
        self.assertFalse(E.valid_email("not-an-email"))
        self.assertFalse(E.valid_email("a@b"))

    def test_missing_key_gives_the_manual_page_not_a_scrape(self):
        with mock.patch.object(E, "_hibp_key", return_value=""):
            text = E.email_report("you@example.com")
        self.assertIn("API key", text)
        self.assertIn("haveibeenpwned.com/account/you@example.com", text)

    def test_404_means_none_and_200_parses_breaches(self):
        with mock.patch.object(E, "_hibp_key", return_value="k"), \
                mock.patch.object(E, "_fetch", return_value=(404, {}, b"")):
            self.assertEqual(E.breaches_for_email("you@example.com"), ([], ""))
        body = b'[{"Name":"Example","Title":"Example breach","BreachDate":"2020-01-02",' \
               b'"PwnCount":1000,"DataClasses":["Passwords","Email addresses"],"IsVerified":true}]'
        with mock.patch.object(E, "_hibp_key", return_value="k"), \
                mock.patch.object(E, "_fetch", return_value=(200, {}, body)):
            rows, err = E.breaches_for_email("you@example.com")
        self.assertEqual(err, "")
        self.assertEqual(rows[0]["Name"], "Example")

    def test_rejected_key_and_rate_limit_are_reported(self):
        with mock.patch.object(E, "_hibp_key", return_value="k"), \
                mock.patch.object(E, "_fetch", return_value=(401, {}, b"")):
            _rows, err = E.breaches_for_email("you@example.com")
        self.assertIn("401", err)
        with mock.patch.object(E, "_hibp_key", return_value="k"), \
                mock.patch.object(E, "_fetch", return_value=(429, {}, b"")):
            _rows, err = E.breaches_for_email("you@example.com")
        self.assertIn("429", err)

    def test_report_lists_breach_and_next_steps(self):
        with mock.patch.object(E, "breaches_for_email", return_value=([{
                "Name": "Example", "Title": "Example breach", "Domain": "example.com",
                "BreachDate": "2020-01-02", "PwnCount": 12345,
                "DataClasses": ["Passwords", "Email addresses"], "IsVerified": True}], "")):
            text = E.email_report("you@example.com")
        self.assertIn("Example breach", text)
        self.assertIn("2020-01-02", text)
        self.assertIn("Passwords", text)
        self.assertIn("Change the password", text)


class Username(unittest.TestCase):
    def test_handle_refuses_email_phone_and_name(self):
        self.assertEqual(E.normalize_handle("@grey_noc"), ("grey_noc", ""))
        self.assertEqual(E.normalize_handle("grey-noc.01"), ("grey-noc.01", ""))
        for bad in ("user@example.com", "+1 555 123 4567", "Real Name", "bad/handle", ""):
            handle, why = E.normalize_handle(bad)
            self.assertEqual(handle, "", bad)
            self.assertTrue(why, bad)

    def test_site_states(self):
        site = ("GitHub", "https://github.com/{u}", 404, "")
        with mock.patch.object(E, "_fetch", return_value=(200, {}, b"profile")):
            self.assertEqual(E._check_site(site, "octocat")["state"], "found")
        with mock.patch.object(E, "_fetch", return_value=(404, {}, b"")):
            self.assertEqual(E._check_site(site, "octocat")["state"], "not_found")
        with mock.patch.object(E, "_fetch", return_value=(403, {}, b"")):
            self.assertEqual(E._check_site(site, "octocat")["state"], "blocked")
        with mock.patch.object(E, "_fetch", return_value=(None, {}, b"")):
            self.assertEqual(E._check_site(site, "octocat")["state"], "unknown")

    def test_bot_challenge_is_not_a_profile(self):
        site = ("PyPI", "https://pypi.org/user/{u}/", 404, "")
        with mock.patch.object(E, "_fetch",
                               return_value=(200, {}, b"<html><title>Client Challenge</title></html>")):
            self.assertEqual(E._check_site(site, "someone")["state"], "blocked")

    def test_hn_missing_marker(self):
        site = ("Hacker News", "https://news.ycombinator.com/user?id={u}", 200, "No such user.")
        with mock.patch.object(E, "_fetch", return_value=(200, {}, b"<html>No such user.</html>")):
            self.assertEqual(E._check_site(site, "nobody")["state"], "not_found")

    def test_check_username_rejects_an_email_before_any_request(self):
        with mock.patch.object(E, "_check_site") as check:
            rows, why = E.check_username("user@example.com")
            check.assert_not_called()
        self.assertEqual(rows, [])
        self.assertIn("email", why)

    def test_report_lists_found_and_the_limit(self):
        results = [
            {"site": "GitHub", "url": "https://github.com/grey", "state": "found", "detail": "HTTP 200"},
            {"site": "GitLab", "url": "https://gitlab.com/grey", "state": "blocked", "detail": "HTTP 403"},
        ]
        with mock.patch.object(E, "check_username", return_value=(results, "")):
            text = E.username_report("grey")
        self.assertIn("https://github.com/grey", text)
        self.assertIn("no real-name", text)
        self.assertIn("no scraping of posts", text)

    def test_redirect_handler_refuses_another_host(self):
        handler = E._SameHostRedirect()
        req = urllib.request.Request("https://github.com/grey")
        self.assertIsNone(handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x"))
        same = handler.redirect_request(req, None, 302, "Found", {}, "https://github.com/grey/")
        self.assertIsNotNone(same)


class Removal(unittest.TestCase):
    def test_checklist_has_the_requested_sites_and_the_reddit_archive_note(self):
        text = E.broker_removal_checklist()
        for needle in ("FastPeopleSearch", "IDCrawl", "https://www.fastpeoplesearch.com/removal",
                       "https://www.idcrawl.com/contact", "Results about you", "rosint.dev",
                       "does not look anyone up"):
            self.assertIn(needle, text)

    def test_status_says_what_is_not_included(self):
        text = E.status_text()
        self.assertIn("NOT INCLUDED", text)
        self.assertIn("people-search", text)
        self.assertIn("never stored", text)


class ToolSurface(unittest.TestCase):
    def test_identity_tool_never_accepts_a_password(self):
        from gnoc_tools import defend as T
        text = T._identity("password", "should-not-appear")
        self.assertIn("must never be typed", text)
        self.assertNotIn("should-not-appear", text)

    def test_identity_status_and_brokers(self):
        from gnoc_tools import defend as T
        self.assertIn("IDENTITY EXPOSURE AUDIT", T._identity("status"))
        self.assertIn("FastPeopleSearch", T._identity("brokers"))
        self.assertIn("email", T._identity("email", "").lower())

    def test_identity_username_refuses_an_email_without_network(self):
        from gnoc_tools import defend as T
        self.assertIn("username", T._identity("username", "user@example.com").lower())

    def test_approval_treats_external_identity_checks_as_acting(self):
        from gnoc_core.approval import _defend_reads
        self.assertTrue(_defend_reads({"action": "identity", "op": "status"}))
        self.assertTrue(_defend_reads({"action": "identity", "op": "brokers"}))
        self.assertFalse(_defend_reads({"action": "identity", "op": "email"}))
        self.assertFalse(_defend_reads({"action": "identity", "op": "username"}))
        self.assertFalse(_defend_reads({"action": "identity", "op": "password"}))


if __name__ == "__main__":
    unittest.main()
