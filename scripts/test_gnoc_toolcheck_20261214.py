"""Tool-call conformance judge (gnoc_core/toolcheck.py): a model passes only with a real, correct tool call."""
import json
import unittest

from gnoc_core import toolcheck as T


def reply(message):
    return {"choices": [{"message": message}]}


class JudgeTests(unittest.TestCase):
    def test_real_call_with_marker_passes(self):
        msg = {"tool_calls": [{"function": {"name": "echo_marker", "arguments": json.dumps({"value": T.MARKER})}}]}
        self.assertEqual(T.judge(reply(msg))[0], "PASS")

    def test_call_written_as_text_is_flagged(self):
        msg = {"content": "<tool_call><function=echo_marker><parameter=value>gnoc-probe-7f3a</parameter></function></tool_call>"}
        self.assertEqual(T.judge(reply(msg))[0], "TEXT-CALL")

    def test_arguments_not_json_are_bad(self):
        msg = {"tool_calls": [{"function": {"name": "echo_marker", "arguments": "{value:"}}]}
        self.assertEqual(T.judge(reply(msg))[0], "BAD-ARGS")

    def test_wrong_marker_is_bad(self):
        msg = {"tool_calls": [{"function": {"name": "echo_marker", "arguments": json.dumps({"value": "nope"})}}]}
        self.assertEqual(T.judge(reply(msg))[0], "BAD-ARGS")

    def test_other_tool_is_not_a_pass(self):
        msg = {"tool_calls": [{"function": {"name": "site_status", "arguments": "{}"}}]}
        self.assertEqual(T.judge(reply(msg))[0], "NO-CALL")

    def test_plain_text_is_no_call(self):
        self.assertEqual(T.judge(reply({"content": "Sure, here is an answer."}))[0], "NO-CALL")

    def test_malformed_reply_does_not_crash(self):
        self.assertEqual(T.judge({})[0], "NO-CALL")
        self.assertEqual(T.judge({"choices": []})[0], "NO-CALL")
        # A model server that answers with the wrong JSON SHAPES must be judged, not raise into the caller: a probe
        # used to find out whether a model can call tools cannot itself die on the model's reply (QAQC 2026-12-14).
        for bad in ({"choices": [{"message": "hello"}]},
                    {"choices": [{"message": {"tool_calls": "x"}}]},
                    {"choices": [{"message": {"tool_calls": [5]}}]},
                    {"choices": [{"message": {"tool_calls": [{"function": "echo_marker"}]}}]},
                    {"choices": "nope"},
                    []):
            self.assertEqual(T.judge(bad)[0], "NO-CALL", bad)

    def test_request_forces_the_probe_tool(self):
        req = T.build_request("m")
        self.assertEqual(req["tool_choice"], "required")
        self.assertEqual(req["tools"][0]["function"]["name"], "echo_marker")
        self.assertEqual(req["temperature"], 0)

    def test_unreachable_endpoint_is_reported_not_raised(self):
        verdict, _ = T.check("http://127.0.0.1:9", "m", timeout=2)
        self.assertEqual(verdict, "UNREACHABLE")


if __name__ == "__main__":
    unittest.main()
