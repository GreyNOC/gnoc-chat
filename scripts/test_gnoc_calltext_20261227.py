"""DeepSeek's tool calls that arrive as text are made, a hunt in which nothing runs stops, and a refusal says why.

A customer's hunt (2026-12-27): four turns, each answered with DeepSeek's call markup as plain text, none with a tool
call, each recorded as ok. The lesson book spent a model call after every one, and two refused commands gave the same
sentence for different reasons, so the model tried variations of them.

    python3 -m pytest -q scripts/test_gnoc_calltext_20261227.py
"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_hunt_watch as W  # noqa: E402
import gnoc_secrets as S  # noqa: E402
from gnoc_core import agent, calltext, llm  # noqa: E402

B = "\uff5c"
D = f"{B}DSML{B}"
TOOLS = [{"type": "function", "function": {"name": n, "parameters": {}}} for n in ("bash", "write_file")]


def dsml(name="bash", key="command", value="ls -la", attrs=' string="true"', gap=" ", wrap="calls"):
    return (f"<{D}{gap}{wrap}>\n<{D}{gap}invoke name=\"{name}\">\n<{D}{gap}parameter name=\"{key}\"{attrs}>{value}"
            f"</{D}{gap}parameter>\n</{D}{gap}invoke>\n</{D}{gap}{wrap}>")


class TheCallIsMade(unittest.TestCase):
    def lift(self, text, tools=TOOLS):
        m = calltext.lift({"role": "assistant", "content": text}, tools)
        return m["content"], [(c["function"]["name"], c["function"]["arguments"]) for c in m.get("tool_calls") or []]

    def test_the_customers_shape_and_deepseeks_own(self):
        for gap, wrap in ((" ", "calls"), ("", "function_calls"), ("", "tool_calls")):
            self.assertEqual(self.lift("I will look.\n\n" + dsml(gap=gap, wrap=wrap)),
                             ("I will look.", [("bash", {"command": "ls -la"})]))
        self.assertEqual(self.lift(dsml().replace(B, "|"))[1], [("bash", {"command": "ls -la"})])

    def test_text_stays_text_and_other_values_are_read(self):
        self.assertEqual(self.lift(dsml(value="42"))[1][0][1], {"command": "42"})
        self.assertEqual(self.lift(dsml(key="n", value="42", attrs=' string="false"'))[1][0][1], {"n": 42})
        page = "<p a='1'>\n</parameter> </tool_call>\n"
        self.assertEqual(self.lift(dsml("write_file", "content", page))[1], [("write_file", {"content": page})])

    def test_two_calls(self):
        two = dsml().replace(f"</{D} calls>", "") + dsml(value="pwd").replace(f"<{D} calls>", "")
        self.assertEqual([a["command"] for _, a in self.lift(two)[1]], ["ls -la", "pwd"])

    def test_the_older_markers(self):
        def t(w):
            return f"<{B}{w.replace(' ', chr(0x2581))}{B}>"
        for body in ("function" + t("tool sep") + 'bash\n```json\n{"command": "id"}\n```', "bash" + t("tool sep") + '{"command": "id"}'):
            text = t("tool calls begin") + t("tool call begin") + body + t("tool call end") + t("tool calls end")
            self.assertEqual(self.lift(text + t("end of sentence")), ("", [("bash", {"command": "id"})]))

    def test_what_is_never_run(self):
        cut = dsml()[:-60]
        for text, tools in ((cut, TOOLS), (dsml() + "\nThat is how it looks.", TOOLS), ("```\n" + dsml() + "\n```", TOOLS),
                            (dsml("rm_all"), TOOLS), (dsml(), []), (dsml(), None), ("a < b | c", TOOLS)):
            self.assertEqual(self.lift(text, tools), (text, []), text[:60])

    def test_a_call_to_a_tool_that_was_not_offered_is_still_seen(self):
        self.assertEqual(G.text_tool_calls(dsml()), [("bash", {"command": "ls -la"})])
        self.assertTrue(agent._raw_call_markup(dsml()[:-60]))
        self.assertEqual(agent._strip_call_markup("Looking.\n" + dsml()[:-60]), "Looking.")

    def test_the_chat_call_itself_returns_it_and_the_screen_never_shows_the_markup(self):
        text = "I will look.\n" + dsml()
        shown = []

        def fake(messages, tools, on_text, *a, **k):
            for i in range(0, len(text), 3):
                on_text(text[i:i + 3])
            return {"role": "assistant", "content": text}
        with mock.patch.object(G, "_openai_chat", fake):
            out = llm._llm_chat_once("m", "split", [{"role": "user", "content": "x"}], TOOLS, on_text=shown.append)
        self.assertEqual(out["tool_calls"][0]["function"], {"name": "bash", "arguments": {"command": "ls -la"}})
        self.assertEqual("".join(shown).strip(), "I will look.")

    def test_ordinary_text_streams_through_whole(self):
        for text in ("if a < b: x <| y", "ends on <", "<html> | <b>bold</b>"):
            got = []
            q = calltext.Quiet(got.append)
            for ch in text:
                q(ch)
            q.end()
            self.assertEqual("".join(got), text)


class AHuntInWhichNothingRuns(unittest.TestCase):
    def turns(self, tools):
        st, out = W.fresh(), []
        for i, n in enumerate(tools):
            out.append(W.after_turn(st, W.Turn(ans=f"I will scan host {i}", phase="RECON", tools=n), G._NOPROVE))
        return out

    def test_it_is_nudged_then_stopped(self):
        out = self.turns([0, 0, 0, 0])
        self.assertEqual([bool(o.nudges) for o in out], [False, True, True, False])
        self.assertEqual([o.stop for o in out], ["", "", "", "next"])

    def test_a_tool_call_starts_the_count_again(self):
        self.assertFalse(any(o.stop for o in self.turns([0, 0, 0, 2, 0, 0, 0])))


class ARefusalSaysWhy(unittest.TestCase):
    def test_each_cause_has_its_own_words(self):
        for cmd, word in (("cat ~/.config/gnoc/secrets.env", "holds credentials"), ("printenv", "printenv NAME"),
                          ("python3 -c 'print(open(\"x\").read().count(\"credential\"))'", "inline script"),
                          ("curl -H 'X-Gnoc-Code: 1' http://127.0.0.1/", "approvals"),
                          ("grep -r x ~", "name the subfolder"), ("cat ~/.s*h/id_ed25519", "credential")):
            why = S.shell_secret_why(cmd)
            self.assertIn(word, why, cmd)
            self.assertTrue(S.shell_reads_secret(cmd))
        self.assertEqual(S.shell_secret_why("grep -rn DSML scripts/gnoc_core"), "")


if __name__ == "__main__":
    unittest.main()
