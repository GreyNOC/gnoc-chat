"""DeepSeek's own tool-call markup, when it reaches gnoc as text instead of as a call.

DeepSeek writes a call in tokens of its own, and the server in front of it turns them into tool_calls. When that server
misses them (a gateway, a local server with another template) the markup arrives as the ANSWER and nothing runs. A
customer's hunt ended four turns in a row that way, each one reported as fine (2026-12-27):

    <|DSML| calls> <|DSML| invoke name="bash"> <|DSML| parameter name="command" string="true">ls</|DSML| parameter> ...

(the bars are the full-width U+FF5C; some servers hand on plain ones). V3 and R1 use an older form:

    <|tool_calls_begin|><|tool_call_begin|>function<|tool_sep|>bash  + a JSON object + <|tool_call_end|><|tool_calls_end|>

These markers appear in no ordinary text, so such a block at the END of an answer is the call the model made. lift()
makes it one, for the tools the request offered and no others; the refusals, approvals and loop breakers then see it
like any other call. A call cut off half-way is never run.
"""
import json
import re

_BAR = r"[|\uff5c]"
_D = rf"{_BAR}+\s*DSML\s*{_BAR}+\s*"
_INVOKE = re.compile(rf"<{_D}invoke\s+name\s*=\s*[\"']([\w.-]+)[\"']\s*>(.*?)</{_D}invoke\s*>", re.S)
_PARAM = re.compile(rf"<{_D}parameter\s+name\s*=\s*[\"']([\w.-]+)[\"']([^>]*)>(.*?)</{_D}parameter\s*>", re.S)
_WRAP = re.compile(rf"</?{_D}[\w-]*\s*>")
_S = r"[_\u2581 ]"      # the older tokens join their words with U+2581
_OLD = re.compile(rf"<{_BAR}tool{_S}call{_S}begin{_BAR}>\s*(.*?)<{_BAR}tool{_S}sep{_BAR}>\s*(.*?)"
                  rf"<{_BAR}tool{_S}call{_S}end{_BAR}>", re.S)
_OLD_WRAP = re.compile(rf"<{_BAR}tool{_S}calls?{_S}(?:begin|end){_BAR}>")
_EOS = re.compile(rf"<{_BAR}end{_S}of{_S}sentence{_BAR}>")
OPENER = re.compile(rf"<{_D}|<{_BAR}tool{_S}calls?{_S}begin{_BAR}>")
_HOLD = 32              # an opener split over several pieces of the stream is shorter than this


def _outside_fences(text):
    """The same text with fenced blocks blanked out, positions unchanged: an answer that EXPLAINS the syntax fences it."""
    return re.sub(r"(?s)```.*?```", lambda m: " " * len(m.group(0)), text)


def has_markup(text):
    return bool(OPENER.search(_outside_fences(str(text or ""))))


def strip(text):
    """The answer without the markup: from its first marker outside a code fence to the end."""
    text = str(text or "")
    m = OPENER.search(_outside_fences(text))
    return text[:m.start()].rstrip() if m else text


def parse(text):
    """([(tool name, arguments)], the words before them), or ([], text) unless every call is whole and nothing but
    markup follows the first one."""
    text = str(text or "")
    m = OPENER.search(text)
    if not m or not has_markup(text):
        return [], text
    start = OPENER.search(_outside_fences(text)).start()
    tail, calls = text[start:], []
    for name, body in _INVOKE.findall(tail):
        args = {}
        for key, attrs, raw in _PARAM.findall(body):
            as_text = re.search(r"string\s*=\s*[\"']?true", attrs, re.I)
            args[key] = raw if as_text else _value(raw)
        if _WRAP.sub("", _PARAM.sub("", body)).strip():
            return [], text          # something in the call that was not read: do not guess
        calls.append((name, args))
    rest = _INVOKE.sub("", tail)
    for head, body in _OLD.findall(rest):
        got = re.search(r"\{.*\}", body, re.S)
        # "function<sep>name\n```json {..}```" (V3, R1) or "name<sep>{..}" (V3.1)
        name = head.strip() if head.strip() not in ("function", "") else body.split("\n", 1)[0].strip()
        try:
            args = json.loads(got.group(0)) if got else None
        except ValueError:
            args = None
        if not isinstance(args, dict) or not re.fullmatch(r"[\w.-]+", name):
            return [], text
        calls.append((name, args))
    rest = _EOS.sub("", _OLD_WRAP.sub("", _WRAP.sub("", _OLD.sub("", rest))))
    if not calls or rest.strip() or OPENER.search(rest) or "<" in rest:
        return [], text
    return calls, text[:start].rstrip()


def _value(raw):
    try:
        return json.loads(raw.strip())
    except ValueError:
        return raw


def lift(msg, tools):
    """The message with its written calls made real when every one names a tool this request offered; else as it was."""
    if not isinstance(msg, dict) or msg.get("tool_calls") or not tools or not has_markup(msg.get("content")):
        return msg
    calls, said = parse(msg["content"])
    offered = {(t.get("function") or {}).get("name") for t in tools}
    if not calls or any(n not in offered for n, _ in calls):
        return msg
    msg["content"] = said
    msg["tool_calls"] = [{"id": f"call_text_{abs(hash((n, i, json.dumps(a, sort_keys=True, default=str)))) % 10**8}",
                          "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls)]
    return msg


class Quiet:
    """A text sink that passes the answer on and keeps the markup off the screen while it streams."""

    def __init__(self, sink):
        self.sink, self.held, self.off = sink, "", False

    def __call__(self, piece):
        if piece is None:            # a new try of the same call
            self.held, self.off = "", False
            return self.sink(None)
        if self.off:
            return None
        self.held += piece
        m = OPENER.search(self.held)
        if m:
            text, self.held, self.off = self.held[:m.start()], "", True
        else:
            at = self.held.rfind("<")
            keep = at if at >= 0 and len(self.held) - at < _HOLD and re.match(rf"<(?:{_BAR}|$)", self.held[at:]) else None
            text, self.held = (self.held, "") if keep is None else (self.held[:keep], self.held[keep:])
        return self.sink(text) if text else None

    def end(self):
        if self.held and not self.off:
            self.sink(self.held)
        self.held = ""
