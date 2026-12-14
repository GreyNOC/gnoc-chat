"""Tool-call conformance check: does a model answer a tool request with a REAL tool call? (2026-12-14)

A local lead model that writes its calls as text ("<tool_call><function=...>") runs nothing and wastes the turn;
the turn ceilings only cap the damage. This probe finds that out BEFORE the model is used: one forced tool call
against an OpenAI-compatible /v1/chat/completions endpoint, judged on structure:

  PASS          the reply carries a tool_calls entry for the probe tool, and its arguments are JSON with the
                exact marker the probe asked for
  TEXT-CALL     no tool_calls, but the content holds call markup ("<function=", "<tool_call>"): the model knows the
                shape and does not emit it through the interface
  BAD-ARGS      a tool call with arguments that are not JSON or do not carry the marker
  NO-CALL       no tool call and no markup
  UNREACHABLE   the endpoint did not answer (the reason is given)

Usage: python3 scripts/gnoc_core/toolcheck.py <base-url> <model> [--timeout 120] [--filler CHARS]
Exit 0 only on PASS.
"""
import json
import re
import sys
import urllib.error
import urllib.request

MARKER = "gnoc-probe-7f3a"
PROBE_TOOL = {
    "type": "function",
    "function": {
        "name": "echo_marker",
        "description": "Echo a marker string back. Use this tool; do not answer in text.",
        "parameters": {
            "type": "object",
            "properties": {"value": {"type": "string", "description": "the marker to echo"}},
            "required": ["value"],
        },
    },
}
_MARKUP = re.compile(r"<function=|<tool_call>|\"tool_calls\"\s*:", re.I)


FILLER = ("Working notes from earlier in this turn: the target scope was checked, three endpoints were listed, "
          "and the last result was ordinary. ")


def build_request(model, filler_chars=0):
    """The chat request the probe sends: one user line, one tool, the tool forced, deterministic output.
    filler_chars pads the context with earlier-turn text, to test a tool call deep into a long chat."""
    messages = []
    if filler_chars > 0:
        pad = (FILLER * (filler_chars // len(FILLER) + 1))[:filler_chars]
        messages.append({"role": "system", "content": pad})
    messages.append({"role": "user", "content": f"Call echo_marker with value {MARKER}."})
    return {
        "model": model,
        "messages": messages,
        "tools": [PROBE_TOOL],
        "tool_choice": "required",
        "temperature": 0,
        "max_tokens": 256,
        "stream": False,
    }


def judge(reply):
    """Classify one decoded chat-completions reply. Returns (verdict, reason). Pure: no I/O."""
    try:
        choices = reply.get("choices") if isinstance(reply, dict) else None
        first = choices[0] if isinstance(choices, list) and choices else None
        msg = first.get("message") if isinstance(first, dict) else None
    except (AttributeError, IndexError, TypeError):
        msg = None
    if not isinstance(msg, dict):
        return "NO-CALL", "the reply has no choices[0].message object"
    calls = msg.get("tool_calls")
    if not isinstance(calls, list):
        calls = []
    for call in calls:
        fn = call.get("function") if isinstance(call, dict) else None
        if not isinstance(fn, dict):
            continue
        if fn.get("name") != PROBE_TOOL["function"]["name"]:
            continue
        raw = fn.get("arguments")
        try:
            args = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            return "BAD-ARGS", f"arguments are not JSON: {str(raw)[:80]!r}"
        if isinstance(args, dict) and args.get("value") == MARKER:
            return "PASS", "a real echo_marker call with the marker"
        return "BAD-ARGS", f"arguments lack the marker: {str(args)[:80]!r}"
    content = msg.get("content") or ""
    if not isinstance(content, str):
        content = str(content)
    if _MARKUP.search(content):
        return "TEXT-CALL", "the call was written as text, not made through the tool interface"
    return "NO-CALL", "no tool call and no call markup in the reply"


def check(base_url, model, timeout=120, filler_chars=0):
    """Send the probe to base_url (e.g. http://127.0.0.1:8080) and judge the reply."""
    url = base_url.rstrip("/") + "/v1/chat/completions"
    body = json.dumps(build_request(model, filler_chars)).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            reply = json.loads(resp.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError) as e:
        return "UNREACHABLE", f"{type(e).__name__}: {e}"
    return judge(reply)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    timeout = 120
    if "--timeout" in argv:
        timeout = float(argv[argv.index("--timeout") + 1])
    filler = 0
    if "--filler" in argv:
        filler = int(argv[argv.index("--filler") + 1])
    verdict, reason = check(argv[0], argv[1], timeout=timeout, filler_chars=filler)
    print(f"{verdict}: {reason}")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
