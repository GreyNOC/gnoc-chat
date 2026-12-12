"""gnoc_repair.py - put back a model whose files were deleted or damaged, from inside gnoc chat.

The user, 2026-12-12, on Windows: "i accidently deleted the models from the folders, now the gnoc chat is inop(OBV)
so we know users will do this ... gnoc chat should offer to erase the damaged or missing agent files/paths and then
download the model again." The engine's manifests outlived the weights, so the picker still listed every model at
its old size and each message ended on "model error" (that time a memory refusal for a model that was not there).

gnoc's engine now checks each stored model against what its manifest recorded (gnoc_engine.health) and repairs one
(gnoc_engine.repair: erase only the store's own bad files, download the recorded source again under the same name).
This module is the chat's side of it:

    at start          a lead or worker on this computer whose files are broken, or that was never downloaded and
                      whose name says where from (hf.co/..., qwen3:8b), is named and offered:
                      "Erase what is left and download it again? [Y/n]"
    after /model      a model picked for a role that is broken gets the same offer
    after a turn      a turn that failed because the model's files are gone queues the offer for the prompt
    /model repair [name | lead | worker | all]
                      typed by the user: repair now

Nothing here runs on the model's word: no tool reaches it, the slash command is typed-only, and each download
waits for the user's own Y (or the command they typed). Local-only mode never prompts; it names the command.
A "no" is remembered for a day per model, so the start of every chat does not ask again.
"""
import json
import os
import re
import time
from typing import NamedTuple

# the phrase gnoc_engine.BROKEN_MARK puts in a load refusal; kept here as text so the chat can read it from any
# engine on any computer without importing the engine's module state
MARK = "model files are missing or damaged"
_NAME_IN_ERROR = re.compile(r"([^\s\"'{}]+): " + re.escape(MARK))
_HOST_IN_ERROR = re.compile(r"@([\w.-]+): HTTP \d{3}")
DECLINE_FOR = 86400.0

# failures seen by gnoc_core.llm.mark_broken during a turn: (model, host, why), offered at the next prompt
PENDING: list = []


class Offer(NamedTuple):
    roles: tuple      # ("lead", "worker"): the roles that use this model; () for one named by hand
    name: str         # as the engine lists it
    host: str         # "local", "desktop", ...
    why: str          # what is wrong, in the engine's words
    size: int         # bytes it was when downloaded; 0 when not known
    source: str       # where it is downloaded from again


def base(name):
    """One spelling per model: 'x:latest' == 'x' (the engine lists untagged names with :latest)."""
    n = str(name or "").strip()
    return n[:-7] if n.endswith(":latest") else n


def pullable(name, library=()):
    """True when the name alone says where the model is downloaded from: a Hugging Face name or a library name."""
    n = base(name)
    return bool(re.match(r"^(https?://)?(www\.)?(hf\.co|huggingface\.co)/", n)) or n in set(library or ())


def in_error(text):
    """(model, host) when an error says a model's files are missing or damaged, else None."""
    s = str(text or "")
    if MARK not in s:
        return None
    m = _NAME_IN_ERROR.search(s)
    h = _HOST_IN_ERROR.search(s)
    return (m.group(1) if m else ""), (h.group(1) if h else "local")


def note(model, host, why):
    """Called with every model gnoc_core.llm.mark_broken benches: one whose files are gone is queued for an offer."""
    if MARK in str(why or "") and not any(base(p[0]) == base(model) and p[1] == host for p in PENDING):
        PENDING.append((model, host, str(why)))


def _declined(state_path, name):
    try:
        with open(state_path) as f:
            d = json.load(f)
        return time.time() - float((d.get("declined") or {}).get(base(name), 0)) < DECLINE_FOR
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _remember_decline(state_path, name, on=True):
    if not state_path:
        return
    try:
        try:
            with open(state_path) as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = {}
        d = d if isinstance(d, dict) else {}
        dec = d.get("declined") if isinstance(d.get("declined"), dict) else {}
        if on:
            dec[base(name)] = time.time()
        else:
            dec.pop(base(name), None)
        d["declined"] = dec
        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        tmp = f"{state_path}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, state_path)
    except OSError:
        pass


def find(roles, host, addr, engine):
    """[Offer] for the role models on one computer that cannot load: broken files, or never downloaded when the
    name says where from. roles: [(role, model name)] already on this host. [] when the server there is not a gnoc
    engine that can say (an Ollama, or an engine older than the check)."""
    bad = engine.remote_check(addr)
    if bad is None:
        return []
    listed = None
    out: dict = {}
    for role, name in roles:
        if not name:
            continue
        row = next((r for r in bad if base(r.get("name")) == base(name)), None)
        if row:
            key = base(row["name"])
            prev = out.get(key)
            out[key] = Offer(((prev.roles if prev else ()) + ((role,) if role else ())), str(row["name"]), host,
                             str(row.get("why") or ""), int(row.get("size") or 0),
                             str(row.get("source") or row["name"]))
            continue
        if not pullable(name, getattr(engine, "LIBRARY", {})):
            continue
        if listed is None:
            try:
                listed = {base(m.get("name")) for m in (engine.api(addr, "/api/tags", timeout=3).get("models") or [])}
            except Exception:  # noqa: BLE001 - the list did not come: say nothing rather than guess
                return list(out.values())
        if base(name) not in listed:
            key = base(name)
            prev = out.get(key)
            out[key] = Offer(((prev.roles if prev else ()) + ((role,) if role else ())), name, host,
                             "it is not downloaded", 0, name)
    return list(out.values())


def _gb(n):
    return (f"{n / 1e9:.1f} GB" if n >= 1e8 else f"{n / 1e6:.1f} MB") if n else "size not known"


def describe(offer):
    who = " and ".join(offer.roles) if offer.roles else "model"
    where = "" if offer.host == "local" else f" on {offer.host}"
    return f"{who} {offer.name}{where}: {offer.why}"


def run(offer, addr, engine, say, progress, color=None):
    """Repair one model now, through the engine at addr. progress: an object with start(label), row(dict),
    stop(done_line). True when it can load again."""
    c = color or _Plain
    progress.start(f"Repairing {offer.name}")
    try:
        res = engine.remote_repair(addr, offer.name, on_row=progress.row)
    except getattr(engine, "EngineError", Exception) as e:
        progress.stop(None)
        text = str(e)
        if "no such endpoint" in text:
            say(c.red("  the engine here runs code from before repair existed: ") + c.dim(
                "gnoc engine restart, then /model repair " + offer.name))
        else:
            say(c.red(f"  {offer.name} was not repaired: ") + c.dim(text[:300]))
        return False
    except BaseException:
        progress.stop(None)
        raise
    if not res.get("repaired"):
        progress.stop(c.green("  ✓ ") + f"{offer.name} is whole: nothing to repair")
        return True
    also = f"  (also fixed: {', '.join(res['repointed'])})" if res.get("repointed") else ""
    progress.stop(c.green("  ✓ ") + f"repaired {offer.name}" + c.dim(f"  downloaded again from {res.get('source')}"
                                                                      + also))
    return True


class _Plain:
    @staticmethod
    def red(s):
        return s

    green = yellow = dim = red


def offer(offers, *, addr_of, engine, say, ask, progress, interactive, online, why_offline="", state_path="",
          color=None, typed=False, on_repaired=None):
    """Name each broken model and, when this is a person at a terminal who is online, ask before repairing it.
    addr_of(host) -> the engine's address. online: the privacy switch allows a download now. typed: the user
    typed /model repair, so the declined-for-a-day memory does not hold the question back. Returns how many were
    repaired."""
    c = color or _Plain
    done = 0
    for o in offers:
        if not typed and state_path and _declined(state_path, o.name):
            continue
        say(c.yellow("  ⚠ " + describe(o)))
        if not online:
            say(c.dim(f"    {why_offline or 'downloads are off'}, so nothing is downloaded on its own. "
                      f"/model repair {o.name} downloads it again when you ask"))
            continue
        if not interactive:
            say(c.dim(f"    /model repair {o.name} in gnoc chat, or  gnoc engine repair {o.name},  erases what is "
                      "left and downloads it again"))
            continue
        what = "Download it" if o.why == "it is not downloaded" else "Erase what is left and download it again"
        # the size and the source on their own line: inside the question, a long hf.co path pushed the start of
        # the prompt off an 80-column terminal (readline scrolls a long prompt sideways)
        say(c.dim(f"    {_gb(o.size)}, from {o.source}"))
        try:
            ans = ask(f"    {what}? [Y/n] > ").strip().lower()
        except (EOFError, OSError, KeyboardInterrupt):
            ans = "n"
        if ans not in ("", "y", "yes"):
            _remember_decline(state_path, o.name)
            say(c.dim(f"    left as it is: /model repair {o.name} when you want it back"))
            continue
        _remember_decline(state_path, o.name, on=False)
        addr = addr_of(o.host)
        if not addr:
            say(c.red(f"  no address for {o.host}: nothing repaired"))
            continue
        if run(o, addr, engine, say, progress, c):
            done += 1
            if on_repaired is not None:
                on_repaired(o.name, o.host)
    return done


def forget_broken(broken_model, broken_at, name, host):
    """Drop the chat's "cannot start" mark for a repaired model (gnoc_core.llm.mark_broken keeps it ten minutes):
    without this the turn after a repair still answered from the fallback model. Both spellings, x and x:latest."""
    for n in {base(name), base(name) + ":latest", str(name)}:
        broken_model.pop(f"{n}@{host}", None)
        broken_at.pop(f"{n}@{host}", None)


def targets(arg, roles, broken_rows, library=()):
    """What `/model repair <arg>` means: [(role-or-'', name)]. arg '' / 'all': every broken model and every
    role model not downloaded; 'lead' / 'worker': that role's model; anything else: that model by name."""
    a = str(arg or "").strip()
    role_names = dict(roles)
    if a.lower() in role_names:
        return [(a.lower(), role_names[a.lower()])]
    if a and a.lower() != "all":
        return [("", a)]
    out = list(roles)
    seen = {base(n) for _r, n in out}
    for r in broken_rows or []:
        if base(r.get("name")) not in seen:
            out.append(("", str(r["name"])))
            seen.add(base(r.get("name")))
    return out


def command(arg, *, roles, host, addr, engine, say, ask, progress, interactive, online, why_offline="",
            state_path="", color=None, on_repaired=None):
    """/model repair [name | lead | worker | all], for one computer's engine. roles: [(role, name)] on that host.
    Returns how many models were repaired."""
    c = color or _Plain
    if not addr:
        say(c.red(f"  no model server address for {host}"))
        return 0
    bad = engine.remote_check(addr)
    if bad is None:
        say(c.red(f"  the model server on {host} cannot check its models") + c.dim(
            "  (it is an Ollama, not running, or an engine from before repair existed: gnoc engine restart)"))
        return 0
    library = getattr(engine, "LIBRARY", {})
    want = targets(arg, roles, bad, library)
    named = [(r, n) for r, n in want if r]
    found = find(named, host, addr, engine) if named else []
    for _r, n in (x for x in want if not x[0]):
        row = next((r for r in bad if base(r.get("name")) == base(n)), None)
        if row:
            found.append(Offer((), str(row["name"]), host, str(row.get("why") or ""), int(row.get("size") or 0),
                               str(row.get("source") or row["name"])))
            continue
        try:
            listed = {base(m.get("name")) for m in (engine.api(addr, "/api/tags", timeout=5).get("models") or [])}
        except Exception:  # noqa: BLE001
            listed = set()
        if base(n) in listed:
            say(c.green("  ✓ ") + f"{n} is whole: nothing to repair")
        elif pullable(n, library):
            found.append(Offer((), n, host, "it is not downloaded", 0, n))
        else:
            say(c.red(f"  {n} is not on {'this computer' if host == 'local' else host}") + c.dim(
                ", and its name does not say where to download it from: gnoc engine pull <source> --as " + n))
    if not found and any(not r for r, _n in want):
        return 0
    if not found:
        say(c.green("  ✓ ") + ("every model on this computer is whole" if host == "local"
                              else f"every model on {host} is whole"))
        return 0
    return offer(found, addr_of=lambda _h: addr, engine=engine, say=say, ask=ask, progress=progress,
                 interactive=interactive, online=online, why_offline=why_offline, state_path=state_path,
                 color=color, typed=True, on_repaired=on_repaired)


def pending():
    """Take the queued failures: [(model, host, why)]."""
    out = list(PENDING)
    del PENDING[:]
    return out


# ------------------------------------------------------------------ gnoc chat's entry points
def chat_progress(spin, say):
    """A download's progress on the chat's own status line, the way /hf clone shows one (gnoc_hf.Progress)."""
    import gnoc_hf

    class _Ui:
        @staticmethod
        def start(label):
            spin.start(label, kind="tool")

        @staticmethod
        def update(text):
            spin.label = text

        @staticmethod
        def line(text):
            say(text)

        @staticmethod
        def stop():
            spin.stop()
    return gnoc_hf.Progress(_Ui)


def _role_models(endpoints, role_spec, roles=("lead", "worker")):
    """[(role, name, host)] for the roles that run on a model server (not a cloud provider, not the split)."""
    out = []
    for role in roles:
        name, host = endpoints.split(role_spec(role))
        if name and host != "split" and not endpoints.is_cloud(host):
            out.append((role, name, host))
    return out


def chat(when, *, engine, endpoints, role_spec, say, ask, spin, privacy, color, state_path, interactive,
         roles=("lead", "worker"), failures=(), on_repaired=None):
    """The offer gnoc chat makes. when: 'start' (the roles' models on this computer; a "no" holds for a day),
    'picked' (the roles just set with /model), 'failed' (failures: (model, host, why) a turn ended on). Returns how
    many were repaired. Never raises: a check that cannot run says so in one dim line."""
    color = color or _Plain
    try:
        by_host: dict = {}
        if when == "failed":
            mine = _role_models(endpoints, role_spec)
            for model, host, _why in failures:
                users = [r for r, n, h in mine if base(n) == base(model) and h == host]
                for r in users or [""]:
                    by_host.setdefault(host, []).append((r, model))
        else:
            for r, n, h in _role_models(endpoints, role_spec, roles):
                if when == "start" and h != "local":
                    continue   # another computer is not asked on every start; /model repair x@desktop reaches it
                by_host.setdefault(h, []).append((r, n))
        offers = []
        for host, rs in by_host.items():
            addr = endpoints.HOSTS.get(host)
            if addr:
                offers += find(rs, host, addr, engine)
        if not offers:
            return 0
        return offer(offers, addr_of=lambda h: endpoints.HOSTS.get(h), engine=engine, say=say, ask=ask,
                     progress=chat_progress(spin, say), interactive=interactive, online=not privacy.local_only(),
                     why_offline="local-only mode is on", state_path=state_path, color=color,
                     typed=(when != "start"), on_repaired=on_repaired)
    except Exception as e:  # noqa: BLE001 - a check that failed never stops the chat
        say(color.dim(f"  (the model files could not be checked: {type(e).__name__}: {str(e)[:120]})"))
        return 0


def chat_command(arg, *, engine, endpoints, role_spec, say, ask, spin, color, interactive, on_repaired=None):
    """/model repair [name[@host] | lead | worker | all]. The user typed it, so it runs in local-only mode too
    (gnoc_privacy: a command the user types is their explicit request) and the day-long "no" does not hold it."""
    color = color or _Plain
    a = str(arg or "").strip()
    low = a.lower()
    if low in ("lead", "worker"):
        name, host = endpoints.split(role_spec(low))
        target = low
    elif a and low != "all":
        name, host = endpoints.split(a)
        target = name
    else:
        name, host, target = "", "local", low
    if endpoints.is_cloud(host) or host == "split":
        say(color.red(f"  {name or a} runs at {host}: there are no model files on this computer to repair"))
        return 0
    roles = [(r, n) for r, n, h in _role_models(endpoints, role_spec) if h == host]
    return command(target, roles=roles, host=host, addr=endpoints.HOSTS.get(host), engine=engine, say=say,
                   ask=ask, progress=chat_progress(spin, say), interactive=interactive, online=True, color=color,
                   on_repaired=on_repaired)
