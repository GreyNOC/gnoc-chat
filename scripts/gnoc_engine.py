#!/usr/bin/env python3
"""gnoc_engine.py - gnoc's own local model server: what gnoc used Ollama for, and nothing else.

It keeps a store of GGUF models, starts llama.cpp's `llama-server` for the model a request names, and answers
the part of the Ollama HTTP API that gnoc calls, on the address gnoc already talks to. Nothing else in gnoc
has to know which of the two is listening.

    gnoc engine                       status: the server, the llama.cpp build, loaded and stored models
    gnoc engine install [--variant vulkan|cpu|cuda-12.8|...] [--tag bNNNN]
                                      download llama.cpp's llama-server for this computer (checksum verified)
    gnoc engine start | stop | serve  run the server in the background / stop it / run it in this terminal
    gnoc engine pull <source> [--as NAME] [--ctx N]
                                      owner/repo[:QUANT] or a huggingface.co URL, a direct https://...gguf URL,
                                      a .gguf file on disk, or a library name such as qwen3:8b
    gnoc engine search <words> | files <owner/repo>
                                      find GGUF models on Hugging Face; the quantisations a repo has, and which fit
    gnoc engine list | show <model> | rm <model>
    gnoc engine check [--deep]        models whose files are missing or damaged (--deep: every byte vs its checksum)
    gnoc engine repair <model> | --all [--deep]
                                      erase what is left of a broken model and download it again from where it came
    gnoc engine quantize <model> [Q8_0|Q6_K|Q5_K_M|Q4_K_M|Q3_K_M|Q2_K]
                                      make a stored model smaller with llama-quantize (default: the best that fits
                                      this computer). A download too big for the GPU and RAM together is made
                                      smaller by itself (GNOC_ENGINE_AUTO_QUANT=0 turns that off). --cancel stops
                                      the copy being made; the model stays as it was
    gnoc engine ps | unload <model> | logs [model] | restart
                                      what is loaded, free its memory, read the server's (or a model's) log
    gnoc engine context [auto | N] [--gpu NAME | --gpu all]
                                      the context window for each GPU: auto (the default) is the biggest window that
                                      keeps the whole model on that GPU; N fixes it (tokens, e.g. 32768 or 64k)
    gnoc engine parallel [auto | N]   how many requests one loaded model answers at once: N slots share its window
                                      (default 4, 1 = one at a time). Several agents then run together.
    gnoc engine update                the newest llama.cpp build, when there is one (older builds are removed)
    gnoc engine run <model> ["question"]
                                      talk to a model in this terminal (starts the server if it is not running)
    gnoc engine share [on [--port N] | off]
                                      serve OTHER computers on your network behind a key, start with this computer,
                                      and print the line to pair it (gnoc pair <address> <key>)
    gnoc engine self-update [--llama] the newest signed engine release (a standalone engine does this daily when
                                      shared); --llama also the newest llama.cpp build
    gnoc engine import-ollama [name ...]
                                      adopt models an Ollama on this computer already downloaded (hard links:
                                      no second copy, and Ollama keeps working)

HTTP (the subset gnoc uses):
    GET  /api/version /api/tags /api/ps          POST /api/show /api/chat /api/generate
    POST /api/pull /api/create                   DELETE /api/delete
    GET  /api/gnoc/check                         POST /api/gnoc/repair     (broken models; erase and download again)
    POST /api/gnoc/quantize {model, quant?, cancel?}  (make a stored model smaller, or stop making it)
    POST /api/embed /api/embeddings /v1/embeddings          (embedding models, and chat models on request)
    POST /v1/rerank /rerank /reranking /v1/reranking /api/rerank  (reranker models: score passages against a query;
                                                              documents=[...] (Jina/Cohere) or texts=[...] (TEI))
    POST /v1/chat/completions /v1/completions    GET /v1/models      (passed straight to llama-server)
Chat supports streaming, tools, think, format (JSON / a JSON schema), images, options (num_ctx, num_predict,
temperature, top_p, top_k, seed, stop, repeat_penalty) and keep_alive, with Ollama's response shapes.

Not here, on purpose: Modelfile templates and adapters, safetensors conversion, pushing models, several models
loaded at once by default (GNOC_ENGINE_MAX_LOADED raises it).

Settings (environment):
    GNOC_ENGINE_ADDR         host:port to listen on (default: the address gnoc uses for its local model server)
    GNOC_MODELS_DIR          the model store (default ~/.local/share/gnoc-chat/models)
    GNOC_ENGINE_HOME         llama.cpp builds, logs, pid file (default ~/.local/share/gnoc-chat/engine)
    GNOC_LLAMA_SERVER        use this llama-server binary instead of an installed build
    GNOC_ENGINE_ARGS         extra llama-server arguments, e.g. "-ngl 99 -ctk q8_0 -ctv q8_0"
    GNOC_ENGINE_KV           KV cache type: auto (q8_0 when a full-precision cache would hold under 64k tokens on the
                             GPU; it holds about twice as many), f16, q8_0, q4_0
    GNOC_ENGINE_BATCH        prompt batch in tokens (default 512; 2048 for a mixture-of-experts model bigger than the GPU)
    GNOC_ENGINE_EMBED_BATCH  the longest input an embedding takes at once, in tokens (default 4096); longer is cut
    GNOC_ENGINE_CTX          context window for every GPU: a number, or auto (default: what `gnoc engine context`
                             set for this GPU, else auto; 16384 on the CPU)
    GNOC_ENGINE_PARALLEL     requests one loaded model answers at once: auto (default 4), a number 1..16, or 1/off.
                             The slots share the window (unified KV); one request alone is as fast as before, and
                             several agents (delegate, swarm) decode together: 4 at once on an 8B went from 25 to
                             51 tokens/s in all, on a 35B from 18 to 25.
    GNOC_ENGINE_FIT_MARGIN   MiB of GPU memory auto leaves free for the desktop and other programs (default 1024;
                             320-512 when more would push layers of the model off the GPU)
    GNOC_ENGINE_AUTO_MAX     the largest window auto picks (default 131072)
    GNOC_ENGINE_SPEC         speculative decoding: ngram-mod (default; drafts from text already in the prompt, about
                             1.9x faster when an answer repeats code it was shown), another --spec-type, or none
    GNOC_ENGINE_DISK_CACHE   MiB of disk for conversations the model has already read, so a model that was unloaded picks
                             a chat up without reading it again (default: a tenth of the free disk, 8192 at most; 0: off,
                             and what was kept is deleted). Kept 7 days, on this computer only. Not on Windows
    GNOC_ENGINE_KEEP_ALIVE   how long an idle model stays loaded (default 5m)
    GNOC_ENGINE_FIT_MEMORY   0: work out how a model bigger than the GPU is split on every load (about 5 s) instead of
                             using the split that worked last time
    GNOC_PRELOAD             0: do not load the model that was in memory for good when the engine starts
    GNOC_ENGINE_AUTO_QUANT   0: never make a too-big model smaller by itself (default 1)
    GNOC_ENGINE_AUTO_UPDATE  0: never fetch a newer llama.cpp for a model too new for this one (default 1)
    GNOC_ENGINE_MAX_LOADED   models kept loaded at once (default 1, plus one beside a model kept for good, where it fits)
    GNOC_ENGINE_CONN_TIMEOUT seconds a connection may send or read nothing before it is closed (default 120)
    GNOC_ENGINE_KEY          a key callers on OTHER computers must send (Authorization: Bearer ...); set it
                             whenever GNOC_ENGINE_ADDR opens the server to a network. Callers on this computer
                             (127.0.0.1, ::1) never need it: every program you run here can use the engine
    GNOC_ENGINE_MAX_CONN     connections one other computer may hold open at once (default 32)
    GNOC_ENGINE_HOSTNAMES    more names this computer is reached by when shared (a proxy's), besides its own host
                             name and any address: other names need the key (a web page that renamed itself
                             to this computer's address is refused)
    GNOC_IMAGE_QUALITY       pictures: fast (default; SDXL-Lightning or LCM-LoRA, 6-8 steps) or full (25 steps)
    GNOC_IMAGE_BUILD         the stable-diffusion.cpp build: cuda (Windows), vulkan or cpu (default: what the card runs)
    HF_TOKEN                 for gated Hugging Face repos (also read from ~/.config/gnoc/secrets.env)
"""
import collections
import contextlib
import errno
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import signal
import secrets
import select
import socket
import socketserver
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import types
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.9.0"   # 1.9.0: reranker models: /v1/rerank and /api/rerank, rank pooling, --reranking; 1.8.3: a model kept for good stays when another is asked for, and engine.log says why one was loaded or unloaded; 1.8.2: says how many models it keeps loaded and how much of a prompt its cache served; 1.8.1: a model short of GPU memory is loaded again for it once, not before every message; 1.8.0: parallel slots (4) on a unified KV cache: several agents decode together; 1.7.1: an unload asked for during a load is kept; 1.7.0: tuned against stock llama-server (tight margin, MoE batches, q8 cache under 64k); 1.6.1: engram tables (--ple), load errors say why; 1.6.0: any GGUF loads (text only, newer llama.cpp, or quantised to fit); 1.5.1: too big
HOME = os.environ.get("GNOC_ENGINE_HOME") or os.path.expanduser("~/.local/share/gnoc-chat/engine")
MODELS = os.environ.get("GNOC_MODELS_DIR") or os.path.expanduser("~/.local/share/gnoc-chat/models")
BLOBS = os.path.join(MODELS, "blobs")
MANIFESTS = os.path.join(MODELS, "manifests")
PIDFILE = os.path.join(HOME, "engine.pid")
_PORT = None    # the port this process serves on (serve() sets it)


def runners_dir(port=None):
    """Where this engine's llama-servers keep their logs and pid files. An engine on another port that shares the
    engine folder (gnoc chat's on 11434 and one started by hand on 11435) has its own: starting one ended the
    other's loaded models as "left behind" (engine QAQC 2026-12-19)."""
    p = port or _PORT
    return os.path.join(HOME, "runners" if not p or p == 11434 else f"runners-{p}")


def pidfile(port=None):
    """The pid file of the engine on this port (engine.pid for 11434, as before; engine-<port>.pid otherwise)."""
    p = port or _PORT or addr()[1]
    return PIDFILE if p == 11434 else f"{PIDFILE[:-len('.pid')]}-{p}.pid"
LOG = os.path.join(HOME, "engine.log")
# 32k, not 16k (GreyNOC 2026-12-10, "default 32k"): at 16k a coding lead's tools and system prompt left it ~5k tokens
# to work in. `gnoc engine context` still sets any other size.
DEFAULT_CTX = 32768   # the CPU, an embedding runner, or a llama.cpp too old to fit the window to the GPU
with contextlib.suppress(ValueError):
    DEFAULT_CTX = max(2048, int(os.environ.get("GNOC_ENGINE_CTX", "32768")))
# PARALLEL SLOTS (2026-12-30): the harness runs several agents at once (delegate / swarm: 3 by default, up to 8),
# each its own request. llama-server with ONE slot answers them one after another: 3 requests of 96 tokens on the
# 35B took 15.9 s together (18.1 tok/s). With -np 4 on a unified KV cache (-kvu) 3 ran in 13.6 s (21.1 tok/s) and 4
# in 15.2 s (25.3 tok/s), while one request alone stayed as fast as before (21.4 vs 21.2 tok/s). On an 8B that fits
# the GPU, 4 at once went from 25.2 to 50.8 tok/s in all (single request unchanged, 22.4 vs 22.5). Unified KV is
# what keeps the window: plain -np N gives each slot ctx/N tokens, so slots are only used on a build that knows
# -kvu; the shared pool is the model's window, and llama.cpp pauses the newest request when it overflows.
DEFAULT_PARALLEL = 4
MAX_PARALLEL = 16
# CONTEXT PER GPU (GreyNOC 2026-11-25: "can we have the harness assign context allotments based on the user's
# hardware? or give the user the choice of how much context on each gpu"). "auto", the default, starts llama-server
# with -c 0 and llama.cpp's own fit: the biggest window that keeps EVERY layer on the GPU with FIT_MARGIN MiB left
# free. Measured on an RX 7700S (8 GB) with the 9B Qwen3.5 and its vision projector: 61,696 tokens with 1 GiB free,
# where the fixed 16,384 left most of the card idle, and a fixed 131,072 silently put 8 of 33 layers on the CPU.
# `gnoc engine context` sets a fixed window per GPU instead (context.json, keyed by the GPU's name).
FIT_MARGIN = int(os.environ.get("GNOC_ENGINE_FIT_MARGIN", "1024") or 1024)
# ...but 1 GiB left free beside a model that then does not fit is the most expensive GiB there is. Qwen3 8B Q4_K_M with a
# 32k q8_0 cache on an RX 7700S (7.4 GB free): 33 of 37 layers on the GPU and 22 tokens/s with 1024 MiB free, all 37
# and 34-36 with 320 (stock llama-server: 34-36 too, with a 13,056 window). So a model that would spill gets a tight margin,
# and a load that runs out of memory with it is tried again with the full one (llama.cpp b13521, 2026-12-27).
# 320 where that was measured (Vulkan on Linux), 512 elsewhere. GNOC_ENGINE_FIT_MARGIN sets one margin for every model.
FIT_MARGIN_SET = bool(os.environ.get("GNOC_ENGINE_FIT_MARGIN"))
TIGHT_MARGIN, TIGHT_MARGIN_OTHER = 320, 512
KV_FULL_WINDOW = 65536    # an f16 cache is kept when the GPU holds at least this many tokens of it (see KV_MODE)
MOE_BATCH = 2048          # see Runner._batch_args
AUTO_MIN = 32768      # auto never goes below this (the 32k default above): under it llama.cpp moves layers instead
AUTO_MAX = int(os.environ.get("GNOC_ENGINE_AUTO_MAX", "131072") or 131072)
# Speculative decoding from n-grams already in the prompt: no draft model, no extra memory. An answer that repeats
# code it was shown (an edit, a patch) came out 1.9x faster (40.1 -> 75.5 tok/s, 228 of 250 drafts accepted) and
# new prose ran at the same speed (39.8 vs 39.7), RX 7700S 2026-11-25.
SPEC = (os.environ.get("GNOC_ENGINE_SPEC", "ngram-mod") or "none").strip()
MAX_LOADED = max(1, int(os.environ.get("GNOC_ENGINE_MAX_LOADED", "1")))
LOAD_TIMEOUT = float(os.environ.get("GNOC_ENGINE_LOAD_TIMEOUT", "900"))
LLAMA_REPO = "ggml-org/llama.cpp"
UA = "gnoc-engine"
QUANT_PREF = ["Q4_K_M", "Q4_K_S", "IQ4_XS", "Q4_0", "Q5_K_M", "Q3_K_M", "IQ3_M", "Q3_K_S", "Q6_K", "Q8_0", "Q2_K"]
QUANT_RE = re.compile(r"((?:I?Q\d[_A-Z0-9]*)|TQ\d_\d|MXFP4(?:_MOE)?|F16|BF16|F32)(?:-\d+-of-\d+)?\.gguf$", re.I)
SPLIT_RE = re.compile(r"-(\d{5})-of-(\d{5})\.gguf$")
# Library names gnoc's own setup and docs use, served from the publisher's GGUF repo on Hugging Face. Any other
# bare name (llama3.1:8b) is fetched from the Ollama registry, which is a plain file server and needs no Ollama.
LIBRARY = {"qwen3:1.7b": "Qwen/Qwen3-1.7B-GGUF:Q8_0", "qwen3:4b": "Qwen/Qwen3-4B-GGUF:Q4_K_M", "qwen3:8b": "Qwen/Qwen3-8B-GGUF:Q4_K_M",
           "qwen3:14b": "Qwen/Qwen3-14B-GGUF:Q4_K_M", "qwen3:0.6b": "Qwen/Qwen3-0.6B-GGUF:Q8_0"}
REGISTRY = "https://registry.ollama.ai"
OLLAMA_STORES = [os.environ.get("OLLAMA_MODELS") or "", os.path.expanduser("~/.ollama/models"),
                 "/usr/share/ollama/.ollama/models", "/var/lib/ollama/.ollama/models"]


# the command as the user types it: "gnoc engine" inside gnoc chat, "gnoc-engine" for the download on its own
PROG = os.environ.get("GNOC_ENGINE_PROG") or "gnoc engine"


def _say(text):
    """Help and hints, with the command spelled the way this install runs it. A text that already names the
    command is left alone: an error can pass through here on the server and again in the terminal."""
    if PROG == "gnoc engine" or PROG in text:
        return text
    return text.replace("gnoc engine", PROG)


class EngineError(Exception):
    def __init__(self, msg, status=500):
        super().__init__(msg)
        self.status = status


def addr():
    """host:port the engine listens on: GNOC_ENGINE_ADDR, else the address gnoc uses for its local model server."""
    a = os.environ.get("GNOC_ENGINE_ADDR", "") or str(share_conf().get("addr") or "")
    if not a:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import llm_endpoints
            a = llm_endpoints.HOSTS.get("local") or ""
        except Exception:  # noqa: BLE001 - the engine also runs alone, without the rest of gnoc
            a = ""
    a = re.sub(r"^[a-z]+://", "", a or "127.0.0.1:11434").split("/", 1)[0]
    host, _, port = a.rpartition(":")
    return (host or "127.0.0.1"), int(port or 11434)


def _now():
    return datetime.now(timezone.utc).astimezone()


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1)
    for i in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:     # Windows: another thread has the file open this instant
            if i == 19:
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                raise
            time.sleep(0.05 * (i + 1))


def hf_token():
    tok = os.environ.get("HF_TOKEN")
    if tok:
        return tok
    try:
        with open(os.path.expanduser("~/.config/gnoc/secrets.env")) as f:
            for ln in f:
                m = re.match(r"\s*(?:export\s+)?HF_TOKEN\s*=\s*['\"]?([^'\"\s#]+)", ln)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return None


# ------------------------------------------------------------------ GGUF metadata
_GG_FIXED = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}
_FILE_TYPES = {0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0", 8: "Q5_0", 9: "Q5_1", 10: "Q2_K", 11: "Q3_K_S",
               12: "Q3_K_M", 13: "Q3_K_L", 14: "Q4_K_S", 15: "Q4_K_M", 16: "Q5_K_S", 17: "Q5_K_M", 18: "Q6_K",
               19: "IQ2_XXS", 20: "IQ2_XS", 21: "Q2_K_S", 22: "IQ3_XS", 23: "IQ3_XXS", 24: "IQ1_S", 25: "IQ4_NL",
               26: "IQ3_S", 27: "IQ3_M", 28: "IQ2_S", 29: "IQ2_M", 30: "IQ4_XS", 31: "IQ1_M", 32: "BF16",
               36: "TQ1_0", 37: "TQ2_0", 38: "MXFP4_MOE"}


def gguf_meta(path, limit=4000):
    """The scalar and string metadata of a GGUF file (arrays are skipped: the vocabulary is not wanted here).
    Raises ValueError when the file is not GGUF."""
    with open(path, "rb") as f:
        return gguf_meta_stream(f, limit, os.path.basename(path))


class _Short(Exception):
    """The bytes ran out before the header did (a partial download of the header)."""


def gguf_meta_stream(f, limit=4000, label="file", partial=False):
    """gguf_meta over an open binary stream. partial: the stream is only the first part of the file (a ranged
    download), so running out of bytes ends the read and returns what was read so far."""
    out = {}
    if partial:
        raw_read = f.read

        def _read(n):
            b = raw_read(n)
            if len(b) < n:
                raise _Short()
            return b
        f = types.SimpleNamespace(read=_read, seek=lambda n, w=0: _read(n) if w == 1 else None)
    try:
        _gguf_scan(f, limit, label, out)
    except (_Short, struct.error):
        if not partial:
            raise ValueError(f"{label} is a cut-off GGUF file") from None
    return out


def _gguf_scan(f, limit, label, out):
    if f.read(4) != b"GGUF":
        raise ValueError(f"{label} is not a GGUF file")
    ver, = struct.unpack("<I", f.read(4))
    if ver < 2:
        raise ValueError(f"GGUF version {ver} is too old (re-download a current build of this model)")
    _tensors, n_kv = struct.unpack("<QQ", f.read(16))

    def rstr():
        n, = struct.unpack("<Q", f.read(8))
        if n > 64 << 20:
            raise ValueError("corrupt GGUF: a string longer than 64 MB")
        return f.read(n)

    def rval(t, keep=True):
        if t in _GG_FIXED:
            fmt = "<" + _GG_FIXED[t]
            return struct.unpack(fmt, f.read(struct.calcsize(fmt)))[0]
        if t == 8:
            s = rstr()
            return s.decode("utf-8", "replace") if keep else None
        if t == 9:
            it, n = struct.unpack("<IQ", f.read(12))
            if it in _GG_FIXED:
                f.seek(n * struct.calcsize("<" + _GG_FIXED[it]), 1)
            else:
                for _ in range(n):
                    rval(it, keep=False)
            return None
        raise ValueError(f"corrupt GGUF: unknown value type {t}")

    for _ in range(min(n_kv, limit)):
        key = rstr().decode("utf-8", "replace")
        t, = struct.unpack("<I", f.read(4))
        v = rval(t)
        if v is not None:
            out[key] = v


# Files a GGUF repo carries beside its models, which llama-server cannot run on their own: a LoRA adapter (needs its
# base model), a vision projector (mmproj, rides with a model) and a speculative-decoding drafter. The 2026-12-10
# report: a repo's "-LoRA.gguf" was offered, downloaded (1 GB) and then failed to load as a model.
_HELPER_NAME = (("adapter", re.compile(r"(?i)(?:^|[-_.])(?:q?lora|adapter)(?:[-_.]|$)")),
                ("projector", re.compile(r"(?i)mmproj|(?:^|[-_.])(?:clip|projector|vision[-_]?proj)(?:[-_.]|$)")),
                ("drafter", re.compile(r"(?i)(?:^|[-_.])(?:dflash|draft(?:er)?)(?:[-_.]|$)")),
                ("table", re.compile(r"(?i)(?:^|[-_.])(?:ple|engram)(?:[-_.]|$)")),
                ("imatrix", re.compile(r"(?i)imatrix")))
_HELPER_WORDS = {"adapter": "a LoRA adapter (it changes a base model and needs that model to run)",
                 "projector": "a vision projector (mmproj: it adds images to a model and is not one itself)",
                 "drafter": "a draft model for speculative decoding (it helps a bigger model and is not one itself)",
                 "table": "an engram table (per-layer embeddings a model reads beside its own file; the engine "
                          "fetches it with the model that needs it)",
                 "imatrix": "an importance matrix (a quantising aid, not a model)"}


def helper_kind_by_name(path):
    """'adapter' | 'projector' | 'drafter' | 'imatrix' when a repo file's NAME says it is not a model, else None."""
    base = os.path.basename(str(path or ""))
    return next((k for k, rx in _HELPER_NAME if rx.search(base)), None)


def gguf_kind(md):
    """What a GGUF's header says it is: 'model', 'adapter' or 'projector'. A header that says nothing either way
    is a model (most do not set general.type)."""
    t = str(md.get("general.type") or "").strip().lower()
    if t == "adapter" or any(str(k).startswith("adapter.") for k in md):
        return "adapter"
    if t in ("mmproj", "clip", "projector") or str(md.get("general.architecture") or "").lower() == "clip" \
            or any(str(k).startswith("clip.") for k in md):
        return "projector"
    return "model"


def not_a_model(kind, file, models=()):
    """The refusal for a helper file, naming what it is and the real models to take instead."""
    alt = (" This repo's models: " + ", ".join(models[:8]) + "." if models else
           " This repo has no full model file: take the base model it was made for from its own repo.")
    return f"{os.path.basename(str(file))} is {_HELPER_WORDS.get(kind, 'not a model')}, so it cannot run as a model.{alt}"


def describe(model_path, mmproj=None):
    """What /api/show reports about a model file: family, size label, quantisation, trained context, capabilities."""
    try:
        md = gguf_meta(model_path)
    except (OSError, ValueError, struct.error):
        md = {}
    arch = str(md.get("general.architecture") or "")
    tpl = str(md.get("tokenizer.chat_template") or "")
    name = str(md.get("general.name") or "")
    pool = md.get(arch + ".pooling_type")
    pool = pool if isinstance(pool, int) and not isinstance(pool, bool) else None
    # A reranker (cross-encoder) is pooled by rank (4 in llama.cpp: one relevance score per query-document pair).
    # Some reranker conversions carry no pooling_type, so a name that says rerank and no chat template also counts.
    reranker = pool == 4 or (pool is None and not tpl and bool(re.search(r"(?i)rerank", name)))
    # an embedding model says how its vectors are pooled, and has no conversation to template
    embedder = pool is not None and not tpl and not reranker
    caps = ["rerank"] if reranker else (["embedding"] if embedder else ["completion"])
    if re.search(r"\btools\b|tool_call", tpl):
        caps.append("tools")
    if re.search(r"enable_thinking|<think>|reasoning_content|reasoning_effort|<\|channel\|>", tpl):
        caps.append("thinking")
    if mmproj:
        caps.append("vision")
    quant = _FILE_TYPES.get(md.get("general.file_type"), "")
    return {"family": arch, "parameter_size": str(md.get("general.size_label") or ""),
            "quantization_level": quant or "unknown", "context_length": int(md.get(arch + ".context_length") or 0),
            "name": name, "capabilities": caps, "has_template": bool(tpl), "pooling": pool,
            "kind": gguf_kind(md)}


# ------------------------------------------------------------------ the store
def canon(name):
    """One spelling per model: 'qwen3-oc:latest' == 'qwen3-oc'; a huggingface.co URL == its hf.co/ name."""
    n = str(name or "").strip()
    n = re.sub(r"^(https?://)?(www\.)?huggingface\.co/", "hf.co/", n)
    return n[:-7] if n.endswith(":latest") else n


def shown(name):
    """The name as Ollama lists it: an untagged model carries :latest."""
    return name if ":" in name.rsplit("/", 1)[-1] else name + ":latest"


def _mpath(name):
    return os.path.join(MANIFESTS, urllib.parse.quote(canon(name), safe="") + ".json")


def get(name):
    try:
        with open(_mpath(name)) as f:
            m = json.load(f)
        return m if isinstance(m, dict) and m.get("model") else None
    except (OSError, ValueError):
        return None


def need(name):
    m = get(name)
    if not m:
        raise EngineError(f"model '{name}' not found", 404)
    return m


def models():
    out = []
    try:
        names = sorted(os.listdir(MANIFESTS))
    except OSError:
        return out
    for fn in names:
        if fn.endswith(".json"):
            m = get(urllib.parse.unquote(fn[:-5]))
            if m:
                out.append(m)
    return out


def blob_path(rel):
    return os.path.join(MODELS, rel)


def _save(name, model_rel, mmproj_rel=None, params=None, source="", digest="", ple_rel=None):
    full = blob_path(model_rel)
    # each file's size as it was downloaded: health() tells a cut-off or overwritten file from a whole one by it,
    # and names which file it is (the total alone could not say whether the weights or the projector were hit)
    files = {model_rel: _set_size(full)}
    if mmproj_rel:
        files[mmproj_rel] = os.path.getsize(blob_path(mmproj_rel))
    size = sum(files.values())
    if ple_rel:     # not in the size: llama.cpp reads its rows from disk as they are needed, not into memory
        files[ple_rel] = os.path.getsize(blob_path(ple_rel))
    info = describe(full, mmproj_rel)
    params = {k: v for k, v in (params or {}).items() if v is not None}
    body = {"name": canon(name), "model": model_rel, "mmproj": mmproj_rel, "params": params, "source": source,
            "size": size, "files": files, "blob": digest, "info": info, "modified_at": _now().isoformat()}
    # like Ollama: the digest names the model AS CONFIGURED, so an alias with other parameters has its own
    body["digest"] = hashlib.sha256(json.dumps([digest, mmproj_rel, params], sort_keys=True).encode()).hexdigest()
    if ple_rel:
        body["ple"] = ple_rel
    _write_json(_mpath(name), body)
    return body


def _set_size(first):
    """Bytes of a model file, counting every part of a split GGUF."""
    m = SPLIT_RE.search(first)
    if not m:
        return os.path.getsize(first)
    d = os.path.dirname(first)
    stem = os.path.basename(first)[:m.start() - len(first)]
    return sum(os.path.getsize(os.path.join(d, f)) for f in os.listdir(d) if f.startswith(stem))


def create(name, src, params=None):
    """A second name for a stored model, with its own parameters (num_ctx, temperature): Ollama's `create FROM`."""
    base = need(src)
    if not re.fullmatch(r"[\w.:/@+-]{1,200}", canon(name) or ""):
        raise EngineError(f"invalid model name {name!r}", 400)
    return _save(name, base["model"], base.get("mmproj"), dict(base.get("params") or {}, **(params or {})),
                 base.get("source") or canon(src), base.get("blob") or "", base.get("ple"))


def _in_use():
    """Every store file some manifest still names."""
    return {x[k] for x in models() for k in ("model", "mmproj", "ple") if x.get(k)}


def delete(name):
    m = need(name)
    os.remove(_mpath(name))
    left = _in_use()
    for rel in (m["model"], m.get("mmproj"), m.get("ple")):
        if rel and rel not in left:
            top = os.path.join(BLOBS, os.path.relpath(blob_path(rel), BLOBS).split(os.sep)[0])
            # only ever inside the store's blobs directory
            if os.path.realpath(top).startswith(os.path.realpath(BLOBS) + os.sep):
                if os.path.isdir(top):
                    shutil.rmtree(top, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        os.remove(top)
    return m


# ------------------------------------------------------------------ downloads
class _Redirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never carry the Authorization header to another host (Hugging Face and the
    registries redirect weights to a CDN with a signed URL; the token is for the first host only)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _public_only_check(newurl)     # a public address that redirects inside is refused the same
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            for h in list(new.headers):
                if h.lower() == "authorization":
                    del new.headers[h]
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_NET = threading.local()    # public_only: this thread's downloads may not reach this computer or its private network


def _public_only_check(url):
    """With _NET.public_only (a pull asked from another computer), refuse a URL whose host is this computer or its
    private network: the engine would fetch, from inside, what the caller cannot reach (an admin page on the router,
    another service on localhost)."""
    if not getattr(_NET, "public_only", False):
        return
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return      # the fetch itself fails and says so
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified or \
                ip.is_multicast:
            raise EngineError(f"{host} is on this computer or its private network: a pull asked from another "
                              "computer may only fetch from the internet", 403)


_opener = urllib.request.build_opener(_Redirect())


def _headers(url, extra=None):
    h = {"User-Agent": UA}
    if urllib.parse.urlsplit(url).hostname in ("huggingface.co", "hf.co") and hf_token():
        h["Authorization"] = f"Bearer {hf_token()}"
    h.update(extra or {})
    return h


def _open(url, extra=None, timeout=60):
    if urllib.parse.urlsplit(url).scheme not in ("https", "http"):
        raise EngineError(f"not a web address: {url}", 400)
    _public_only_check(url)
    return _opener.open(urllib.request.Request(url, headers=_headers(url, extra)), timeout=timeout)


def _json(url, extra=None, timeout=30, pages=False):
    """The JSON at url. pages=True: a list that the server hands out in pages (a Link header with rel="next"),
    every page joined (a big Hugging Face repo lists its files 1000 at a time)."""
    try:
        if not pages:
            with _open(url, extra, timeout) as r:
                return json.loads(r.read())
        out = []
        for _ in range(100):
            with _open(url, extra, timeout) as r:
                got = json.loads(r.read())
                nxt = re.search(r'<([^>]+)>\s*;\s*rel="?next"?', r.headers.get("Link") or "")
            out += got if isinstance(got, list) else []
            if not nxt or not isinstance(got, list):
                break
            url = urllib.parse.urljoin(url, nxt.group(1))
        return out
    except urllib.error.HTTPError as e:
        with e:
            host = urllib.parse.urlsplit(url).hostname
            hint = " (gated or private: set HF_TOKEN)" if e.code in (401, 403) and "huggingface" in host else ""
            raise EngineError(f"{host} answered {e.code} for {urllib.parse.urlsplit(url).path}{hint}",
                              404 if e.code == 404 else 502)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise EngineError(f"cannot reach {urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', e)}", 502)


class Cancelled(EngineError):
    """The caller of a pull went away: stop downloading (the partial file stays, so a later pull resumes)."""


@contextlib.contextmanager
def _file_lock(path, busy):
    """Hold path + ".lock" for the length of the block, across processes (the server and a command in a terminal);
    EngineError(busy, 409) when another holds it. Dies with its process: a crash never blocks the next one."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fh = open(path + ".lock", "a+b")
    held = False
    try:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = True
        except OSError:
            raise EngineError(busy, 409) from None
        yield
    finally:
        if os.name == "nt":
            fh.close()   # first: Windows deletes no open file, so the lock file was left behind after every pull
        if held:
            with contextlib.suppress(OSError):   # Windows: also refused while the next holder has it open
                os.remove(path + ".lock")
        fh.close()


@contextlib.contextmanager
def _one_download(part, label=""):
    """Only one download writes a partial file at a time, across the server and a `pull` in a terminal: two would
    interleave their bytes. The lock is held on an open file, so it dies with its process and a crashed pull
    never blocks the next one. Only the holder removes the lock file, when its work is over: a refused pull that
    removed it would let a third lock a fresh file beside the one still held."""
    with _file_lock(part, f"{label or os.path.basename(part)} is already being downloaded by another pull: wait "
                          "for it, or stop it first"):
        yield


def _room_for(dest, need_bytes, label):
    """Refuse a download the disk cannot hold, before the first byte instead of at the last."""
    try:
        free = shutil.disk_usage(os.path.dirname(dest)).free
    except OSError:
        return
    if need_bytes > 0 and free < need_bytes + (1 << 30):
        raise EngineError(f"not enough disk space for {label}: it needs {need_bytes / 1e9:.1f} GB more and "
                          f"{free / 1e9:.1f} GB is free in {os.path.dirname(dest)} (1 GB is kept spare)", 507)


def fetch(url, dest, size=0, sha256=None, progress=None, label=""):
    """Download url to dest, resuming a partial file, verifying sha256 when it is known. Returns the sha256.
    progress(row) may raise Cancelled to stop it."""
    if os.path.exists(dest) and (not size or os.path.getsize(dest) == size):
        if sha256 is None or not size:
            return sha256 or _sha(dest)
        return sha256
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    part = dest + ".part"
    with _one_download(part, label or os.path.basename(dest)):
        _room_for(dest, size - (os.path.getsize(part) if os.path.exists(part) else 0), label or os.path.basename(dest))
        return _fetch(url, dest, part, size, sha256, progress, label)


def _fetch(url, dest, part, size, sha256, progress, label):
    h, have = None, -1
    for attempt in range(5):
        on_disk = os.path.getsize(part) if os.path.exists(part) else 0
        if h is None or on_disk != have:
            # the hash of what is on disk: read once, then carried from try to try (a drop at 39 of 40 GB read the
            # 39 GB again before every resume)
            have, h = on_disk, hashlib.sha256()
            if have:
                with open(part, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 22), b""):
                        h.update(chunk)
        try:
            with _open(url, {"Range": f"bytes={have}-"} if have else None, timeout=120) as r:
                if have and r.status != 206:
                    have, h = 0, hashlib.sha256()   # the server ignored the range: start again
                total = size or (have + int(r.headers.get("Content-Length") or 0))
                if not size and total > have:      # a plain link: its size is known only now
                    _room_for(dest, total - have, label or os.path.basename(dest))
                last = 0.0
                with open(part, "ab" if have else "wb") as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        h.update(chunk)
                        have += len(chunk)
                        if progress and time.time() - last > 0.25:
                            last = time.time()
                            progress({"status": f"pulling {label or os.path.basename(dest)}", "total": total,
                                      "completed": have})
            # a plain link has no size or checksum from a catalogue: the length the server announced is the check
            # (a transfer cut off at 600 of 4096 bytes was stored as a whole model, engine QAQC 2026-12-19)
            if total and have < total:
                raise OSError(f"connection closed at {have} of {total} bytes")
            break
        except urllib.error.HTTPError as e:
            with e:
                if e.code == 416 and have:      # the partial file is already everything: verify it below
                    break
                if (e.code == 429 or e.code >= 500) and attempt < 4:
                    # busy or briefly down (Hugging Face and its CDN both do it): wait, as asked if it says, and resume
                    wait = e.headers.get("Retry-After") if e.headers else None
                    time.sleep(min(60.0, float(wait)) if wait and wait.strip().isdigit() else 2 + 3 * attempt)
                    continue
                raise EngineError(f"download failed: HTTP {e.code} for {label or url}", 502)
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            if getattr(e, "errno", None) == errno.ENOSPC:
                # a full disk does not empty itself between tries: say so now (the partial file stays, to resume)
                raise EngineError(f"the disk is full while downloading {label or os.path.basename(dest)}: free some "
                                  f"space in {os.path.dirname(dest)} and pull again (it resumes)", 507) from None
            if attempt == 4:
                raise EngineError(f"download failed after 5 tries: {getattr(e, 'reason', e)} "
                                  "(run the same pull again: it resumes)", 502)
            time.sleep(2 + 3 * attempt)
    got = h.hexdigest()
    if sha256 and got != sha256:
        os.remove(part)
        raise EngineError(f"{label or os.path.basename(dest)}: checksum mismatch (got {got[:12]}, expected "
                          f"{sha256[:12]}); the partial file was removed, pull again", 502)
    if progress:
        progress({"status": f"pulling {label or os.path.basename(dest)}", "total": have, "completed": have})
    os.replace(part, dest)
    return got


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _link(src, dest):
    """Put src in the store without a second copy when the filesystem allows it."""
    if os.path.exists(dest):
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        os.link(src, dest)
    except OSError:     # another drive (a file on D:, the store on C:): a copy
        _room_for(dest, os.path.getsize(src), os.path.basename(src))
        try:
            shutil.copyfile(src, dest + ".part")
            os.replace(dest + ".part", dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(dest + ".part")
            raise


# ------------------------------------------------------------------ where a model comes from
def hf_files(repo, helpers=None, rev="main"):
    """[(quant, bytes, path, sha256, [every part])] for the GGUF weights in a Hugging Face repo, and its mmproj.
    helpers, a list, gets the paths of the .gguf files left out because they are not models. rev: a branch, tag
    or commit (a /resolve/<rev>/ link names one)."""
    tree = _json(f"https://huggingface.co/api/models/{repo}/tree/{urllib.parse.quote(rev, safe='')}?recursive=true",
                 pages=True)
    ggufs = [f for f in tree if f.get("type") == "file" and str(f.get("path", "")).lower().endswith(".gguf")]
    oid = lambda f: (f.get("lfs") or {}).get("oid") or None   # noqa: E731
    mm = sorted((f for f in ggufs if "mmproj" in f["path"].lower()),
                key=lambda f: (0 if re.search(r"(?i)f16|q8", f["path"]) else 1, f.get("size") or 0))
    rows = []
    for f in ggufs:
        p = f["path"]
        if "mmproj" in p.lower() or helper_kind_by_name(p):
            if helpers is not None and helper_kind_by_name(p):
                helpers.append(p)
            continue
        sp = SPLIT_RE.search(p)
        if sp and sp.group(1) != "00001":
            continue
        parts = [f]
        if sp:
            stem = p[:sp.start()]
            parts = sorted((g for g in ggufs if g["path"].startswith(stem + "-") and SPLIT_RE.search(g["path"])),
                           key=lambda g: g["path"])
        q = QUANT_RE.search(p)
        rows.append((q.group(1).upper() if q else os.path.basename(p), sum(g.get("size") or 0 for g in parts), p,
                     oid(f), [(g["path"], g.get("size") or 0, oid(g)) for g in parts]))
    return rows, ((mm[0]["path"], mm[0].get("size") or 0, oid(mm[0])) if mm else None)


def parse_hf(spec):
    """'hf.co/owner/repo:Q4_K_M' | a huggingface.co URL | 'owner/repo'
    -> ('owner/repo', 'Q4_K_M' | None, file | None)."""
    s = re.sub(r"^(https?://)?(www\.)?(huggingface\.co|hf\.co)/", "", spec.strip())
    s = re.sub(r"^models/", "", s)
    m = re.match(r"^([\w.-]+/[\w.-]+)/(?:resolve|blob)/[^/]+/(.+\.gguf)(?:\?.*)?$", s) or \
        re.match(r"^([\w.-]+/[\w.-]+)/(?!(?:tree|resolve|blob)/)(.+\.gguf)$", s)   # hf.co/owner/repo/<file>.gguf
    if m:
        return m.group(1), None, urllib.parse.unquote(m.group(2))
    quant = None
    q = re.search(r":([\w.-]*)$", s)
    if q:
        s, quant = s[:q.start()], q.group(1).upper() or None
    s = re.sub(r"/(tree|resolve|blob)/.*$", "", s)
    parts = s.strip("/").split("/")
    if len(parts) != 2 or not all(re.fullmatch(r"[\w.-]+", p) for p in parts):
        raise EngineError(f"not a Hugging Face repo: {spec!r} (want owner/repo[:QUANT])", 400)
    return "/".join(parts), quant, None


def hf_revision(spec):
    """The branch, tag or commit a Hugging Face link names (/resolve/<rev>/, /blob/<rev>/, /tree/<rev>), else main."""
    m = re.search(r"/(?:resolve|blob|tree)/([^/?#]+)", re.sub(r"^(https?://)?(www\.)?(huggingface\.co|hf\.co)/", "",
                                                             spec.strip()))
    return urllib.parse.unquote(m.group(1)) if m else "main"


def fit_budget():
    """(bytes that run well, bytes that run at all, what the first is measured against). A model file up to the
    first figure sits on the GPU (with a little spill); up to the second it runs split between the GPU and RAM,
    or wholly in RAM, slower. (inf, inf, '') when this computer's memory cannot be read."""
    kind, vram = gpu()
    return budget_for(kind, vram, ram_bytes())


def ram_bytes():
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        pass
    if os.name == "nt":
        with contextlib.suppress(Exception):
            import ctypes

            class _M(ctypes.Structure):
                _fields_ = [("n", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                    (k, ctypes.c_ulonglong) for k in ("total", "avail", "tp", "ap", "tv", "av", "ext")]
            m = _M()
            m.n = ctypes.sizeof(_M)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                return int(m.total)
    return 0


def avail_ram_bytes():
    """System memory free for a model now, in bytes (Linux MemAvailable, Windows ullAvailPhys, else the total)."""
    with contextlib.suppress(OSError, ValueError):
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    if os.name == "nt":
        with contextlib.suppress(Exception):
            import ctypes

            class _M(ctypes.Structure):
                _fields_ = [("n", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                    (k, ctypes.c_ulonglong) for k in ("total", "avail", "tp", "ap", "tv", "av", "ext")]
            m = _M()
            m.n = ctypes.sizeof(_M)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                return int(m.avail)
    return ram_bytes()


# A model is placed GPU first, then system memory, by llama.cpp's own fit (on by default): the window is shrunk to
# --fit-ctx, the dense layers go to the GPU with a MoE model's expert tensors in RAM, and what still does not fit
# runs from RAM on the CPU. What no tier can hold is refused before llama-server starts, in plain words, instead of
# a load that pages the file from disk for many minutes. GNOC_ENGINE_ALLOW_OVERCOMMIT=1 lets it try anyway.
LOAD_HEADROOM = 1 << 30       # what the window, the compute buffers and the rest of the computer need beside it


def memory_refusal(name, need, free_vram, avail_ram):
    """'' when a model of `need` bytes fits the free GPU memory plus the free RAM, else why not."""
    if os.environ.get("GNOC_ENGINE_ALLOW_OVERCOMMIT") == "1" or not need or not avail_ram:
        return ""
    have = max(0, free_vram) + avail_ram
    if need + LOAD_HEADROOM <= have:
        return ""
    gib = 1 << 30
    return (f"{name} needs about {need / gib:.1f} GB, and this computer has {free_vram / gib:.1f} GB free on the GPU "
            f"and {avail_ram / gib:.1f} GB of free RAM. Close other programs that use memory, or pick a smaller "
            "quantisation of the model (GNOC_ENGINE_ALLOW_OVERCOMMIT=1 tries anyway, very slowly).")


# A model bigger than this computer's GPU memory and RAM TOGETHER can never load, whatever is closed. The user picked
# a 114 GB BF16 lead on a computer with 31 GB, and every message failed in 0.2 s with the refusal meant for a full
# computer ("close other programs"). The chat retried it and never moved on (2026-12-12). This phrase tells gnoc
# chat that no retry helps: it answers from another model, and its picker marks the row.
TOO_BIG_MARK = "too big for this computer"
_MEMORY: list = []


def memory_totals():
    """(GPU memory, RAM) of this computer in bytes, 0 where unknown. Read once: hardware does not change while the
    engine runs, and /api/tags asks on every listing (nvidia-smi alone takes a moment)."""
    if not _MEMORY:
        _MEMORY.append((gpu()[1], ram_bytes()))
    return _MEMORY[0]


def too_big(name, need, totals=None):
    """Why a model of `need` bytes can never load here (more than the GPU memory and the RAM together), else ''.
    Unknown RAM is never a refusal. Like memory_refusal, the GPU is the largest card."""
    if os.environ.get("GNOC_ENGINE_ALLOW_OVERCOMMIT") == "1" or not need:
        return ""
    vram, ram = totals if totals is not None else memory_totals()
    if not ram or need + LOAD_HEADROOM <= vram + ram:
        return ""
    if totals is None and not vram and not gpu_memory_known():
        return ""      # a GPU whose memory nothing could read is not 0 GB: never "too big", never made smaller
    gib = 1 << 30
    return (f"{name} is {TOO_BIG_MARK}: it needs about {need / gib:.1f} GB, and this computer has "
            f"{vram / gib:.1f} GB of GPU memory and {ram / gib:.1f} GB of RAM in all. Pick a smaller model, or a "
            "smaller quantisation of this one (GNOC_ENGINE_ALLOW_OVERCOMMIT=1 tries anyway, reading it from disk, "
            "very slowly).")


def gpu_fit(need, vram):
    """The picker's word for a model of `need` bytes on a GPU of `vram` bytes, or '' when the GPU is unknown. Read
    from the real card: the picker guessed an 8 GB one and called a 14 GB model "too big" on a 16 GB card it ran on."""
    if not vram or not need:
        return ""
    return "fits GPU" if need <= vram - 1.2e9 else "partly offloaded"


_BUFFER = re.compile(r"(\S+) model buffer size =\s*([\d.]+) MiB")


# KV CACHE WHEN A MODEL OVERFLOWS THE GPU. Weights the card cannot hold run from RAM on the CPU, and while they do the
# GPU mostly waits on them. A q8_0 cache takes half the GPU memory of the default f16 one with a quality loss too
# small to measure in practice, so llama.cpp's fit puts that much more of the model on the card. Used when the model
# and its f16 cache at the smallest window it gets (32k in auto) do not both fit the card's free memory; a model
# that fits with its cache keeps the full-precision one. Until 2026-12-19 only the model file counted: qwen3 8B (5.0
# GB) on an RX 7700S (7.4 GB free) fitted, its 4.5 GB cache did not, and it ran 25 of 37 layers on the GPU at 19
# tokens/s; with q8_0, 33 of 37 at 29 tokens/s (llama.cpp b13521, engine QAQC).
# Since 1.7.0 also when the f16 cache would hold fewer than KV_FULL_WINDOW tokens: q8_0 holds about twice as many.
# Measured 2026-12-27 against f16 over 4k-token windows (llama-perplexity, Qwen3 8B): mean KLD 0.0013 and the same top
# token 98.7% of the time; K q8_0 with V q4_0 was 0.0048 and 96.9%, so q4_0 is never picked. The price is speed deep
# in a long chat (12k tokens in, Qwen3 4B: 32 tokens/s against 38), so a card with room for 64k keeps f16.
# GNOC_ENGINE_KV: "auto" (default), "f16" never quantise, "q8_0"/"q4_0" always.
KV_MODE = (os.environ.get("GNOC_ENGINE_KV", "auto") or "auto").strip().lower()
# the longest input an embedding runner takes at once (its batch); a longer one is cut to this (Ollama's truncate)
EMBED_BATCH = int(os.environ.get("GNOC_ENGINE_EMBED_BATCH", "4096") or 4096)


def kv_cache_bytes(man, ctx):
    """About how many bytes an f16 KV cache of `ctx` tokens takes for this model, read from its GGUF header; 0 when
    it cannot be told. High rather than low where the header is not specific: layers of a hybrid model that are not
    attention hold none, and sliding-window layers only their window."""
    try:
        md = gguf_meta(blob_path(man["model"]))
    except (OSError, ValueError, KeyError, TypeError):
        return 0
    arch = md.get("general.architecture") or ""

    def num(key, default=0):
        v = md.get(f"{arch}.{key}")
        return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default
    layers, heads = num("block_count"), num("attention.head_count")
    kv_heads = num("attention.head_count_kv", heads)
    width = num("embedding_length")
    k_len = num("attention.key_length", width // heads if heads else 0)
    v_len = num("attention.value_length", k_len)
    if not (layers and kv_heads and k_len and ctx):
        return 0
    interval = num("full_attention_interval")
    if interval > 1:                  # a hybrid: one attention layer in every `interval`, the rest hold no cache
        layers = max(1, layers // interval)
    per_token = kv_heads * (k_len + v_len) * 2           # f16: two bytes a value
    window = num("attention.sliding_window")
    if window and window < ctx:       # half its layers see only the window: the usual split is that or fewer
        return layers // 2 * per_token * window + (layers - layers // 2) * per_token * ctx
    return layers * per_token * ctx


def overflow_args(exe, size, free_vram_bytes, mode=None, kv_bytes=0):
    """llama-server arguments that give an overflowing model more room on the GPU: a quantised KV cache (which
    needs flash attention). [] when the model and its f16 cache of `kv_bytes` fit, the GPU is unknown, or this build
    lacks the flags."""
    mode = (mode or KV_MODE)
    if mode in ("f16", "off", "none", "0"):
        return []
    if mode == "auto":
        if not size or not free_vram_bytes or size + kv_bytes <= free_vram_bytes - FIT_MARGIN * (1 << 20):
            return []
        mode = "q8_0"
    if mode not in ("q8_0", "q4_0") or not (server_supports(exe, "-ctk") and server_supports(exe, "-ctv")):
        return []
    fa = ["-fa", "on"] if server_supports(exe, "-fa") else []
    return fa + ["-ctk", mode, "-ctv", mode]


def spills(size, free_vram_bytes, kv_bytes=0):
    """True when a model of `size` bytes and a cache of `kv_bytes` do not fit the GPU's free memory with the usual
    margin, so some of it would run from RAM. False when either size is unknown."""
    return bool(size and free_vram_bytes and size + kv_bytes > free_vram_bytes - FIT_MARGIN * (1 << 20))


def fit_margin(spill):
    """MiB of GPU memory llama.cpp's fit leaves free: the tight margin for a model that would spill."""
    if FIT_MARGIN_SET or not spill:
        return FIT_MARGIN
    measured = sys.platform.startswith("linux") and "vulkan" in str(build_info().get("variant") or "")
    return min(FIT_MARGIN, TIGHT_MARGIN if measured else TIGHT_MARGIN_OTHER)


# An idle model is unloaded, and the next message then read the whole conversation again: 17.0 s for 9,800 tokens (Qwen3
# 8B, RX 7700S). llama.cpp's disk cache, written as llama-server exits, brings it back in 2.3 s
# (b13521, 2026-12-27). A cut, overwritten or empty file is noticed there and the conversation is read again. It costs
# about 75 MB per 1,000 tokens and holds the text of the chat, so it is private to this user, capped and short-lived.
DISK_CACHE_MAX, DISK_CACHE_DAYS = 8192, 7


def disk_cache_dir():
    return os.path.join(HOME, "prompt-cache")


def disk_cache_mib():
    """MiB the conversations on disk may take; 0 is off. Off on Windows, where ending llama-server gives it no chance
    to write them."""
    if os.name == "nt":
        return 0
    v = os.environ.get("GNOC_ENGINE_DISK_CACHE", "").strip().lower()
    if v in ("off", "none", "no", "false"):
        return 0
    if v.isdigit():
        return int(v)
    try:
        free = shutil.disk_usage(HOME if os.path.isdir(HOME) else os.path.expanduser("~")).free >> 20
    except OSError:
        return 0
    n = min(DISK_CACHE_MAX, free // 10)
    return n if n >= 1024 else 0


def disk_cache_args(exe):
    """llama-server's arguments for the disk cache; [] when it is off or this build has none."""
    n = disk_cache_mib()
    if not n or not server_supports(exe, "--cache-disk"):
        return []
    return ["--cache-disk", disk_cache_dir(), "--cache-disk-max-size", str(n)]


def tidy_disk_cache(on):
    """Before a load: the folder exists, for this user only, without conversations older than DISK_CACHE_DAYS (llama.cpp
    keeps it under the size). With the cache off, what was kept is deleted. Never raises."""
    d = disk_cache_dir()
    with contextlib.suppress(OSError):
        if on:
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
        elif not os.path.isdir(d):
            return
        old = time.time() - DISK_CACHE_DAYS * 86400
        for fn in os.listdir(d):
            path = os.path.join(d, fn)
            with contextlib.suppress(OSError):
                if fn.endswith(".cache") and (not on or os.path.getmtime(path) < old):
                    os.remove(path)


def is_moe(man):
    """True for a mixture-of-experts model, read from its GGUF header."""
    try:
        md = gguf_meta(blob_path(man["model"]))
        return int(md.get(f"{md.get('general.architecture')}.expert_count") or 0) > 1
    except (OSError, ValueError, KeyError, TypeError, struct.error):
        return False


_OUT_OF_MEMORY = re.compile(r"(?i)out of (?:device )?memory|OutOfDeviceMemory|failed to allocate|unable to allocate|"
                            r"cannot allocate memory|allocation failed")


def mmproj_offload_args(exe, man, free_vram_bytes):
    """['--no-mmproj-offload'] when the model and its vision projector do not both fit the GPU's free memory: the
    projector then runs on the CPU and its room on the card goes to the model's layers. llama.cpp's fit reserves the
    projector's memory on the GPU first: Muse-Glimmer 1.5 30B IQ2_XXS with its 3.6 GB F16 projector had 11 of its
    53 layers on an RX 7700S (7.4 GB free), and 43 with the projector on the CPU (llama.cpp b13521, 2026-12-19),
    all to make images faster, which a chat rarely sends. [] when both fit, the GPU is unknown, or this build lacks
    the flag."""
    mm_rel = man.get("mmproj")
    if not mm_rel or not free_vram_bytes:
        return []
    files = man.get("files") or {}
    mm = int(files.get(mm_rel) or 0)
    if not mm:
        with contextlib.suppress(OSError):
            mm = os.path.getsize(blob_path(mm_rel))
    weights = int(man.get("size") or 0) - mm
    if not mm or weights <= 0 or weights + mm <= free_vram_bytes - FIT_MARGIN * (1 << 20):
        return []
    return ["--no-mmproj-offload"] if server_supports(exe, "--no-mmproj-offload") else []


# llama.cpp's log line prefix: elapsed time, level, component ("0.18.922.652 E mtmd_init_from_file: ..." or
# "0.18.922.656 E srv    load_model: ...").
_LLAMA_PREFIX = re.compile(r"^\d+\.\d{2}\.\d{3}\.\d{3}\s+[EWIDT]\s+(?:(?:srv|cmn|ggml|main|llama)\s+)?")
# lines that say a load failed and not why
_LOAD_ECHO = re.compile(r"(?i)failed to load model\s*(?:$|,|')|exiting due to model loading error|"
                        r"encountered an error while trying to fit params|"
                        r"^print_info:")     # a table of facts: "rope_finetuned = unknown" is no error
# A model newer than this llama.cpp: an architecture, tokenizer, tensor type or projector type it does not know
# yet. llama.cpp names them in plain words; a newer build usually reads the file.
# what only a newer llama.cpp reads; and tensors missing, which a newer one may also explain (a damaged file too)
_NEWER_ONLY = re.compile(r"(?i)unknown model architecture|unsupported model architecture|unknown projector type|"
                         r"unknown pre-tokenizer type|unknown tokenizer|invalid ggml type|unknown ggml type|"
                         r"gguf version \d+ is not supported")
_TENSOR_ONLY = re.compile(r"(?i)wrong number of tensors|missing tensor '")
_TOO_NEW = re.compile(_NEWER_ONLY.pattern + "|" + _TENSOR_ONLY.pattern[4:])
# The model loaded and the vision projector beside it did not: llama-server then exits, and the whole model failed
# for the sake of images (Muse-Glimmer 1.5 30B on llama.cpp b12608: "unknown projector type: muse-glimmer-1.5",
# 2026-12-19).
_PROJECTOR_FAIL = re.compile(r"(?i)failed to load multimodal model|mtmd_init_from_file: error|"
                             r"failed to load mmproj|clip_init: failed|clip_model_loader: .*(?:error|failed)")


def load_failure(log_text):
    """(too_new, projector) from a llama-server log that ended a load: this llama.cpp cannot read the model or its
    projector (a newer build may), and the failure is the projector's (the model itself loaded)."""
    t = log_text or ""
    return bool(_TOO_NEW.search(t)), bool(_PROJECTOR_FAIL.search(t))


_BAD_PROJECTORS: dict = {}


def _projector_file():
    return os.path.join(HOME, "projectors-text-only.json")


def _projector_bad(mm_rel, tag=None):
    """True when this llama.cpp build has already failed to load this projector: the model then loads text-only
    straight away, without a load that fails first."""
    tag = tag if tag is not None else (build_info().get("tag") or "")
    if not _BAD_PROJECTORS:
        with contextlib.suppress(OSError, ValueError, AttributeError):
            with open(_projector_file()) as f:
                _BAD_PROJECTORS.update({k: str(v) for k, v in json.load(f).items()})
    return _BAD_PROJECTORS.get(str(mm_rel)) == tag


def _mark_projector_bad(mm_rel, tag=None):
    tag = tag if tag is not None else (build_info().get("tag") or "")
    _projector_bad(mm_rel, tag)    # read what is saved first
    _BAD_PROJECTORS[str(mm_rel)] = tag
    with contextlib.suppress(OSError):
        _write_json(_projector_file(), _BAD_PROJECTORS)


_UPDATE_LOCK = threading.Lock()
_UPDATE_TRIED: dict = {}     # llama.cpp tag -> when a model too new for it last asked for a newer one
UPDATE_RETRY_SECS = 6 * 3600


def update_for_new_model(name, say=print):
    """Install the newest llama.cpp because `name` is newer than the build in use. True when a newer build was
    installed (load again), False when there is none, the update failed, it was tried for this build in the last
    hours, or the engine runs a llama-server it did not install itself (GNOC_LLAMA_SERVER, one on PATH).
    GNOC_ENGINE_AUTO_UPDATE=0 turns it off."""
    if os.environ.get("GNOC_ENGINE_AUTO_UPDATE", "1") == "0" or os.environ.get("GNOC_LLAMA_SERVER"):
        return False
    with _UPDATE_LOCK:
        tag = str(build_info().get("tag") or "")
        if not tag or time.time() - _UPDATE_TRIED.get(tag, 0) < UPDATE_RETRY_SECS:
            return False
        _UPDATE_TRIED[tag] = time.time()
        say(f"gnoc-engine: {name} is newer than llama.cpp {tag}: fetching the newest llama.cpp to load it")
        try:
            res = update()
        except Exception as e:  # noqa: BLE001 - offline, or GitHub refused: the load's own error is said instead
            say(f"gnoc-engine: llama.cpp update failed: {type(e).__name__}: {e}")
            return False
        if res.get("changed"):
            say(f"gnoc-engine: llama.cpp {res.get('was') or '?'} -> {res.get('tag')}; loading {name} again")
            return True
        say(f"gnoc-engine: llama.cpp {tag} is already the newest build")
        return False


def placement(log_text):
    """(bytes on GPUs, bytes in system memory) from the model buffers llama-server logged, or None when it logged
    none. CPU, CPU_Mapped, CPU_REPACK and *_Host buffers are system memory; CUDA0, Vulkan0, ROCm0 and Metal are the
    GPU. The layer count alone ('offloaded 49/49 layers') says nothing about a MoE model whose experts the fit left
    in RAM: every layer counts as offloaded."""
    found = _BUFFER.findall(log_text or "")
    if not found:
        return None
    gpu_b = ram_b = 0
    for buf, mib in found:
        n = int(float(mib) * (1 << 20))
        if buf.upper().startswith("CPU") or buf.endswith("_Host"):
            ram_b += n
        else:
            gpu_b += n
    return gpu_b, ram_b


def budget_for(kind, vram, ram):
    """fit_budget() for any machine whose GPU and memory are known: this one, or another one that told us
    (GET /api/machine)."""
    if not vram and not ram:
        return float("inf"), float("inf"), ""
    if kind == "apple":     # one pool of memory, shared with the GPU
        return ram * 0.7, ram * 0.7, f"{ram / 2 ** 30:.0f} GB of memory"
    if vram:
        return vram * 1.25, max(vram * 1.25, vram + ram * 0.5), f"the {vram / 2 ** 30:.0f} GB GPU"
    return ram * 0.6, ram * 0.6, f"{ram / 2 ** 30:.0f} GB of memory"


def fit_word(size, budget=None):
    well, at_all, what = budget or fit_budget()
    return "fits" if size <= well else ("runs partly on the CPU (slower)" if size <= at_all else f"too big for {what}")


def pick_quant(by, budget=None):
    """The quantisation to take when none was asked for: the usual order of preference (Q4_K_M first) among those
    that run well on this computer; failing that, the same order among those that run at all; failing that, the
    smallest. by: {quant: (quant, bytes, ...)}. Returns (quant, note or '')."""
    well, at_all, what = budget or fit_budget()
    gb = lambda q: f"{q} ({by[q][1] / 1e9:.1f} GB)"   # noqa: E731
    first = next((q for q in QUANT_PREF if q in by), None) or min(by, key=lambda q: by[q][1])
    for limit, slow in ((well, False), (at_all, True)):
        fits = [q for q in by if by[q][1] <= limit]
        pick = next((q for q in QUANT_PREF if q in fits), None) or (max(fits, key=lambda q: by[q][1]) if fits else None)
        if pick:
            if slow:
                return pick, (f"nothing in this repo fits {what}; taking {gb(pick)}, which runs partly on the CPU "
                              "(slower)")
            return pick, ("" if pick == first else f"taking {gb(pick)}: {gb(first)} is too big for {what}")
    pick = min(by, key=lambda q: by[q][1])
    return pick, f"nothing in this repo fits this computer; taking the smallest, {gb(pick)}: expect it to be very slow"


# What every kind of source hands back to pull(): the name the model came from, where its weights (and the part
# that reads images, if any) now sit in the store, the parameters the source set, and the weights' checksum.
Pulled = collections.namedtuple("Pulled", "source model mmproj params digest")


def _rel(sha):
    """Where the store keeps a single file with this checksum, relative to the store."""
    return os.path.join("blobs", "sha256-" + sha)


def _fetch_blob(url, size, sha, progress, label, key=None):
    """Download one file into the store under its checksum; nothing is downloaded when the store already has
    the whole file (a copy of the wrong size is fetched again). key names the partial file while the checksum is
    not known yet (or to keep an older partial resumable). Returns (path relative to the store, sha256)."""
    final = blob_path(_rel(sha)) if sha else None
    tmp = os.path.join(BLOBS, "incoming-" + (key or hashlib.sha256(url.encode()).hexdigest()[:24]))
    if final and os.path.exists(final) and (not size or os.path.getsize(final) == size):
        with contextlib.suppress(OSError):
            os.remove(tmp)          # a finished download an earlier pull left beside it
        return _rel(sha), sha
    if final and key is None:
        fetch(url, final, size, sha, progress, label)
        return _rel(sha), sha
    sha = fetch(url, tmp, size, sha, progress, label)
    final = blob_path(_rel(sha))
    try:
        os.replace(tmp, final)
    except FileNotFoundError:   # a second pull of the same file moved it a moment ago
        if not os.path.exists(final):
            raise
    return _rel(sha), sha


def _by_quant(rows):
    """{quant: row} for hf_files() rows, the first file of each quantisation winning."""
    by = {}
    for r in rows:
        by.setdefault(r[0], r)
    return by


def _choose_hf_row(repo, rows, quant, want_file, progress):
    """The repo file to take: the one named, the quantisation asked for, or the one that fits this computer.
    Returns (row, quant or None)."""
    if want_file:
        row = next((r for r in rows if r[2] == want_file), None)
        if not row and helper_kind_by_name(want_file):
            raise EngineError(not_a_model(helper_kind_by_name(want_file), want_file, sorted(_by_quant(rows))), 422)
        if not row:
            raise EngineError(f"{repo} has no file {want_file}", 404)
        return row, quant
    by = _by_quant(rows)
    if quant and quant not in by and helper_kind_by_name(quant):
        # hf.co/owner/repo:<a helper file's name>, the way a picker that lists every file writes it
        raise EngineError(not_a_model(helper_kind_by_name(quant), quant, sorted(by)), 422)
    if not by:
        raise EngineError(f"{repo} has only files that are not models (adapters, projectors or drafters). "
                          "Take the base model it was made for from its own repo.", 422)
    pick, note = (quant, "") if quant else pick_quant(by)
    if note and progress:
        progress({"status": note})
    if pick not in by:
        raise EngineError(f"{repo} has no {pick}; it has: {', '.join(sorted(by))}", 404)
    return by[pick], pick


def _pull_hf(spec, progress):
    repo, quant, want_file = parse_hf(spec)
    rev = hf_revision(spec)
    helpers = []
    rows, mm = hf_files(repo, helpers, rev)
    if not rows and helpers:
        raise EngineError(not_a_model(helper_kind_by_name(want_file or quant or helpers[0]) or
                                      helper_kind_by_name(helpers[0]), want_file or quant or helpers[0]), 422)
    if not rows:
        raise EngineError(f"{repo} has no .gguf files (search Hugging Face for a GGUF build of it)", 404)
    (_q, _size, path, sha, parts), quant = _choose_hf_row(repo, rows, quant, want_file, progress)
    base = f"https://huggingface.co/{repo}/resolve/{urllib.parse.quote(rev, safe='')}/"
    kind = remote_kind(base + urllib.parse.quote(parts[0][0]))
    if kind != "model":     # named like a model, but its header says otherwise: nothing is downloaded
        raise EngineError(not_a_model(kind, path, sorted(k for k, r in _by_quant(rows).items() if r[2] != path)), 422)
    name_key = hashlib.sha256((repo + path).encode()).hexdigest()
    if len(parts) == 1:
        rel, sha = _fetch_blob(base + urllib.parse.quote(path), parts[0][1], sha, progress, os.path.basename(path),
                               key=name_key[:24])
    else:
        # a split GGUF: llama.cpp finds the other parts by their file names, so the set keeps them, in one directory
        sha = sha or name_key
        d = os.path.join(BLOBS, f"sha256-{sha}.d")
        # room for the whole set first: one part at a time, a 5 x 50 GB set failed on its fourth part
        _room_for(os.path.join(d, "x"), sum(size - (os.path.getsize(os.path.join(d, os.path.basename(part)))
                                                    if os.path.exists(os.path.join(d, os.path.basename(part))) else 0)
                                            for part, size, _s in parts), os.path.basename(path))
        for part, size, part_sha in parts:
            fetch(base + urllib.parse.quote(part), os.path.join(d, os.path.basename(part)), size, part_sha, progress,
                  os.path.basename(part))
        rel = os.path.join("blobs", f"sha256-{sha}.d", os.path.basename(path))
    _refuse_helper(rel, path)    # before the projector is fetched for it
    mm_rel = None
    if mm:
        mm_path, mm_size, mm_sha = mm
        mm_rel, _ = _fetch_blob(base + urllib.parse.quote(mm_path), mm_size, mm_sha, progress,
                                os.path.basename(mm_path), key="mm-" + (mm_sha or "x")[:24])
    # the source is what `repair` and a second pull take again (parse_hf reads hf.co/owner/repo/<file> back now);
    # a file from another branch or tag is kept as its link, which names the revision
    if rev != "main":
        src = f"{base}{urllib.parse.quote(path)}"
    else:
        src = f"hf.co/{repo}:{quant}" if quant else f"hf.co/{repo}/{path}"
    return Pulled(src, rel, mm_rel, {}, sha)


def _refuse_helper(rel, label):
    """Raise when the stored file at rel is not a model, after removing the store's own copy (or link) of it.
    Nothing outside the store is touched: a local file that was linked in stays where it was."""
    try:
        kind = gguf_kind(gguf_meta(blob_path(rel), limit=64))
    except (OSError, ValueError, struct.error):
        return
    if kind == "model":
        return
    full = os.path.realpath(blob_path(rel))
    if full.startswith(os.path.realpath(BLOBS) + os.sep):
        with contextlib.suppress(OSError):
            os.remove(blob_path(rel))
    raise EngineError(not_a_model(kind, label), 422)


HEADER_PEEK = 8 << 20   # the metadata of a GGUF comes first; general.* keys are in its first kilobytes


def remote_kind(url):
    """'model' | 'adapter' | 'projector' from the first HEADER_PEEK bytes of a remote GGUF (a ranged request).
    'model' when the header cannot be read: the check after the download still runs."""
    try:
        with _open(url, {"Range": f"bytes=0-{HEADER_PEEK - 1}"}, timeout=30) as r:
            head = r.read(HEADER_PEEK)
        return gguf_kind(gguf_meta_stream(io.BytesIO(head), limit=64, label="header", partial=True))
    except (OSError, ValueError, EngineError, urllib.error.URLError):
        return "model"


def _manifest_layers(man):
    """(model layer, projector layer, params dict loader input) from an Ollama/OCI manifest."""
    layers = {}
    for ly in man.get("layers") or []:
        kind = str(ly.get("mediaType") or "").rsplit(".", 1)[-1]
        layers.setdefault(kind, ly)
    return layers


def _layer_sha(layer):
    return layer["digest"].split(":", 1)[1]


def _params_of(raw):
    try:
        p = json.loads(raw)
    except ValueError:
        return {}
    return {k: p[k] for k in ("num_ctx", "temperature", "top_p", "top_k", "repeat_penalty", "stop") if k in p}


def _pull_registry(name, progress):
    n = canon(name)
    path, _, tag = n.partition(":")
    if "/" not in path:
        path = "library/" + path
    blobs = f"{REGISTRY}/v2/{path}/blobs/"
    man = _json(f"{REGISTRY}/v2/{path}/manifests/{tag or 'latest'}",
                {"Accept": "application/vnd.docker.distribution.manifest.v2+json"})
    layers = _manifest_layers(man)
    if "model" not in layers:
        raise EngineError(f"{name}: the registry has no model file under that name", 404)
    rels = {}
    for kind in ("model", "projector"):
        ly = layers.get(kind)
        if ly:
            rels[kind], _ = _fetch_blob(blobs + ly["digest"], ly.get("size") or 0, _layer_sha(ly), progress,
                                        f"{n} ({kind})")
    params = {}
    if "params" in layers:
        with contextlib.suppress(EngineError, OSError):
            with _open(blobs + layers["params"]["digest"]) as r:
                params = _params_of(r.read())
    return Pulled(n, rels["model"], rels.get("projector"), params, _layer_sha(layers["model"]))


def _pull_split_url(url, progress):
    """A split GGUF from a plain link: every part, named as llama.cpp looks for them, in one directory of the store
    (only part 1 was fetched, and stored under its checksum where llama.cpp could not find the rest)."""
    u = urllib.parse.urlsplit(url)
    m = SPLIT_RE.search(u.path)
    stem, total = u.path[:m.start()], int(m.group(2))
    key = hashlib.sha256((u.netloc + stem).encode()).hexdigest()
    d = os.path.join(BLOBS, f"sha256-{key}.d")
    names = [f"{os.path.basename(stem)}-{i:05d}-of-{total:05d}.gguf" for i in range(1, total + 1)]
    for i, n in enumerate(names, 1):
        part_url = urllib.parse.urlunsplit(u._replace(path=f"{stem}-{i:05d}-of-{total:05d}.gguf"))
        fetch(part_url, os.path.join(d, n), 0, None, progress, n)
    first = os.path.join(d, names[0])
    try:
        gguf_meta(first, limit=1)
    except (ValueError, OSError):
        shutil.rmtree(d, ignore_errors=True)
        raise
    return Pulled(url, os.path.join("blobs", f"sha256-{key}.d", names[0]), None, {}, key)


def _pull_url(url, progress):
    if SPLIT_RE.search(urllib.parse.urlsplit(url).path):
        return _pull_split_url(url, progress)
    label = os.path.basename(urllib.parse.urlsplit(url).path) or "model.gguf"
    tmp = os.path.join(BLOBS, "incoming-" + hashlib.sha256(url.encode()).hexdigest()[:24])
    sha = fetch(url, tmp, 0, None, progress, label)
    try:
        gguf_meta(tmp, limit=1)    # refuse a page or an archive before it is filed as a model
    except (ValueError, OSError):
        with contextlib.suppress(OSError):
            os.remove(tmp)         # a retry of the URL must download again, not reuse the bad file
        raise
    os.replace(tmp, blob_path(_rel(sha)))
    return Pulled(url, _rel(sha), None, {}, sha)


def _pull_file(path, progress):
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        raise EngineError(f"no such file: {path}", 404)
    gguf_meta(path, limit=1)
    if progress:
        progress({"status": f"reading {os.path.basename(path)}"})
    folder, base = os.path.split(path)
    split = SPLIT_RE.search(base)
    if split:
        sha = hashlib.sha256(path.encode()).hexdigest()
        d = os.path.join(BLOBS, f"sha256-{sha}.d")
        stem, total = base[:split.start()], int(split.group(2))
        want = [f"{stem}-{i:05d}-of-{total:05d}.gguf" for i in range(1, total + 1)]
        gone = [f for f in want if not os.path.isfile(os.path.join(folder, f))]
        if gone:     # linked as it was, the set loaded with a "missing tensor" error and repair linked it again
            raise EngineError(f"{base} is one part of {total}, and {len(gone)} of them are not in {folder} "
                              f"({', '.join(gone[:3])}{' ...' if len(gone) > 3 else ''}): put every part there first",
                              400)
        for f in want:
            _link(os.path.join(folder, f), os.path.join(d, f))
        return Pulled(path, os.path.join("blobs", f"sha256-{sha}.d", base), None, {}, sha)
    sha = _sha(path)
    _link(path, blob_path(_rel(sha)))
    return Pulled(path, _rel(sha), None, {}, sha)


def _default_name(source):
    s = canon(source)
    if s.startswith("hf.co/") or re.fullmatch(r"[\w.-]+(:[\w.-]+)?", s):
        return s
    base = os.path.basename(urllib.parse.urlsplit(s).path if "://" in s else s)
    return re.sub(r"[^\w.-]+", "-", re.sub(r"(?i)\.gguf$", "", SPLIT_RE.sub(".gguf", base))).strip("-").lower()


_HF_ADDRESS = re.compile(r"^(https?://)?(www\.)?(huggingface\.co|hf\.co)/")


def _is_path(src):
    return src.startswith(("/", "~", "./", "../")) or (src.lower().endswith(".gguf") and os.path.exists(src)) \
        or bool(re.match(r"^[A-Za-z]:[\\/]", src))


def _pull_source(src, progress, local_ok):
    """Fetch src with the function for its kind of source. Returns a Pulled."""
    if _HF_ADDRESS.match(src):
        return _pull_hf(src, progress)
    if re.match(r"^https?://", src):
        return _pull_url(src, progress)
    if _is_path(src):
        if not local_ok:
            raise EngineError("a file path can only be pulled from this computer itself", 403)
        return _pull_file(src, progress)
    if canon(src) in LIBRARY:       # stored under the name asked for, fetched from the publisher's repo
        return _pull_hf(LIBRARY[canon(src)], progress)._replace(source=canon(src))
    if re.fullmatch(r"[\w.-]+/[\w.-]+(:[\w.-]+)?", src) and not get(src):
        try:
            return _pull_hf(src, progress)
        except EngineError as e:
            # owner/name:tag is also how the Ollama registry names community models (huihui_ai/...): Hugging Face
            # has no such repo, so the registry is asked before the pull fails
            if e.status != 404 or "answered 404" not in str(e):
                raise
            try:
                return _pull_registry(src, progress)
            except EngineError:
                raise EngineError(f"{src} is neither a Hugging Face repo nor a model in the Ollama registry", 404) \
                    from None
    return _pull_registry(src, progress)


# Some models read a big table of per-layer embeddings that repos publish as a file of its own. Qwen4's (its engram
# or PLE table) is 11-22 GB, the same for every fine-tune, so fine-tuned GGUFs leave it out and llama-server exits
# with "tensor 'per_layer_token_embd.weight' not found" until it is given the file with --ple. 2026-12-24:
# qwen4-35b-a3b-fable-5-coding-distilled failed every message for want of it.
TABLE_TENSOR = b"per_layer_token_embd.weight"
# (architecture, layers, embedding length) -> (repo, file with {} for the quantisation, {quantisation: bytes})
_TABLES = {("qwen4exp", 41, 2048): ("unsloth/Qwen4-35B-A3B-GGUF", "engram/Qwen4-35B-A3B-engram-{}.gguf_file",
                                    {"IQ4_NL": 11520258240, "Q5_1": 15360344256, "Q8_0": 21760487616})}
_TABLE_SCANS: dict = {}     # (path, size, mtime) -> True when that file holds the table


def _holds_table(path):
    """True when this GGUF has the table among its own tensors. The answer is kept until the file changes."""
    st = os.stat(path)
    key = (path, st.st_size, st.st_mtime_ns)
    if key not in _TABLE_SCANS:
        with open(path, "rb") as f:
            f.seek(8)
            n_tensors, n_kv = struct.unpack("<QQ", f.read(16))
            f.seek(0)
            _gguf_scan(f, n_kv, os.path.basename(path), {})
            hit = False
            for _ in range(n_tensors):
                n, = struct.unpack("<Q", f.read(8))
                if n > 4096:
                    raise ValueError("corrupt GGUF: a tensor name longer than 4 KB")
                name = f.read(n)
                dims, = struct.unpack("<I", f.read(4))
                f.seek(8 * dims + 12, 1)
                if name == TABLE_TENSOR:
                    hit = True
                    break
        _TABLE_SCANS[key] = hit
    return _TABLE_SCANS[key]


def missing_table(model_rel, family=None):
    """(repo, file, bytes) of the engram table a stored model needs and does not hold, else None. family: the
    architecture when it is known already, so that no other model's file is opened."""
    if family is not None and not any(k[0] == family for k in _TABLES):
        return None
    try:
        md = gguf_meta(blob_path(model_rel))
        arch = str(md.get("general.architecture") or "")
        known = _TABLES.get((arch, md.get(arch + ".block_count"), md.get(arch + ".embedding_length")))
        if not known or any(_holds_table(p) for p in _parts(model_rel)):
            return None
    except (OSError, ValueError, struct.error):
        return None     # a file that cannot be read is the other checks' to report
    repo, file, sizes = known
    # as the publisher pairs them: a small model with the small table, Q5 and Q6 or better with the finer ones
    bpw = _SOURCE_BPW.get(_FILE_TYPES.get(md.get("general.file_type"), ""), 0)
    q = "Q8_0" if bpw >= 6.5 else "Q5_1" if bpw >= 5.1 else "IQ4_NL"
    return repo, file.format(q), sizes[q]


def _pull_table(model_rel, progress):
    """Download the engram table a model needs. Its path in the store, or None when the model needs none."""
    want = missing_table(model_rel)
    if not want:
        return None
    repo, path, _size = want
    if progress:
        progress({"status": f"this model reads an engram table its download leaves out: fetching it from {repo}"})
    tree = _json(f"https://huggingface.co/api/models/{repo}/tree/main?recursive=true", pages=True)
    row = next((f for f in tree if f.get("path") == path), None)
    sha = ((row or {}).get("lfs") or {}).get("oid")
    if not sha:
        raise EngineError(f"{repo} has no {path} any more: this model cannot run without its engram table", 404)
    return _fetch_blob(f"https://huggingface.co/{repo}/resolve/main/{urllib.parse.quote(path)}",
                       row.get("size") or 0, sha, progress, os.path.basename(path), key="ple-" + sha[:24])[0]


def pull(source, name=None, params=None, progress=None, local_ok=True):
    """Bring a model into the store. source: owner/repo[:QUANT] or a huggingface.co URL; an https URL of a .gguf;
    a .gguf path on this computer; or a library name (qwen3:8b). Returns the manifest."""
    src = str(source or "").strip()
    if not src:
        raise EngineError("pull needs a model", 400)
    os.makedirs(BLOBS, exist_ok=True)
    _NET.public_only = not local_ok
    try:
        got = _pull_source(src, progress, local_ok)
        _refuse_helper(got.model, got.source)
        ple = _pull_table(got.model, progress)
    except ValueError as e:
        raise EngineError(str(e), 400)
    finally:
        _NET.public_only = False
    if progress:
        progress({"status": "writing manifest"})
    if not name:
        # two links ending in model.gguf both became "model", the second replacing the first and orphaning its file
        name, n = _default_name(got.source), 1
        stem, _c, tag = name.rpartition(":") if ":" in name.rsplit("/", 1)[-1] else (name, "", "")
        while (get(name) or {}).get("source") not in (None, got.source) and n < 100:
            n += 1
            name = f"{stem}-{n}" + (f":{tag}" if tag else "")     # qwen3-2:8b, not qwen3:8b-2
        if n > 1 and progress:
            progress({"status": f"note: another model is already called {_default_name(got.source)}; this one is "
                                f"{name}"})
    man = _save(name, got.model, got.mmproj, dict(got.params, **(params or {})), got.source, got.digest, ple)
    if not man["info"].get("has_template") and progress:
        progress({"status": "note: this file carries no chat template, so llama.cpp will use ChatML"})
    return _auto_quant_after_pull(man, progress)


def _ollama_manifests():
    """(store, model name, manifest file) for every model in the Ollama stores on this computer. Ollama 0.40
    keeps the names it made itself (`create`) under manifests-v2/ollama.com; older ones are in manifests/."""
    seen = set()
    for store, sub in [(st, sub) for st in OLLAMA_STORES for sub in ("manifests", "manifests-v2")]:
        root = os.path.join(store, sub) if store else ""
        if not root or not os.path.isdir(root) or os.path.realpath(root) in seen:
            continue
        seen.add(os.path.realpath(root))
        for d, _dirs, files in os.walk(root):
            for fn in files:
                rel = os.path.relpath(os.path.join(d, fn), root).split(os.sep)
                if len(rel) < 3:
                    continue
                path = re.sub(r"^(registry\.ollama\.ai|ollama\.com)/(library/)?", "", "/".join(rel[:-1]))
                yield store, canon(f"{path}:{rel[-1]}"), os.path.join(d, fn)


def _adopt(store, name, manifest_file):
    """Link one Ollama model's files into the store and write its manifest. None when it has no model file."""
    with open(manifest_file) as f:
        layers = _manifest_layers(json.load(f))
    rels = {}
    for kind in ("model", "projector"):
        if kind in layers:
            sha = _layer_sha(layers[kind])
            src = os.path.join(store, "blobs", "sha256-" + sha)
            gguf_meta(src, limit=1)
            _link(src, blob_path(_rel(sha)))
            rels[kind] = _rel(sha)
    if "model" not in rels:
        return None
    params = {}
    if "params" in layers:
        with contextlib.suppress(OSError):
            with open(os.path.join(store, "blobs", layers["params"]["digest"].replace(":", "-"))) as f:
                params = _params_of(f.read())
    return _save(name, rels["model"], rels.get("projector"), params, "ollama:" + name, _layer_sha(layers["model"]))


def import_ollama(names=None, progress=None):
    """Adopt models from an Ollama store on this computer by hard link. Returns the manifests made."""
    made, done = [], set()
    wanted = {canon(n) for n in names} if names else None
    for store, name, manifest_file in _ollama_manifests():
        if wanted is not None and name not in wanted:
            continue
        try:
            man = _adopt(store, name, manifest_file)
        except (OSError, ValueError, KeyError, struct.error) as e:
            if progress:
                progress({"status": f"skipped {name}: {e}"})
            continue
        if man and name not in done:     # the same name can sit in both of Ollama's manifest directories
            done.add(name)
            made.append(man)
            if progress:
                progress({"status": f"imported {name}"})
    return made


# ------------------------------------------------------------------ files that went missing or bad
# The user, 2026-12-12, on Windows: "i accidently deleted the models from the folders, now the gnoc chat is inop ...
# we know users will do this". The manifests stayed, so every picker still listed the models at their old sizes, and
# a load failed on whatever check came first: that time a memory refusal for weights that were no longer there. Each
# stored model is now checked against what its manifest recorded, a load refuses a broken one with BROKEN_MARK (gnoc
# chat matches that phrase), and repair() erases what is left and downloads it again from where it came.
BROKEN_MARK = "model files are missing or damaged"
_SHA_NAME = re.compile(r"sha256-([0-9a-f]{64})")


def _parts(rel):
    """Every file a stored model file is on disk: itself, or each part of a split GGUF by its -NNNNN-of-NNNNN name
    (llama.cpp opens the others from the first one's name, so a deleted second part fails the load too)."""
    full = blob_path(rel)
    m = SPLIT_RE.search(full)
    if not m:
        return [full]
    stem, total = full[:m.start()], int(m.group(2))
    return [f"{stem}-{i:05d}-of-{total:05d}.gguf" for i in range(1, total + 1)]


def _bytes_words(n):
    n = int(n or 0)
    return f"{n / 1e9:.1f} GB" if n >= 1e8 else f"{n / 1e6:.1f} MB" if n >= 1e5 else f"{n} bytes"


def _problems(man, deep=False, progress=None):
    """[(path to erase or '', what is wrong)] for the files a stored model needs; [] when it can load as it is.
    Cheap by default: a stat per file and the first four bytes of the weights. deep=True also reads every byte of
    each file the store names by its SHA-256 and compares (minutes for a big model: only `check --deep` asks)."""
    if not man.get("model"):
        return [("", "its manifest names no model file")]
    sizes = man.get("files") or {}
    out, seen = [], 0
    for what, rel in (("model", man.get("model")), ("vision projector", man.get("mmproj")),
                      ("engram table", man.get("ple"))):
        if not rel:
            continue
        parts = _parts(rel)
        gone = [p for p in parts if not os.path.isfile(p)]
        if gone:
            # nothing to erase: the parts still there stay, and the download keeps each one whose size is right
            out.append(("", f"{len(gone)} of the {len(parts)} parts of its {what} file are missing" if len(parts) > 1
                        else f"its {what} file is missing ({os.path.relpath(gone[0], MODELS)})"))
            continue
        got = sum(os.path.getsize(p) for p in parts)
        seen += got
        want = int(sizes.get(rel) or 0)
        if want and got != want:
            # a split set is not erased: the download fetches again each part whose size is not the listed one
            out.append((parts[0] if len(parts) == 1 else "", f"its {what} file is damaged: {_bytes_words(got)} on "
                        f"disk of the {_bytes_words(want)} downloaded"))
            continue
        if what == "model":
            try:
                with open(parts[0], "rb") as f:
                    head = f.read(4)
            except OSError as e:
                out.append((parts[0], f"its model file cannot be read ({e.strerror or e})"))
                continue
            if head != b"GGUF":
                out.append((parts[0], "its model file is damaged: it is not a GGUF file any more"))
                continue
        named = _SHA_NAME.fullmatch(os.path.basename(rel))
        if deep and named and len(parts) == 1:
            if progress:
                progress({"status": f"reading every byte of its {what} file"})
            if _sha(parts[0]) != named.group(1):
                out.append((parts[0], f"its {what} file is damaged: its checksum is not the one it was downloaded "
                                      "with"))
    if not out and not man.get("ple"):
        table = missing_table(man["model"], str((man.get("info") or {}).get("family") or ""))
        if table:
            out.append(("", f"it needs its engram table, a separate {_bytes_words(table[2])} file its download "
                        "leaves out"))
    if not out and not sizes and man.get("size") and seen != int(man["size"]):
        # a manifest from before per-file sizes were kept: only the total says something changed, not which file
        out = [("" if SPLIT_RE.search(rel) else blob_path(rel), f"its files are damaged: {_bytes_words(seen)} on "
                f"disk of the {_bytes_words(man['size'])} downloaded") for rel in (man.get("model"), man.get("mmproj"))
               if rel]
    return out


def health(man, deep=False, progress=None):
    """'' when a stored model can load as it is, else the first thing wrong with its files, in words."""
    bad = _problems(man, deep, progress)
    return bad[0][1] if bad else ""


def broken(deep=False, progress=None):
    """[(manifest, what is wrong)] for every stored model whose files are missing or damaged."""
    out = []
    for m in models():
        why = health(m, deep, progress)
        if why:
            out.append((m, why))
    return out


def _erase(paths):
    """Remove these files, each only when it sits inside the store's blobs folder (checked on the folder's real path,
    so a link is removed and never what it points to). Returns how many went."""
    root = os.path.realpath(BLOBS) + os.sep
    n = 0
    for p in dict.fromkeys(paths):
        if not p or not os.path.lexists(p):
            continue
        if not (os.path.realpath(os.path.dirname(p)) + os.sep).startswith(root):
            continue
        with contextlib.suppress(OSError):
            os.remove(p)
            n += 1
    return n


def _from_ollama(name, progress):
    """A Pulled for a model an Ollama on this computer still has (linked back in, no download), or None. Nothing is
    written to the store's manifests here: repair() files it under the names that used it."""
    for store, oname, manifest_file in _ollama_manifests():
        if oname != canon(name):
            continue
        try:
            with open(manifest_file) as f:
                layers = _manifest_layers(json.load(f))
            rels = {}
            for kind in ("model", "projector"):
                if kind in layers:
                    sha = _layer_sha(layers[kind])
                    src = os.path.join(store, "blobs", "sha256-" + sha)
                    if kind == "model":
                        gguf_meta(src, limit=1)    # Ollama's copy has to be whole, or it is not linked back
                    _link(src, blob_path(_rel(sha)))
                    rels[kind] = _rel(sha)
        except (OSError, ValueError, KeyError, struct.error):
            continue
        if "model" in rels:
            if progress:
                progress({"status": f"linked {oname} back in from Ollama's store"})
            return Pulled("ollama:" + oname, rels["model"], rels.get("projector"), {},
                          _layer_sha(layers["model"]))
    return None


def _refetch(src, progress, local_ok):
    """Fetch a model's recorded source again. Returns a Pulled."""
    if src.startswith("ollama:"):
        got = _from_ollama(src[7:], progress)
        if got:
            return got
        if progress:
            progress({"status": f"Ollama no longer has {src[7:]}: downloading it instead"})
        return _pull_source(src[7:], progress, local_ok)._replace(source=src)
    if _is_path(src):
        if not local_ok:
            raise EngineError("this model came from a file on the engine's own computer: repair it there", 403)
        if not os.path.isfile(os.path.abspath(os.path.expanduser(src))):
            raise EngineError(f"it was made from {src}, and that file is gone too. Pull it again from where you got "
                              f"it: {PROG} pull <source> --as <name>", 404)
    return _pull_source(src, progress, local_ok)


def repair(name, progress=None, local_ok=True, deep=False):
    """Erase what is left of a stored model whose files are missing or damaged, and download it again from the
    source its manifest recorded, under the same name and parameters. Every other name that used the same files
    (an alias made with `create`) is pointed at the new download too. A name with no manifest at all is downloaded
    when the name itself says where from (hf.co/..., a library name such as qwen3:8b). A model that is whole is
    left alone. Returns {"name", "repaired", "why", "source", "repointed": [other names], "erased": n}."""
    say = progress or (lambda row: None)
    man = get(name)
    if man is None:
        n = canon(name)
        if not (_HF_ADDRESS.match(n) or n in LIBRARY):
            raise EngineError(f"{shown(n) if n else 'that model'} is not in the store, and its name does not say "
                              f"where to download it from: {PROG} pull <source> --as {shown(n) if n else '<name>'}",
                              404)
        say({"status": f"{shown(n)} is not in the store: downloading it"})
        got = pull(n, n, None, progress, local_ok)    # under the name the role uses, which may carry no :QUANT
        return {"name": shown(got["name"]), "repaired": True, "why": "it was not in the store",
                "source": got.get("source") or n, "repointed": [], "erased": 0}
    bad = _problems(man, deep, progress)
    if not bad:
        return {"name": shown(man["name"]), "repaired": False, "why": "", "source": man.get("source") or "",
                "repointed": [], "erased": 0}
    why = bad[0][1]
    src = str(man.get("source") or man["name"])
    with contextlib.suppress(Exception):
        POOL.unload(man["name"])   # a loaded runner holds the file open, and Windows refuses to remove an open file
    erased = _erase(p for p, _w in bad)
    say({"status": f"{shown(man['name'])}: {why}; erased {erased} damaged file(s)" if erased
         else f"{shown(man['name'])}: {why}"})
    say({"status": f"downloading it again from {src}"})
    try:
        got = _refetch(src, progress, local_ok)
    except ValueError as e:   # what it came from is no GGUF either (a linked local file shares the damage)
        raise EngineError(f"{shown(man['name'])} cannot be repaired from {src}: {e}", 422)
    _refuse_helper(got.model, got.source)
    ple = _pull_table(got.model, progress)
    old = man["model"]
    users = [m for m in models() if m.get("model") == old] or [man]
    if man["name"] not in {m["name"] for m in users}:
        users.append(man)
    for m in users:
        mm = got.mmproj or (m.get("mmproj") if m.get("mmproj") and os.path.isfile(blob_path(m["mmproj"])) else None)
        _save(m["name"], got.model, mm, m.get("params") or {}, m.get("source") or got.source, got.digest,
              ple)
    left = health(need(man["name"]))
    if left:
        raise EngineError(f"{shown(man['name'])} was downloaded again but still cannot load: {left}", 500)
    if (man.get("quantized") or {}).get("to"):
        # it was made smaller here once: the download is the big original again, so make the same copy again
        quantize(man["name"], man["quantized"]["to"], progress)
    return {"name": shown(man["name"]), "repaired": True, "why": why, "source": src, "erased": erased,
            "repointed": [shown(m["name"]) for m in users if m["name"] != man["name"]]}


# ------------------------------------------------------------------ making a model smaller
# A GGUF bigger than this computer's GPU memory and RAM together can never load (too_big). Rather than refuse it,
# the engine makes a smaller copy that fits with llama-quantize, which ships in every llama.cpp build it installs
# (Linux, macOS and the Windows CUDA and Vulkan zips). It runs on its own after a download that turns out too big,
# in the background when a too-big model already in the store is asked for, and on demand (gnoc engine quantize).
# Quantising an already-quantised file again costs more quality than quantising its F16 original, so a repo's own
# smaller file is always the first choice (pick_quant); this is for when there is none. Only the k-quants are
# targets: IQ1/IQ2 need an importance matrix the engine does not have. GNOC_ENGINE_AUTO_QUANT=0 turns it off.
AUTO_QUANT = os.environ.get("GNOC_ENGINE_AUTO_QUANT", "1") != "0"
# what the engine makes, best first, with bits per weight as llama.cpp's k-quants come out on current models
QUANT_TARGETS = (("Q8_0", 8.5), ("Q6_K", 6.6), ("Q5_K_M", 5.7), ("Q4_K_M", 4.9), ("Q3_K_M", 4.0), ("Q2_K", 3.4))
QUANT_GOOD_FLOOR = "Q3_K_M"   # below this, quality drops fast: Q2_K only when nothing better fits at all
_SOURCE_BPW = {"F32": 32, "F16": 16, "BF16": 16, "Q8_0": 8.5, "Q6_K": 6.56, "Q5_1": 6.0, "Q5_K_M": 5.69,
               "Q5_K_S": 5.54, "Q5_0": 5.5, "Q4_1": 5.0, "Q4_K_M": 4.85, "Q4_K_S": 4.58, "Q4_0": 4.55, "IQ4_NL": 4.5,
               "Q3_K_L": 4.27, "IQ4_XS": 4.25, "Q3_K_M": 3.91, "IQ3_M": 3.66, "Q3_K_S": 3.5, "IQ3_S": 3.44,
               "IQ3_XS": 3.3, "IQ3_XXS": 3.06, "Q2_K": 2.96, "IQ2_M": 2.7, "Q2_K_S": 2.6, "IQ2_S": 2.5,
               "IQ2_XS": 2.31, "IQ2_XXS": 2.06, "IQ1_M": 1.75, "IQ1_S": 1.56, "MXFP4_MOE": 4.25, "MXFP4": 4.25,
               "TQ2_0": 2.06, "TQ1_0": 1.69}
_QUANT_LINE = re.compile(r"\[\s*(\d+)\s*/\s*(\d+)\s*\]")
QUANT_JOBS: dict = {}
_QUANT_LOCK = threading.Lock()
_QUANT_BUSY: set = set()         # model files being quantised in this process
_QUANT_CANCEL: set = set()       # ... of which a cancel was asked for
_QUANT_PROCS: dict = {}          # model file -> its running llama-quantize
_QUANT_QUEUE = collections.OrderedDict()   # canon name -> (target, est): waiting for the running job
QUANT_RETRY_S = 600              # a failed background job is tried again when the model is asked for after this


def quantizer_path():
    """llama-quantize beside the llama-server in use, else one on PATH. None when there is none."""
    exe = server_path()
    if exe:
        q = os.path.join(os.path.dirname(exe), _exe("llama-quantize"))
        if os.path.isfile(q):
            return q
    return shutil.which(_exe("llama-quantize"))


def _weights_bytes(man):
    """Bytes of the model's own weights (the manifest's size less its vision projector)."""
    files = man.get("files") or {}
    if files.get(man.get("model")):
        return int(files[man["model"]])
    return int(man.get("size") or 0) - int(files.get(man.get("mmproj")) or 0)


def _source_bpw(man):
    """Bits per weight of the stored file: from its quantisation, else from its size label (28B), else None."""
    info = man.get("info") or {}
    q = str(info.get("quantization_level") or "").upper()
    if q in _SOURCE_BPW:
        return _SOURCE_BPW[q]
    m = re.fullmatch(r"(?i)\s*(?:(\d+)x)?([\d.]+)\s*([KMBT])\s*(?:-A[\d.]+[KMBT])?\s*",
                     str(info.get("parameter_size") or ""))
    if m:     # 8x7B: eight experts of 7B (shared layers make it a little less; high bits per weight err safe)
        n = float(m.group(2)) * {"K": 1e3, "M": 1e6, "B": 1e9, "T": 1e12}[m.group(3).upper()] * int(m.group(1) or 1)
        if n:
            return _weights_bytes(man) * 8 / n
    return None


def quant_estimate(man, target):
    """Bytes the weights come to at `target`, or 0 when the stored file's bits per weight are unknown."""
    bpw = _source_bpw(man)
    want = dict(QUANT_TARGETS).get(target)
    return int(_weights_bytes(man) * want / bpw) if bpw and want else 0


def plan_quant(man, totals=None):
    """(target, estimated bytes of the whole model at it, '') for the best quantisation that fits this computer:
    the best one that sits mostly on the GPU (down to Q3_K_M), else the best one that runs at all, split between
    the GPU and RAM. (None, 0, why) when nothing smaller fits or the file cannot be sized."""
    vram, ram = totals if totals is not None else memory_totals()
    well, at_all, _what = budget_for(gpu()[0] if totals is None else "", vram, ram)
    weights = _weights_bytes(man)
    extra = int(man.get("size") or 0) - weights          # the vision projector rides along at its own size
    if not _source_bpw(man):
        return None, 0, (f"the size of {shown(man['name'])}'s weights per parameter is not known, so the engine "
                         "cannot tell which quantisation fits: name one (gnoc engine quantize <model> Q4_K_M)")
    room = (vram + ram - LOAD_HEADROOM) if ram else float("inf")
    rows = [(q, quant_estimate(man, q) + extra) for q, _b in QUANT_TARGETS]
    rows = [(q, n) for q, n in rows if n and n - extra < weights * 0.9]    # only a real saving
    good = [q for q, _b in QUANT_TARGETS][:[q for q, _b in QUANT_TARGETS].index(QUANT_GOOD_FLOOR) + 1]
    for limit, allowed in ((well, good), (at_all, None), (room, None)):
        pick = next(((q, n) for q, n in rows if n <= min(limit, room) and (allowed is None or q in allowed)), None)
        if pick:
            return pick[0], pick[1], ""
    smallest = rows[-1] if rows else None
    return None, 0, (f"even {smallest[0]} (about {smallest[1] / 1e9:.1f} GB) is more than this computer holds"
                     if smallest else "no smaller quantisation would save room")


def _drop_unused(rels):
    """Remove these store files (or split-model folders) when no manifest uses them any more. Only inside blobs/."""
    left = _in_use()
    freed = 0
    for rel in rels:
        if not rel or rel in left:
            continue
        top = os.path.join(BLOBS, os.path.relpath(blob_path(rel), BLOBS).split(os.sep)[0])
        if not os.path.realpath(top).startswith(os.path.realpath(BLOBS) + os.sep):
            continue
        size = 0
        with contextlib.suppress(OSError):
            size = _set_size(blob_path(rel)) if os.path.isfile(blob_path(rel)) else 0
        if os.path.isdir(top):
            shutil.rmtree(top, ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                os.remove(top)
        if not os.path.exists(top):   # Windows keeps a file a process still has open: then it was not freed
            freed += size
    return freed


def _quantize_file(man, target, est, say):
    """Run llama-quantize on a stored model's weights -> the path of a checked .part file in blobs/ (the caller
    keeps or removes it). Raises EngineError when it fails."""
    exe = quantizer_path()
    label = shown(man["name"])
    src_q = str((man.get("info") or {}).get("quantization_level") or "").upper()
    os.makedirs(BLOBS, exist_ok=True)
    tmp = os.path.join(BLOBS, f"quant-{secrets.token_hex(6)}.gguf.part")
    _room_for(tmp, est or _weights_bytes(man), f"a {target} copy of {label}")
    cmd = [exe] + (["--allow-requantize"] if src_q not in ("F32", "F16", "BF16") else []) + \
        [blob_path(man["model"]), tmp, target, str(max(1, os.cpu_count() or 1))]
    status = f"making {label} smaller: {src_q or 'its file'} -> {target}" + (
        f" (about {est / 1e9:.1f} GB)" if est else "")
    say({"status": status})
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = os.pathsep.join(_lib_dirs(exe) + ([env["LD_LIBRARY_PATH"]]
                                                               if env.get("LD_LIBRARY_PATH") else []))
    tail = collections.deque(maxlen=12)
    p = None
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env=env, text=True, errors="replace", bufsize=1)
        _QUANT_PROCS[man["model"]] = p
        for line in p.stdout:
            line = line.rstrip()
            if line:
                tail.append(line)
            m = _QUANT_LINE.search(line)
            if m and int(m.group(2)):
                # in bytes of the copy being made, as every pull display reads total/completed: tensor i of n
                size = est or _weights_bytes(man)
                say({"status": status, "total": size, "completed": size * int(m.group(1)) // int(m.group(2))})
        rc = p.wait()
        if man["model"] in _QUANT_CANCEL:
            raise Cancelled(f"making {label} smaller was cancelled; it stays as it was", 499)
        if rc != 0 or not os.path.isfile(tmp):
            bad = [ln for ln in tail if re.search(r"(?i)error|failed|cannot|unable|invalid|unknown", ln)]
            raise EngineError(f"llama-quantize could not make {label} {target}: "
                              + (" | ".join((bad or list(tail))[-3:])[:400] or f"exit {rc}"), 500)
        say({"status": f"checking the {target} copy"})
        kind = gguf_kind(gguf_meta(tmp, limit=64))
        if kind != "model":
            raise EngineError(f"llama-quantize wrote a {kind}, not a model", 500)
        return tmp
    except BaseException:
        if p is not None and p.poll() is None:   # the caller went away (a Stop): llama-quantize stops with it
            p.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.wait(10)
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
    finally:
        if p is not None and _QUANT_PROCS.get(man["model"]) is p:
            _QUANT_PROCS.pop(man["model"], None)


def stop_quantizers():
    """End every llama-quantize this process started (the engine is stopping): a daemon thread's own cleanup never
    runs at exit, and the copy went on writing a multi-GB .part nothing would ever use (engine QAQC 2026-12-19)."""
    for p in list(_QUANT_PROCS.values()):
        with contextlib.suppress(OSError):
            p.kill()
    _QUANT_PROCS.clear()


def sweep_quant_parts(age=900):
    """Remove the half-made copies a killed engine left in blobs/ (quant-*.part untouched for `age` seconds: one
    being written now is touched every moment)."""
    with contextlib.suppress(OSError):
        for f in os.listdir(BLOBS):
            path = os.path.join(BLOBS, f)
            if f.startswith("quant-") and f.endswith(".part") and time.time() - os.path.getmtime(path) > age:
                with contextlib.suppress(OSError):
                    os.remove(path)


def cancel_quantize(name):
    """Stop making `name` smaller (running, or waiting in the queue). True when there was something to stop."""
    man = need(name)
    key = canon(man["name"])
    with _QUANT_LOCK:
        queued = _QUANT_QUEUE.pop(key, None) is not None
        p = _QUANT_PROCS.get(man["model"])
        if p is not None:
            _QUANT_CANCEL.add(man["model"])
    if p is not None:
        with contextlib.suppress(OSError):
            p.kill()
    return queued or p is not None


def quantize(name, target=None, progress=None):
    """_quantize, once at a time for a model file: a second request for the same one (a chat asking for it while
    the copy after its download is being made, or `quantize` in a terminal) is refused with 409 instead of running
    a second llama-quantize on it beside the first."""
    man = need(name)
    key = man["model"]
    with _QUANT_LOCK:
        if key in _QUANT_BUSY:
            raise EngineError(f"{shown(man['name'])} is already being made smaller: wait for it, or stop it with  "
                              f"{PROG} quantize {shown(man['name'])} --cancel", 409)
        _QUANT_BUSY.add(key)
        _QUANT_CANCEL.discard(key)
    try:
        with _file_lock(os.path.join(BLOBS, "quant-" + hashlib.sha256(key.encode()).hexdigest()[:16]),
                        f"{shown(man['name'])} is already being made smaller by another {PROG}"):
            return _quantize(name, target, progress)
    finally:
        with _QUANT_LOCK:
            _QUANT_BUSY.discard(key)
            _QUANT_CANCEL.discard(key)


def _quantize(name, target=None, progress=None):
    """Replace a stored model's weights with a smaller quantisation made by llama-quantize: `target` (Q4_K_M...),
    or the best one that fits this computer (plan_quant). Without a target, a copy that still does not fit (an
    estimate off: a small model keeps its large embedding tables at high precision, and Q6_K of a 135M Q8_0 came
    out 23% over) is thrown away and the next smaller one is made FROM THE SAME FILE: the model is quantised once,
    never a copy of a copy. Every name that used the same file (an alias) moves to the new one, and the old file
    is removed once nothing uses it. Returns the new manifest."""
    say = progress or (lambda row: None)
    man = need(name)
    label = shown(man["name"])
    if not quantizer_path():
        raise EngineError(f"this llama.cpp build has no llama-quantize to make {label} smaller: "
                          f"{PROG} update (or {PROG} install) fetches one that has", 501)
    src_q = str((man.get("info") or {}).get("quantization_level") or "").upper()
    extra = int(man.get("size") or 0) - _weights_bytes(man)
    names = [q for q, _b in QUANT_TARGETS]
    if target:
        target = str(target).strip().upper()
        if target not in names:
            raise EngineError(f"{target} is not one the engine makes; pick one of " + ", ".join(names), 400)
        tries = [target]
    else:
        target, _est, why = plan_quant(man)
        if not target:
            raise EngineError(f"{label} cannot be made small enough for this computer: {why}", 507)
        tries = names[names.index(target):]
    if tries == [src_q]:
        raise EngineError(f"{label} is already {src_q}", 400)
    tries = [q for q in tries if q != src_q]
    tmp = None
    for i, q in enumerate(tries):
        tmp = _quantize_file(man, q, quant_estimate(man, q) + extra, say)
        got = os.path.getsize(tmp) + extra
        if len(tries) == 1 or not too_big(label, got):
            target = q
            break
        with contextlib.suppress(OSError):
            os.remove(tmp)
        tmp = None
        if man["model"] in _QUANT_CANCEL:
            raise Cancelled(f"making {label} smaller was cancelled; it stays as it was", 499)
        if i + 1 < len(tries):
            say({"status": f"{q} came to {got / 1e9:.2f} GB, still {TOO_BIG_MARK}: making {tries[i + 1]} from the "
                           "original instead"})
    if not tmp:    # the original stays as it was
        raise EngineError(f"{label} cannot be made small enough for this computer: even {tries[-1]} is "
                          f"{TOO_BIG_MARK}", 507)
    try:
        sha = _sha(tmp)
        rel = _rel(sha)
        os.replace(tmp, blob_path(rel))
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
    old = man["model"]
    users = [m for m in models() if m.get("model") == old] or [man]
    done = {"from": src_q, "to": target, "was_bytes": _weights_bytes(man), "at": _now().isoformat()}
    for m in users:
        with contextlib.suppress(Exception):
            POOL.unload(m["name"])   # a loaded runner holds the old file open, and Windows will not remove it
        body = _save(m["name"], rel, m.get("mmproj"), m.get("params") or {}, m.get("source") or "", sha,
                     m.get("ple"))
        body["quantized"] = dict(done)
        if (m.get("quantized") or {}).get("from"):
            body["quantized"]["from"] = m["quantized"]["from"]    # the original download's, through a second pass
        _write_json(_mpath(m["name"]), body)
    freed = _drop_unused([old])
    new = need(name)
    say({"status": f"{label} is now {target}: {new['size'] / 1e9:.1f} GB"
         + (f" (the {done['was_bytes'] / 1e9:.1f} GB {src_q or 'original'} file was removed)" if freed else "")})
    return new


def quant_job(name):
    """The background quantisation of this model, if one ran in this engine: {target, est, done, total, error,
    finished}."""
    return QUANT_JOBS.get(canon(name))


def quantize_in_background(name, target, est):
    """Start making a smaller copy of `name` in a thread (one at a time: it is heavy on the CPU and the disk).
    Returns its job; while another model's runs, it waits in a queue and starts when that one ends (it waited for
    nobody before, though the message said it would), and the job returned says {"queued": True}."""
    key = canon(name)
    with _QUANT_LOCK:
        running = [j for j in QUANT_JOBS.values() if not j.get("finished")]
        if running:
            if QUANT_JOBS.get(key) in running:
                return QUANT_JOBS[key]
            _QUANT_QUEUE.setdefault(key, (target, est))
            return {"name": shown(key), "target": target, "est": est, "queued": True,
                    "position": list(_QUANT_QUEUE).index(key) + 1}
        _QUANT_QUEUE.pop(key, None)
        job = QUANT_JOBS[key] = {"name": shown(key), "target": target, "est": est, "done": 0, "total": 0,
                                 "error": "", "finished": 0.0, "started": time.time()}

    def row(r):
        if r.get("total"):
            job["done"], job["total"] = int(r.get("completed") or 0), int(r["total"])

    def run():
        try:
            # no fixed target: the plan's pick first, and a copy still too big is followed by the next smaller one,
            # made from the original (a fixed target kept a copy whatever its size, and deleted the download)
            got = quantize(key, None, row)
            job["target"] = str((got.get("quantized") or {}).get("to") or target)
            print(f"gnoc-engine: {shown(key)} is now {job['target']}", flush=True)
        except Exception as e:  # noqa: BLE001 - kept for the next request to say
            job["error"] = str(e)[:300]
            print(f"gnoc-engine: making {shown(key)} smaller failed: {e}", flush=True)
        finally:
            job["finished"] = time.time()
            _start_next_quant()
    threading.Thread(target=run, daemon=True, name=f"gnoc-quantize-{key[-40:]}").start()
    return job


def _start_next_quant():
    """Start the first background copy waiting in the queue, if any."""
    with _QUANT_LOCK:
        nxt = next(iter(_QUANT_QUEUE.items()), None)
    if nxt:
        quantize_in_background(nxt[0], *nxt[1])


def auto_quant_note(man):
    """What the refusal of a too-big model adds: that a smaller copy is being made (and starting it), how far it
    is, or why it failed. '' when the engine will not make one (GNOC_ENGINE_AUTO_QUANT=0, no llama-quantize,
    nothing smaller fits)."""
    if not AUTO_QUANT or not quantizer_path():
        return ""
    job = quant_job(man["name"])
    if job and not job.get("finished"):
        pct = f", {100 * job['done'] // job['total']}% done" if job.get("total") else ""
        return f" gnoc's engine is making a smaller copy that fits ({job['target']}{pct}); it answers once that is done."
    if job and job.get("error"):
        if time.time() - job["finished"] < QUANT_RETRY_S:
            return f" Making a smaller copy failed: {job['error']}"
        QUANT_JOBS.pop(canon(man["name"]), None)     # a while ago (a full disk since emptied): try again
    target, est, _why = plan_quant(man)
    if not target:
        return ""
    if (quantize_in_background(man["name"], target, est) or {}).get("queued"):
        return (f" gnoc's engine makes a smaller copy of it ({target}, about {est / 1e9:.1f} GB) once the one it is "
                "making now is done.")
    return (f" gnoc's engine is now making a smaller copy that fits ({target}, about {est / 1e9:.1f} GB); it answers "
            "once that is done, in a few minutes.")


def _auto_quant_after_pull(man, progress):
    """After a download: a model too big for this computer is made smaller straight away (the progress shows
    it). A failure keeps the download and says why."""
    say = progress or (lambda row: None)
    if not AUTO_QUANT or not too_big(shown(man["name"]), int(man.get("size") or 0)) or not quantizer_path():
        return man
    target, est, why = plan_quant(man)
    if not target:
        say({"status": f"note: {shown(man['name'])} is {TOO_BIG_MARK}, and {why}"})
        return man
    say({"status": f"{shown(man['name'])} ({man['size'] / 1e9:.1f} GB) is {TOO_BIG_MARK}: making a {target} "
                   f"copy (about {est / 1e9:.1f} GB) that fits"})
    # a job like a background one: /api/ps lists it, and a chat asking for the model meanwhile is told how far it
    # is (it started a second copy, which the first one's lock refused, and said "failed")
    key = canon(man["name"])
    job = {"name": shown(key), "target": target, "est": est, "done": 0, "total": 0, "error": "", "finished": 0.0,
           "started": time.time()}
    with _QUANT_LOCK:
        QUANT_JOBS[key] = job

    def row(r):
        if r.get("total"):
            job["done"], job["total"] = int(r.get("completed") or 0), int(r["total"])
        say(r)
    try:
        got = quantize(man["name"], None, row)   # the plan again, with a smaller one if the copy is too big
        job["target"] = str((got.get("quantized") or {}).get("to") or target)
        return got
    except (EngineError, OSError, ValueError) as e:    # llama-quantize would not start, or wrote no GGUF
        job["error"] = str(e)[:300]
        say({"status": f"note: could not make it smaller: {e}"})
        return man
    finally:
        job["finished"] = time.time()
        _start_next_quant()


# ------------------------------------------------------------------ the llama.cpp build
def _exe(name="llama-server"):
    return name + (".exe" if os.name == "nt" else "")


def server_path():
    """The llama-server to run: GNOC_LLAMA_SERVER, the installed build, or one on PATH. None when there is none."""
    env = os.environ.get("GNOC_LLAMA_SERVER")
    if env:
        return env if os.path.isfile(env) else None
    try:
        with open(os.path.join(HOME, "current.json")) as f:
            p = json.load(f).get("server")
        if p and os.path.isfile(p):
            return p
    except (OSError, ValueError):
        pass
    return shutil.which("llama-server")


def build_info():
    try:
        with open(os.path.join(HOME, "current.json")) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def gpu():
    """('nvidia'|'amd'|'intel'|'apple'|'', vram bytes) - a best guess, for choosing a build and for size_vram."""
    if sys.platform == "darwin":
        return "apple", 0
    if shutil.which("nvidia-smi"):
        with contextlib.suppress(Exception):
            out = subprocess.run(["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
                                 capture_output=True, text=True, timeout=5).stdout
            return "nvidia", max(int(x) for x in out.split()) * (1 << 20)
    best = 0
    try:
        for card in os.listdir("/sys/class/drm"):
            with contextlib.suppress(OSError, ValueError):
                with open(f"/sys/class/drm/{card}/device/mem_info_vram_total") as f:
                    best = max(best, int(f.read()))
    except OSError:
        pass
    if not best and sys.platform != "darwin":
        # no nvidia-smi and no amdgpu files: a Windows PC with an AMD or Intel card, Linux with Intel Arc. The kind
        # stays '' (the build choices keep their own rules); the memory comes from llama.cpp's own device list
        exe = server_path()
        if exe not in _GPU_LISTED:
            _GPU_LISTED[exe] = gpu_devices(exe)
        best = sum(d[2] for d in _GPU_LISTED[exe] or []) << 20
        return "", best
    return ("amd" if best else ""), best


def free_vram_mib():
    """Free GPU memory now, in MiB (the largest card), or None when it cannot be read."""
    if shutil.which("nvidia-smi"):
        with contextlib.suppress(Exception):
            out = subprocess.run(["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
                                 capture_output=True, text=True, timeout=5).stdout
            return max(int(x) for x in out.split())
    best = None
    with contextlib.suppress(OSError):
        for card in os.listdir("/sys/class/drm"):
            base = f"/sys/class/drm/{card}/device/"
            with contextlib.suppress(OSError, ValueError):
                with open(base + "mem_info_vram_total") as f:
                    tot = int(f.read())
                with open(base + "mem_info_vram_used") as f:
                    used = int(f.read())
                if best is None or tot > best[0]:
                    best = (tot, (tot - used) >> 20)
    if best:
        return best[1]
    if sys.platform == "darwin":
        return None
    devs = gpu_devices()
    return sum(d[3] for d in devs) if devs else None


# GPU MEMORY FROM LLAMA.CPP ITSELF. nvidia-smi and amdgpu's sysfs files cover NVIDIA cards and AMD cards on Linux.
# Everywhere else (a Windows PC with an AMD or Intel card, Linux with Intel Arc) the GPU read as 0 GB, so a model
# bigger than the RAM alone was "too big for this computer" though the GPU and RAM together held it, and 1.6.0 made
# a smaller copy of it and deleted the download (engine QAQC 2026-12-19). `llama-server --list-devices` names every
# device with its memory on every OS and backend. A GPU built into the processor is left out: its "memory" is the
# system RAM again (a Radeon 680M lists 16 GB, half this laptop's RAM), and llama.cpp loads on a discrete card when
# there is one.
_DEV_LINE = re.compile(r"(?m)^\s*(\w+): (.+?) \((\d+) MiB, (\d+) MiB free\)\s*$")
_IGPU_RE = re.compile(r"(?i)llvmpipe|\bRadeon(?:\(TM\))? Graphics|\bRadeon(?:\(TM\))? \d{3,4}[MS]\b|\bVega \d+ Graphics"
                      r"|\b(?:UHD|HD)(?:\(TM\))? Graphics|\bIris\b|\bIntel\(R\) Graphics"
                      r"|\bArc\(TM\) Graphics|\bArc Graphics|\bApple\b")
_GPU_LISTED: dict = {}


def integrated_gpu(name):
    """True for a GPU built into the processor (it shares the system RAM), or llvmpipe (the CPU)."""
    return bool(_IGPU_RE.search(name or ""))


def gpu_devices(exe=None):
    """[(id, name, total MiB, free MiB)] of the discrete GPUs llama.cpp loads on (only those GNOC_ENGINE_ARGS
    --device names, when it names any). [] when there is none; None when it cannot be told (no llama.cpp yet, or
    the build cannot list its devices)."""
    args = shlex.split(os.environ.get("GNOC_ENGINE_ARGS", ""))
    want = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("--device", "-dev")), "")
    if want.lower() == "none" or soft_gpu_marked():
        return []
    exe = exe or server_path()
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "--list-devices"], capture_output=True, text=True, errors="replace", timeout=30,
                           env=_server_env(exe), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    rows = [(i, n, int(t), int(f)) for i, n, t, f in _DEV_LINE.findall(p.stdout + "\n" + p.stderr)]
    if p.returncode != 0 and not rows:
        return None
    if want:
        names = {w.strip() for w in want.split(",")}
        rows = [r for r in rows if r[0] in names]
    return [r for r in rows if not integrated_gpu(r[1])]


def gpu_memory_known():
    """False when this computer may have a GPU whose memory nothing could read: then no model is called too big
    for it, and none is made smaller (llama.cpp's own fit tries it instead)."""
    if sys.platform == "darwin" or gpu()[1]:
        return True
    exe = server_path()
    if exe not in _GPU_LISTED:
        _GPU_LISTED[exe] = gpu_devices(exe)
    return _GPU_LISTED[exe] is not None


_HELP = {}
_GPU_NAME = {}


def _server_env(exe):
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = os.pathsep.join(_lib_dirs(exe) + ([env["LD_LIBRARY_PATH"]]
                                                           if env.get("LD_LIBRARY_PATH") else []))
    return env


def server_supports(exe, flag):
    """True when this llama-server build knows `flag` (or, for a value such as 'ngram-mod', lists it). Builds add,
    rename and drop flags, and an unknown flag makes llama-server exit before it loads anything."""
    if not exe:
        return False
    if exe not in _HELP:
        txt = ""
        with contextlib.suppress(Exception):
            txt = subprocess.run([exe, "--help"], capture_output=True, text=True, errors="replace", timeout=20,
                                 env=_server_env(exe), stdin=subprocess.DEVNULL).stdout
        _HELP[exe] = txt
    return bool(re.search(r"(?:^|[\s,{])" + re.escape(flag) + r"(?=[\s,}]|$)", _HELP[exe], re.M))


def gpu_name():
    """The name of the GPU llama-server runs on ('AMD Radeon RX 7700S'): the --device GNOC_ENGINE_ARGS names, else
    the first real one (llvmpipe is the CPU). '' when there is none, or the build cannot list them."""
    exe = server_path()
    if not exe:
        return ""
    if exe not in _GPU_NAME:
        out = ""
        with contextlib.suppress(Exception):
            out = subprocess.run([exe, "--list-devices"], capture_output=True, text=True, errors="replace",
                                 timeout=20, env=_server_env(exe), stdin=subprocess.DEVNULL).stdout
        devs = re.findall(r"(?m)^\s*(\w+): (.+?)(?: \(\d+ MiB, \d+ MiB free\))?\s*$", out)
        devs = [(i, d) for i, d in devs if "llvmpipe" not in d.lower()]
        args = shlex.split(os.environ.get("GNOC_ENGINE_ARGS", ""))
        want = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("--device", "-dev")), "")
        pick = next((d for i, d in devs if i == want), devs[0][1] if devs else "")
        _GPU_NAME[exe] = re.sub(r"\s*\([^()]*\)$", "", pick).strip()
    return _GPU_NAME[exe]


def _ctx_file():
    return os.path.join(HOME, "context.json")


def ctx_settings():
    """{gpu name or '*': 'auto' | tokens}, what `gnoc engine context` saved."""
    try:
        with open(_ctx_file()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def parse_ctx(v):
    """'auto', or a window in tokens from '32768', '32k', '64K'. None when it is neither."""
    t = str(v or "").strip().lower().replace(",", "").replace("_", "")
    if t in ("auto", "default"):
        return "auto"
    m = re.fullmatch(r"(\d+)(k?)", t)
    if not m:
        return None
    n = int(m.group(1)) * (1024 if m.group(2) else 1)
    return n if n >= 2048 else None


def ctx_choice(name=None):
    """'auto' or a window in tokens for this GPU: GNOC_ENGINE_CTX, else what `gnoc engine context` saved for this
    GPU, else for every GPU ('*'), else 'auto'."""
    env = parse_ctx(os.environ.get("GNOC_ENGINE_CTX", ""))
    if env:
        return env
    d = ctx_settings()
    name = gpu_name() if name is None else name
    v = parse_ctx(d.get(name)) if name else None
    return v or parse_ctx(d.get("*")) or "auto"


def _parallel_file():
    return os.path.join(HOME, "parallel.json")


def parallel_settings():
    """{'slots': 'auto' | N}, what `gnoc engine parallel` saved."""
    try:
        with open(_parallel_file()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def parse_parallel(v):
    """'auto' (the default), or a slot count 1..MAX_PARALLEL; 0/off/1 -> 1; None when it is neither."""
    t = str(v if v is not None else "").strip().lower()
    if t in ("", "auto", "default"):
        return "auto"
    if t in ("off", "no", "none", "false", "single"):
        return 1
    if re.fullmatch(r"\d+", t):
        return max(1, min(MAX_PARALLEL, int(t)))
    return None


def parallel_choice():
    """How many requests one runner answers at once: GNOC_ENGINE_PARALLEL, else `gnoc engine parallel`, else 4.
    With unified KV the slots share the model's window; one request alone is served as fast as with one slot."""
    env = parse_parallel(os.environ.get("GNOC_ENGINE_PARALLEL", ""))
    if isinstance(env, int):
        return env
    saved = parse_parallel(parallel_settings().get("slots"))
    if isinstance(saved, int):
        return saved
    return DEFAULT_PARALLEL


def can_fit_ctx():
    """True when the window can be fitted to a real GPU: one is there, and this llama.cpp has --fit-ctx."""
    if soft_gpu_marked() or "none" in shlex.split(os.environ.get("GNOC_ENGINE_ARGS", "")):
        return False
    if not (gpu()[1] or sys.platform == "darwin"):
        return False
    return server_supports(server_path(), "--fit-ctx")


def _soft_gpu_path():
    return os.path.join(HOME, "vulkan-is-software.json")


def soft_gpu_marked():
    """True once a runner here found only llvmpipe, for this llama.cpp build (a new build or driver re-checks)."""
    if os.environ.get("GNOC_ENGINE_CPU") == "1":
        return True
    try:
        with open(_soft_gpu_path()) as f:
            d = json.load(f)
        return d.get("server") == server_path() and not os.environ.get("GNOC_ENGINE_RECHECK_GPU")
    except (OSError, ValueError):
        return False


def mark_soft_gpu(log=""):
    with contextlib.suppress(OSError):
        os.makedirs(HOME, exist_ok=True)
        with open(_soft_gpu_path(), "w") as f:
            json.dump({"server": server_path(), "at": time.time(), "log": log}, f)


def gpu_holders():
    """Who else holds GPU memory, in words, for 'your model is on the CPU' (an Ollama beside gnoc's engine held
    qwen3:8b, and the engine's 9B loaded 0/33 layers on the GPU: 7 tok/s instead of 39, engine QAQC 2026-11-23)."""
    out = []
    own = os.environ.get("GNOC_ENGINE_ADDR", "127.0.0.1:11434").rsplit(":", 1)[-1]
    for port in ("11434", "11435", "11439"):
        if port == own:
            continue
        with contextlib.suppress(Exception):
            import urllib.request
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ps", timeout=2) as r:
                rows = [m for m in (json.loads(r.read()).get("models") or []) if int(m.get("size_vram") or 0) > 0]
            if rows:
                out.append(f"the model server on port {port} (an Ollama, or another engine) holds "
                           + ", ".join(f"{m.get('name')} ({int(m.get('size_vram') or 0) >> 30} GB)" for m in rows))
    return "; ".join(out)


def on_android():
    """True inside Termux (or any Python on Android). gnoc_platform owns the test now (one detector for the
    installer, doctor, setup and defender); the inline copy stays because this file is pushed ALONE onto a phone
    (gnoc_phone.PHONE_SETUP copies only gnoc_engine.py), where there is no gnoc_platform to import."""
    try:
        import gnoc_platform
    except ImportError:
        return hasattr(sys, "getandroidapilevel") or bool(os.environ.get("TERMUX_VERSION")) \
            or os.path.isdir("/data/data/com.termux/files/usr")
    return gnoc_platform.on_android()


def pick_variant():
    """The llama.cpp release build for this computer. Vulkan runs on NVIDIA, AMD and Intel cards with a normal
    driver and falls back to the CPU without one, so it is the default wherever a GPU might exist."""
    import platform
    mach = platform.machine().lower()
    arm = mach in ("arm64", "aarch64")
    if on_android():        # Termux on a phone: Android's own C library, so only the Android build runs
        return "android-arm64"
    if sys.platform == "darwin":
        return "macos-arm64" if arm else "macos-x64"
    if os.name == "nt":
        if not arm and gpu()[0] == "nvidia":
            # native Windows with an NVIDIA card: the CUDA build, faster than Vulkan on the same card (GreyNOC
            # 2026-11-25, an RTX 5060 Ti); its runtime DLLs are unpacked beside llama-server.exe. CUDA 13 needs a
            # Turing (RTX 20) or newer card and driver 580: an older card or driver takes CUDA 12.4, or Vulkan
            cc, drv = _nvidia_caps()
            if cc is not None and (cc < 7.5 or (drv or 0) < 580):
                return "win-cuda-12.4-x64" if cc >= 5.0 and (drv or 0) >= 551 else "win-vulkan-x64"
            return WIN_CUDA_VARIANT
        return "win-vulkan-arm64" if arm else "win-vulkan-x64"
    if arm and gpu()[0] == "nvidia":
        return "ubuntu-cuda-13.5-arm64"   # DGX Spark, Grace: Vulkan left the card idle on an arm64 NVIDIA machine
    if not arm and gpu()[0] == "nvidia":
        # an NVIDIA card on Linux or WSL: llama.cpp's CUDA build (and its runtime, fetched beside it). Under WSL the
        # Vulkan build found no Vulkan driver for the card and ran on llvmpipe, a software rasteriser on the CPU:
        # "hello" stalled past a minute with the GPU at 1% (GreyNOC 2026-11-23, an RTX 5060 under WSL).
        return CUDA_VARIANT
    return "ubuntu-vulkan-arm64" if arm else "ubuntu-vulkan-x64"


def _nvidia_caps():
    """(compute capability, driver major version) of the first NVIDIA card; (None, None) when nvidia-smi cannot say."""
    with contextlib.suppress(Exception):
        out = subprocess.run(["nvidia-smi", "--query-gpu=compute_cap,driver_version", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=5).stdout.strip().splitlines()[0]
        cc, drv = [x.strip() for x in out.split(",")[:2]]
        return float(cc), int(drv.split(".")[0])
    return None, None


def _variant_alias(v):
    """The release build a short --variant names on this computer (cpu, vulkan, cuda, rocm or hip, sycl); a full
    build name passes through. `cpu` and `rocm` became ubuntu-cpu-x64 and win-rocm-x64, names no release has."""
    import platform
    arm = platform.machine().lower() in ("arm64", "aarch64")
    a = "arm64" if arm else "x64"
    win = os.name == "nt"
    short = (v or "").strip().lower()
    if short == "cpu":
        return "macos-arm64" if sys.platform == "darwin" else (f"win-cpu-{a}" if win else f"ubuntu-{a}")
    if short == "vulkan":
        return f"win-vulkan-{a}" if win else f"ubuntu-vulkan-{a}"
    if short == "cuda":
        return (WIN_CUDA_VARIANT if not arm else "win-cuda-13.5-arm64") if win else \
            ("ubuntu-cuda-13.5-arm64" if arm else CUDA_VARIANT)
    if short in ("rocm", "hip"):
        return "win-rocm-10.0-x64" if win else "rocm"   # Linux has no ROCm build: the error lists what there is
    if short == "sycl":
        return "win-sycl-x64" if win else "ubuntu-sycl-fp16-x64"
    if re.match(r"^(ubuntu|win|macos|linux|android)", short):
        return short
    return ("win-" if win else "ubuntu-") + short + ("-x64" if not short.endswith("64") else "")


CUDA_VARIANT = "ubuntu-cuda-12.8-x64"   # 12.8 runs every card from Maxwell to Blackwell (RTX 50) on current drivers
# the --variant a user is told to install for an NVIDIA card: Windows has no 12.8 build (its CUDA builds are 12.4,
# too old for Blackwell, and 13.5), so the hint there names 13.5
CUDA_HINT = "cuda-13.5" if os.name == "nt" else "cuda-12.8"
# llama.cpp's Windows CUDA builds are 12.4 and 13.x only; 12.4 predates Blackwell (sm_120 needs CUDA 12.8 or newer),
# so 13.5. CUDA 13 needs an NVIDIA driver of 580 or newer and a Turing (RTX 20) or newer card; an older card takes
# --variant vulkan (asset names read from release b12728, 2026-11-25).
WIN_CUDA_VARIANT = "win-cuda-13.5-x64"


def _cudart_re(tag, variant):
    """The CUDA runtime archive beside a CUDA build. The Linux one carries the tag
    (cudart-llama-b12728-bin-ubuntu-cuda-12.8-x64.tar.gz), the Windows one does not
    (cudart-llama-bin-win-cuda-13.5-x64.zip)."""
    return re.compile(rf"^cudart-llama-(?:{re.escape(tag)}-)?bin-{re.escape(variant)}\.(tar\.gz|zip)$")


def _lib_dirs(exe):
    """Where llama-server's shared libraries are: its own folder, the CUDA runtime unpacked beside the build, and
    WSL's driver folder (libcuda lives there)."""
    out = [os.path.dirname(exe)]
    root = os.path.dirname(exe)
    base = os.path.join(HOME, "llama.cpp")
    while os.path.dirname(root) not in (base, root) and len(root) > len(base):
        root = os.path.dirname(root)
    for d, _s, fs in os.walk(root):
        if d not in out and any(f.startswith(("libcudart.so", "libcublas")) for f in fs):
            out.append(d)
    if os.path.isdir("/usr/lib/wsl/lib"):
        out.append("/usr/lib/wsl/lib")
    return out


def software_vulkan():
    """True when the newest runner log shows Vulkan running on llvmpipe (a CPU software driver), so the model is
    on the CPU at its slowest whatever the GPU column says."""
    d = runners_dir()
    try:
        logs = sorted((os.path.join(d, f) for f in os.listdir(d) if f.endswith(".log")), key=os.path.getmtime)
    except OSError:
        return False
    for path in reversed(logs[-3:]):
        try:
            with open(path, "rb") as fh:
                head = fh.read(200_000).decode("utf-8", "replace").lower()
        except OSError:
            continue
        if "ggml_vulkan" in head or "vulkan" in head:
            return "llvmpipe" in head
    return False


def _releases(tag=None):
    """llama.cpp's releases, newest first (or the one release with this tag)."""
    api_url = f"https://api.github.com/repos/{LLAMA_REPO}/releases"
    return [_json(f"{api_url}/tags/{tag}")] if tag else _json(f"{api_url}?per_page=10")


def _find_build(rels, variant):
    """(release, asset) for the newest release that carries a build for variant; (None, None) when none does."""
    for rel in rels:
        want = re.compile(rf"^llama-{re.escape(rel.get('tag_name') or '')}-bin-{re.escape(variant)}\.(tar\.gz|zip)$")
        asset = next((a for a in rel.get("assets") or [] if want.match(a.get("name") or "")), None)
        if asset:
            return rel, asset
    return None, None


def _unpack(arc, dest, label):
    """Extract a release archive into dest, refusing one that would write anywhere else."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    root = os.path.realpath(dest) + os.sep
    inside = lambda *parts: os.path.realpath(os.path.join(dest, *parts)).startswith(root)   # noqa: E731
    if arc.endswith(".zip"):
        with zipfile.ZipFile(arc) as z:
            for n in z.namelist():
                if not inside(n):
                    raise EngineError(f"refusing {label}: it writes outside its directory ({n})", 502)
            z.extractall(dest)
        return
    with tarfile.open(arc) as t:
        try:
            t.extractall(dest, filter="data")
        except TypeError:   # Python before the extraction filters: check the names by hand
            for m in t.getmembers():
                if not inside(m.name) or m.issym() and not inside(os.path.dirname(m.name), m.linkname):
                    raise EngineError(f"refusing {label}: it writes outside its directory", 502)
            t.extractall(dest)


def install(variant=None, tag=None, progress=None):
    """Download a llama.cpp release build into GNOC_ENGINE_HOME and make it the one the engine runs."""
    variant = _variant_alias(variant) if variant else pick_variant()
    root = os.path.join(HOME, "llama.cpp")
    if tag:     # a build of that tag already here (the one before an update): use it again, nothing downloaded
        have = _built(os.path.join(root, f"{tag}-{variant}"))
        if have and _runs(have):
            _write_json(os.path.join(HOME, "current.json"), dict(_current_record(have, tag, variant),
                                                                 previous=_previous_record()))
            return {"server": have, "tag": tag, "variant": variant}
    rels = _releases(tag)
    rel, asset = _find_build(rels, variant)
    if not asset:
        have = sorted({re.sub(r"^llama-[^-]+-bin-|\.(tar\.gz|zip)$", "", a["name"]) for r in rels
                       for a in r.get("assets") or [] if a["name"].startswith("llama-") and "-bin-" in a["name"]})
        if variant == "macos-x64":
            raise EngineError("llama.cpp no longer publishes a build for Intel Macs. Install one with Homebrew "
                              "(brew install llama.cpp): the engine runs the llama-server on PATH.", 404)
        raise EngineError(f"no llama.cpp build named {variant!r}; there are: {', '.join(have) or 'none'}", 404)
    tag = rel["tag_name"]
    dest = os.path.join(root, f"{tag}-{variant}")
    # unpacked beside, run once, and only then put in place: a build that cannot start (a missing library, a newer
    # glibc) never replaces one that works, and a build in use (Windows keeps its files open) is not deleted
    new = os.path.join(root, f".{tag}-{variant}.new")
    arc = os.path.join(root, asset["name"])
    sha = (asset.get("digest") or "").partition("sha256:")[2] or None
    fetch(asset["browser_download_url"], arc, asset.get("size") or 0, sha, progress, asset["name"])
    _unpack(arc, new, asset["name"])
    os.remove(arc)
    exe = _built(new)
    if not exe:
        shutil.rmtree(new, ignore_errors=True)
        raise EngineError(f"{asset['name']} has no {_exe()} in it", 502)
    os.chmod(exe, 0o755)
    if "cuda" in variant:
        # the CUDA build needs the CUDA runtime and cuBLAS; llama.cpp publishes them as a second archive
        want = _cudart_re(tag, variant)
        rt = next((a for a in rel.get("assets") or [] if want.match(a.get("name") or "")), None)
        if not rt:
            raise EngineError(f"llama.cpp {tag} has no CUDA runtime archive for {variant}", 404)
        rt_arc = os.path.join(root, rt["name"])
        fetch(rt["browser_download_url"], rt_arc, rt.get("size") or 0,
              (rt.get("digest") or "").partition("sha256:")[2] or None, progress, rt["name"])
        _unpack(rt_arc, os.path.join(new, "cudart"), rt["name"])
        os.remove(rt_arc)
        if variant.startswith("win-"):
            # Windows loads a DLL from the exe's own folder or PATH, never from LD_LIBRARY_PATH: put the runtime
            # (cudart64_13.dll, cublas64_13.dll, cublasLt64_13.dll) beside llama-server.exe
            for d, _s, fs in os.walk(os.path.join(new, "cudart")):
                for f in fs:
                    if f.lower().endswith(".dll"):
                        os.replace(os.path.join(d, f), os.path.join(os.path.dirname(exe), f))
    why = _runs(exe, why=True)
    if why:
        shutil.rmtree(new, ignore_errors=True)
        raise EngineError(f"llama.cpp {tag} ({variant}) does not start on this computer ({why}); the build in use "
                          "stays", 502)
    if os.path.isdir(dest):
        with contextlib.suppress(OSError):
            shutil.rmtree(dest)
    if os.path.isdir(dest):          # in use (Windows): the new one goes beside it
        dest = f"{dest}-{secrets.token_hex(3)}"
    os.replace(new, dest)
    exe = _built(dest)
    _write_json(os.path.join(HOME, "current.json"), dict(_current_record(exe, tag, variant),
                                                         previous=_previous_record()))
    return {"server": exe, "tag": tag, "variant": variant}


def _built(d):
    """The llama-server under directory d, or None."""
    return next((os.path.join(x, f) for x, _s, fs in os.walk(d) for f in fs if f == _exe()), None) \
        if os.path.isdir(d) else None


def _runs(exe, why=False):
    """Whether this llama-server starts at all (--version answers). why=True: '' when it does, else the reason."""
    try:
        p = subprocess.run([exe, "--version"], capture_output=True, text=True, errors="replace", timeout=60,
                           env=_server_env(exe), stdin=subprocess.DEVNULL)
        bad = "" if p.returncode == 0 else ((p.stderr or p.stdout).strip().splitlines() or [f"exit {p.returncode}"])[-1]
    except (OSError, subprocess.SubprocessError) as e:
        bad = f"{type(e).__name__}: {e}"
    return bad[:200] if why else not bad


def _current_record(exe, tag, variant):
    return {"server": exe, "tag": tag, "variant": variant, "installed_at": _now().isoformat()}


def _previous_record():
    """The build in use before this install (kept on disk: `install --tag <it>` goes back to it with no download)."""
    cur = build_info()
    return {k: cur[k] for k in ("server", "tag", "variant") if cur.get(k)} if cur.get("server") else {}


def _build_tag_number(tag):
    m = re.fullmatch(r"b(\d+)", str(tag or "").strip())
    return int(m.group(1)) if m else None


def update(progress=None):
    """Install the newest llama.cpp build when it is newer than the one in use, and remove the older ones.
    Returns {'tag', 'was', 'changed'}."""
    cur = build_info()
    variant = cur.get("variant") or pick_variant()
    rel, _asset = _find_build(_releases(), variant)
    if not rel:
        raise EngineError(f"no llama.cpp build for {variant} in the newest releases", 404)
    newest = rel["tag_name"]
    current = str(cur.get("tag") or "")
    if server_path():
        if newest == current:
            return {"tag": newest, "was": newest, "changed": False}
        have, want = _build_tag_number(current), _build_tag_number(newest)
        if have is not None and want is not None and want <= have:
            # an install --tag newer than the latest release list: never downgrade it
            return {"tag": current, "was": current, "changed": False}
    got = install(variant, newest, progress)
    root = os.path.join(HOME, "llama.cpp")
    # the new build and the one before it stay (going back is `install --tag <old>`, no download); older ones go
    keep = {_top(root, got["server"]), _top(root, cur.get("server") or "")}
    for d in os.listdir(root):
        if d not in keep and os.path.isdir(os.path.join(root, d)):
            shutil.rmtree(os.path.join(root, d), ignore_errors=True)   # a build still running keeps its files open
    return {"tag": newest, "was": cur.get("tag") or "", "changed": True}


def _top(root, path):
    """The directory right under root that holds path ('' when path is not under root)."""
    rel = os.path.relpath(os.path.abspath(path or "/"), os.path.abspath(root)) if path else ".."
    return "" if rel.startswith("..") else rel.split(os.sep)[0]


# ------------------------------------------------------------------ images
# Text-to-image with stable-diffusion.cpp (the image counterpart of llama.cpp), so a clean install makes pictures with
# nothing else set up (GreyNOC 2026-11-23: "for a clean install ... even the image gen should work"). The model is
# sized to the card, permissive licences only: SDXL base (CreativeML OpenRAIL++-M) where a GPU has 10 GB or more,
# Stable Diffusion 1.5 (CreativeML OpenRAIL-M) everywhere else, both as Q8_0 GGUF.
SD_REPO = "leejet/stable-diffusion.cpp"
SD_HOME = os.path.join(HOME, "sd.cpp")
IMAGE_DIR = os.path.join(MODELS, "image")
IMAGE_MODELS = {
    "sd15": {"label": "Stable Diffusion 1.5", "licence": "CreativeML OpenRAIL-M",
             "repo": "second-state/stable-diffusion-v1-5-GGUF", "file": "stable-diffusion-v1-5-pruned-emaonly-Q8_0.gguf",
             "width": 512, "height": 512, "steps": 20, "cfg": 7.0,
             # LCM-LoRA (openrail++): 6 steps at CFG 1 is one UNet pass a step instead of 20 steps of two passes
             "fast": {"lora": ("latent-consistency/lcm-lora-sdv1-5", "pytorch_lora_weights.safetensors",
                               "lcm-lora-sdv1-5.safetensors"),
                      "steps": 6, "cfg": 1.0, "sampler": "lcm", "scheduler": None, "label": "LCM-LoRA"}},
    "sdxl": {"label": "Stable Diffusion XL", "licence": "CreativeML OpenRAIL++-M",
             "repo": "gpustack/stable-diffusion-xl-base-1.0-GGUF", "file": "stable-diffusion-xl-base-1.0-Q8_0.gguf",
             # the fp16-safe VAE (MIT): SDXL's own decodes to black at fp16 on many cards
             "vae": ("madebyollin/sdxl-vae-fp16-fix", "sdxl_vae.safetensors"),
             "width": 1024, "height": 1024, "steps": 25, "cfg": 6.0,
             # SDXL-Lightning 8-step LoRA (ByteDance, openrail++): 8 single passes instead of 25 double ones. It
             # needs trailing timesteps (sgm_uniform) and plain euler, or the picture comes out smeared.
             "fast": {"lora": ("ByteDance/SDXL-Lightning", "sdxl_lightning_8step_lora.safetensors",
                               "sdxl_lightning_8step_lora.safetensors"),
                      "steps": 8, "cfg": 1.0, "sampler": "euler", "scheduler": "sgm_uniform",
                      "label": "Lightning"}},
}
# the glibc an Ubuntu release ships: a Linux build made on a newer Ubuntu does not start on an older system
_UBUNTU_GLIBC = {"20.04": (2, 31), "22.04": (2, 35), "24.04": (2, 39), "25.04": (2, 41), "25.10": (2, 42),
                 "26.04": (2, 43)}


def pick_image_model():
    """'sdxl' on a GPU with 10 GB or more that the image build can use, 'sd15' otherwise (GNOC_IMAGE_MODEL wins)."""
    want = os.environ.get("GNOC_IMAGE_MODEL", "").strip().lower()
    if want in IMAGE_MODELS:
        return want
    kind, vram = gpu()
    if sys.platform == "darwin":
        return "sdxl" if ram_bytes() >= 24 * (1 << 30) else "sd15"
    if kind and vram >= 10 * (1 << 30) and not on_wsl():   # WSL runs the CPU build: SDXL there takes minutes
        return "sdxl"
    return "sd15"


def _glibc():
    import platform
    with contextlib.suppress(Exception):
        lib, ver = platform.libc_ver()
        if lib == "glibc" and ver:
            return tuple(int(x) for x in ver.split(".")[:2])
    return (0, 0)


# The Windows CUDA build is used on an NVIDIA card: SDXL drew noticeably slower through Vulkan there, and the project
# publishes no Linux CUDA zip (only a container), so Linux stays on Vulkan. A card or driver the CUDA 12.8 build cannot
# use leaves this marker, and the next picture installs the Vulkan build instead.
SD_CUDA_FAILED = os.path.join(SD_HOME, "cuda-failed")
# only a card or driver the build cannot use: "CUDA error: out of memory" is a full card, not a reason to leave CUDA
_SD_CUDA_FAIL = ("ggml_cuda_init: failed", "no cuda-capable device", "cuda driver version is insufficient",
                 "cudagetdevicecount")
# sd-cli warns and draws on without the LoRA, which at 8 steps and CFG 1 is a smear: draw the full steps instead
_SD_LORA_FAIL = ("cannot register lora source", "load lora tensors from", "required lora has no tensors",
                 "can not find lora", "only (0 /")


def _sd_build_choice(kind=None):
    """'cuda', 'vulkan' or 'cpu': GNOC_IMAGE_BUILD wins, else what this computer's card can run."""
    want = os.environ.get("GNOC_IMAGE_BUILD", "").strip().lower()
    if want in ("cuda", "vulkan", "cpu"):
        return want
    kind = gpu()[0] if kind is None else kind
    if os.name == "nt" and kind == "nvidia" and not os.path.exists(SD_CUDA_FAILED):
        return "cuda"
    if kind and not on_wsl():
        return "vulkan"
    return "cpu"


def _sd_wanted(build=None):
    """A regex for the stable-diffusion.cpp build this computer runs (CUDA on Windows with an NVIDIA card, Vulkan
    where another GPU driver is there, the CPU build under WSL, where Vulkan is a software rasteriser on an NVIDIA
    card)."""
    import platform
    if sys.platform == "darwin":
        return r"Darwin-macOS-[\d.]+-arm64" if platform.machine().lower() in ("arm64", "aarch64") else r"Darwin-.*-x86_64"
    build = build or _sd_build_choice()
    if os.name == "nt":
        return {"cuda": r"win-cuda12-x64", "vulkan": r"win-vulkan-x64"}.get(build, r"win-cpu-x64")
    if build in ("vulkan", "cuda") and not on_wsl():
        return r"Linux-Ubuntu-(\d+\.\d+)-x86_64-vulkan"
    return r"Linux-Ubuntu-(\d+\.\d+)-x86_64"


def _sd_find(rels, wanted):
    """(release, asset) for the newest release with a build this computer can run, or (None, None)."""
    mine = _glibc()
    for rel in rels:
        for a in rel.get("assets") or []:
            m = re.match(rf"^sd-.+-bin-{wanted}\.zip$", a.get("name") or "")
            if not m:
                continue
            if m.groups() and sys.platform.startswith("linux"):
                need = _UBUNTU_GLIBC.get(m.group(1), (9, 99))
                if mine < need:
                    continue      # built against a newer glibc than this system has: it would not start
            return rel, a
    return None, None


def sd_path():
    """The stable-diffusion.cpp command line program, or None when it is not installed."""
    try:
        with open(os.path.join(SD_HOME, "current.json")) as f:
            p = json.load(f).get("exe")
        return p if p and os.path.isfile(p) else None
    except (OSError, ValueError):
        return None


def sd_build():
    """What current.json says is installed: {'exe', 'tag', 'asset', ...}, or {}."""
    try:
        with open(os.path.join(SD_HOME, "current.json")) as f:
            row = json.load(f)
        return row if isinstance(row, dict) else {}
    except (OSError, ValueError):
        return {}


def sd_build_stale():
    """True when the installed build is not the one this computer should run (a Vulkan build installed before the
    CUDA build was chosen for NVIDIA on Windows, or a CUDA build after the card refused it)."""
    asset = str(sd_build().get("asset") or "")
    if not asset or os.environ.get("GNOC_IMAGE_BUILD", "").strip().lower() not in ("", "cuda", "vulkan", "cpu"):
        return False
    return not re.search(_sd_wanted(), asset)


_SD_HELP: dict[str, str] = {}


def sd_supports(exe, text):
    """True when this sd-cli's --help mentions `text` (a flag, or a value such as 'sgm_uniform'). An unknown flag
    makes sd-cli exit before it draws, and the installed build can be older than this code."""
    if not exe:
        return False
    if exe not in _SD_HELP:
        out = ""
        with contextlib.suppress(Exception):
            r = subprocess.run([exe, "--help"], capture_output=True, text=True, errors="replace", timeout=20,
                               env=_sd_env(exe), stdin=subprocess.DEVNULL)
            out = r.stdout + r.stderr
        _SD_HELP[exe] = out
    return bool(re.search(r"(?:^|[\s,\[{])" + re.escape(text) + r"(?=[\s,\]}]|$)", _SD_HELP[exe], re.M))


def _sd_env(exe):
    env = dict(os.environ)
    if os.name != "nt":
        d = os.path.dirname(exe)
        env["LD_LIBRARY_PATH"] = d + (os.pathsep + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    return env


def install_sd(progress=None, build=None):
    """Download the stable-diffusion.cpp build for this computer, checked against GitHub's published checksum."""
    wanted = _sd_wanted(build)
    rels = _json(f"https://api.github.com/repos/{SD_REPO}/releases?per_page=60")
    rel, asset = _sd_find(rels if isinstance(rels, list) else [], wanted)
    if not asset:
        why = (f" (this system has glibc {'.'.join(map(str, _glibc()))}; the builds need a newer one)"
               if sys.platform.startswith("linux") else "")
        raise EngineError(f"no stable-diffusion.cpp build for this computer{why}", 404)
    tag = rel["tag_name"]
    dest = os.path.join(SD_HOME, tag + ("-cuda" if "cuda" in asset["name"] else ""))
    arc = os.path.join(SD_HOME, asset["name"])
    sha = (asset.get("digest") or "").partition("sha256:")[2] or None
    fetch(asset["browser_download_url"], arc, asset.get("size") or 0, sha, progress, asset["name"])
    _unpack(arc, dest, asset["name"])
    os.remove(arc)
    names = ("sd-cli.exe", "sd.exe") if os.name == "nt" else ("sd-cli", "sd")
    exe = next((os.path.join(d, f) for name in names for d, _s, fs in os.walk(dest) for f in fs if f == name), None)
    if not exe:
        raise EngineError(f"{asset['name']} has no {names[0]} in it", 502)
    os.chmod(exe, 0o755)
    if "cuda" in asset["name"]:
        # the CUDA build needs the CUDA runtime and cuBLAS, published beside it as one archive per release; Windows
        # loads a DLL from the exe's own folder, so they go there
        rt = next((a for a in rel.get("assets") or []
                   if re.match(r"^cudart-sd-bin-win-cu12-x64\.zip$", a.get("name") or "")), None)
        if not rt:
            raise EngineError(f"stable-diffusion.cpp {tag} has no CUDA runtime archive", 404)
        rt_arc = os.path.join(SD_HOME, rt["name"])
        fetch(rt["browser_download_url"], rt_arc, rt.get("size") or 0,
              (rt.get("digest") or "").partition("sha256:")[2] or None, progress, rt["name"])
        _unpack(rt_arc, os.path.join(dest, "cudart"), rt["name"])
        os.remove(rt_arc)
        for d, _s, fs in os.walk(os.path.join(dest, "cudart")):
            for f in fs:
                if f.lower().endswith(".dll"):
                    os.replace(os.path.join(d, f), os.path.join(os.path.dirname(exe), f))
    _write_json(os.path.join(SD_HOME, "current.json"), {"exe": exe, "tag": tag, "asset": asset["name"],
                                                        "installed_at": _now().isoformat()})
    for d in os.listdir(SD_HOME):
        # the build this one replaced (Vulkan before CUDA was chosen, or the reverse): a running sd-cli keeps its
        # files open on Windows, so whatever cannot go now goes with the next install
        if os.path.join(SD_HOME, d) != dest and os.path.isdir(os.path.join(SD_HOME, d)):
            shutil.rmtree(os.path.join(SD_HOME, d), ignore_errors=True)
    return {"exe": exe, "tag": tag}


def _hf_file(repo, path):
    """(url, size, sha256) of one file in a Hugging Face repo, from its tree listing."""
    rows = _json(f"https://huggingface.co/api/models/{repo}/tree/main")
    row = next((r for r in rows or [] if isinstance(r, dict) and r.get("path") == path), None)
    if not row:
        raise EngineError(f"{repo} has no {path}", 404)
    return (f"https://huggingface.co/{repo}/resolve/main/{urllib.parse.quote(path)}", int(row.get("size") or 0),
            (row.get("lfs") or {}).get("oid") or None)


def image_files(name, fast=False):
    m = IMAGE_MODELS[name]
    out = {"model": os.path.join(IMAGE_DIR, m["file"])}
    if m.get("vae"):
        out["vae"] = os.path.join(IMAGE_DIR, m["vae"][1])
    if fast and m.get("fast"):
        out["lora"] = os.path.join(IMAGE_DIR, "lora", m["fast"]["lora"][2])
    return out


def image_ready(name=None):
    return bool(sd_path()) and all(os.path.isfile(p) for p in image_files(name or pick_image_model()).values())


def pull_image_model(name, progress=None, fast=False):
    m = IMAGE_MODELS[name]
    files = image_files(name, fast)
    wanted = [(m["repo"], m["file"], files["model"])]
    if m.get("vae"):
        wanted.append((m["vae"][0], m["vae"][1], files["vae"]))
    if fast and m.get("fast"):
        wanted.append((m["fast"]["lora"][0], m["fast"]["lora"][1], files["lora"]))
    for repo, path, dest in wanted:
        if os.path.isfile(dest):
            continue
        url, size, sha = _hf_file(repo, path)
        fetch(url, dest, size, sha, progress, os.path.basename(dest))
    return files


def image_quality(asked=None):
    """'fast' (the speed-up LoRA, a few steps) or 'full' (the base model's own steps): the request, else
    GNOC_IMAGE_QUALITY, else fast."""
    for v in (asked, os.environ.get("GNOC_IMAGE_QUALITY")):
        v = str(v or "").strip().lower()
        if v in ("fast", "full"):
            return v
    return "fast"


def image_need_mib(files, w, h):
    """GPU memory one picture takes, roughly: the weights, plus working memory that grows with the picture (the VAE
    decode of a 1024x1024 SDXL image is the peak). Over-asking only unloads an idle chat model; under-asking spills
    into shared memory, which on Windows is many times slower without any error."""
    weights = 0
    for p in files.values():
        with contextlib.suppress(OSError):
            weights += os.path.getsize(p)
    return (weights >> 20) + 1024 + int(2048 * w * h / (1024 * 1024))


def _free_gpu(need_mib=None, wait=10.0):
    """Unload the idle chat models only when the card lacks room for the picture (the next chat message loads them
    again, which for a large model costs longer than the picture). -> (free MiB or None, unloaded any)."""
    free = free_vram_mib()
    if need_mib and free is not None and free >= need_mib:
        return free, False
    if free is None and need_mib:
        # how much is free cannot be read (an AMD card without sysfs): unload only when what is loaded and the
        # picture clearly do not fit together on the card; unknown, the chat models stay (each reload of a big one
        # costs more than the picture would)
        total = gpu()[1] >> 20
        loaded = sum(r.size_vram() for r in POOL.ps()) >> 20
        if not total or loaded + need_mib <= total:
            return None, False
    stopped = False
    with contextlib.suppress(Exception):
        with POOL.cv:
            for k, r in list(POOL.runners.items()):
                if r.active == 0:
                    POOL._retire(POOL.runners.pop(k), "a picture needs the GPU memory")
                    stopped = True
            POOL.cv.notify_all()
    if stopped:
        POOL.settle()
    if stopped and need_mib and free is not None:
        # the driver gives memory back a moment after the process exits
        until = time.monotonic() + wait
        while time.monotonic() < until:
            free = free_vram_mib()
            if free is None or free >= need_mib:
                break
            time.sleep(0.5)
    return (free_vram_mib() if stopped else free), stopped


def _dims(v, default):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(256, min(1536, (v // 64) * 64))


def _sd_ensure(say, progress):
    """The sd-cli to run, installing (or replacing a stale) build first. A failed replacement keeps the old one."""
    if not sd_path():
        say({"status": "installing stable-diffusion.cpp (once)"})
        install_sd(progress)
    elif sd_build_stale():
        say({"status": f"installing the {_sd_build_choice()} build of stable-diffusion.cpp (once)"})
        try:
            install_sd(progress)
        except (EngineError, OSError) as e:
            say({"status": f"kept the installed build ({str(e)[:120]})"})
    return sd_path()


def make_image(prompt, negative="", width=None, height=None, steps=None, seed=-1, model=None, progress=None,
               quality=None):
    """One PNG for prompt. Installs stable-diffusion.cpp and the image model on first use. -> (png bytes, info).
    quality 'fast' (default) draws with the model's speed-up LoRA in a few steps; 'full' with its own steps."""
    # a LoRA tag typed into the prompt would load whatever file it names from the LoRA folder
    prompt = re.sub(r"<lora:[^>]*>", "", str(prompt or "")).strip()
    if not prompt:
        raise EngineError("an image needs a prompt", 400)
    name = model if model in IMAGE_MODELS else pick_image_model()
    m = IMAGE_MODELS[name]
    say = progress or (lambda row: None)
    exe = _sd_ensure(say, progress)
    fast = m.get("fast") if image_quality(quality) == "fast" else None
    if fast and not (sd_supports(exe, "--lora-model-dir") and sd_supports(exe, "--sampling-method")
                     and (not fast["scheduler"] or sd_supports(exe, fast["scheduler"]))):
        fast = None      # a build too old for the sampler the LoRA needs: the full steps still draw it right
    files = image_files(name, bool(fast))
    if not all(os.path.isfile(p) for p in files.values()):
        say({"status": f"downloading {m['label']} ({m['licence']}), once"})
        try:
            files = pull_image_model(name, progress, bool(fast))
        except (EngineError, OSError):
            if not fast:
                raise
            fast = None  # the speed-up LoRA could not be fetched: draw with the base model's own steps
            files = image_files(name)
            if not all(os.path.isfile(p) for p in files.values()):
                files = pull_image_model(name, progress)
    w, h = _dims(width, m["width"]), _dims(height, m["height"])
    try:
        # the shape he asked for, before the 1536 cap: 1920x1080 capped to 1536x1024 is 3:2, and a 16:9 desktop
        # wallpaper came back 768x512 (image drive batch 4). Scale the asked shape; cap the size after.
        rw, rh = max(64, int(width)), max(64, int(height))
        if max(rw, rh) > 1536:
            k0 = 1536 / max(rw, rh)
            w, h = _dims(rw * k0, w), _dims(rh * k0, h)
    except (TypeError, ValueError):
        pass
    if name == "sd15" and max(w, h) / min(w, h) < 1.3:
        if max(w, h) > 768:   # near-square: 768 a side drew well in the image drive
            k = 768 / max(w, h)
            w, h = _dims(w * k, 512), _dims(h * k, 512)
    elif name == "sd15" and min(w, h) > 512:
        # SD 1.5 is trained at 512: a short side much over that draws its subject twice. Same shape, short side 512,
        # long side at most 1024 (a landscape was 768x384 when the LONG side was held to 768: image drive).
        k = 512 / min(w, h)
        w, h = _dims(w * k, 512), _dims(h * k, 512)
        if max(w, h) > 1024:
            k2 = 1024 / max(w, h)
            w, h = _dims(w * k2, 512), _dims(h * k2, 512)
    n = max(1, min(60, int(steps or m["steps"])))
    if fast:
        n = fast["steps"]   # a distilled LoRA is trained for its own step count: more add no detail, fewer smear it
    try:
        s = int(seed)
    except (TypeError, ValueError):
        s = -1
    need = image_need_mib(files, w, h)
    free, unloaded = _free_gpu(need)
    # still short after the idle chat models left (another program holds the card): weights in RAM and the VAE in
    # tiles from the first try, not after a failed load
    tight = free is not None and free < need
    out = os.path.join(SD_HOME, f"out-{os.getpid()}-{threading.get_ident()}.png")
    text = prompt + (f"<lora:{os.path.splitext(os.path.basename(files['lora']))[0]}:1>" if fast else "")
    base = [exe, "-m", files["model"], "-p", text, "-n", str(negative or ""), "-W", str(w), "-H", str(h),
            "--steps", str(n), "--cfg-scale", str(fast["cfg"] if fast else m["cfg"]), "-s", str(s), "-o", out]
    if files.get("vae"):
        base += ["--vae", files["vae"]]
    if fast:
        base += ["--lora-model-dir", os.path.dirname(files["lora"]), "--sampling-method", fast["sampler"]]
        if fast["scheduler"]:
            base += ["--scheduler", fast["scheduler"]]
    if not sd_supports(exe, "--attn-type") and sd_supports(exe, "--diffusion-fa"):
        # builds before --attn-type (whose default, auto, picks flash attention itself) left it off: on, it is faster
        # and takes less memory in the UNet
        base += ["--diffusion-fa"]
    env = _sd_env(exe)
    label = m["label"] + (f" + {fast['label']}" if fast else "")
    say({"status": f"drawing {w}x{h} with {label}, {n} steps"})
    t0 = time.time()
    tail = ""
    small = ["--vae-tiling", "--offload-to-cpu"]   # a card too small: weights in RAM, the VAE in tiles
    for extra in ([small] if tight else [[], small]):
        with contextlib.suppress(OSError):
            os.remove(out)
        r = subprocess.run(base + extra, capture_output=True, text=True, errors="replace", env=env,
                           timeout=float(os.environ.get("GNOC_IMAGE_TIMEOUT", "1800")))
        tail = (r.stdout + r.stderr)[-600:]
        if "cuda" in str(sd_build().get("asset") or "") and \
                any(x in (r.stdout + r.stderr).lower() for x in _SD_CUDA_FAIL):
            # the CUDA build ran on the CPU or not at all: the next picture installs the Vulkan build
            with contextlib.suppress(OSError):
                os.makedirs(SD_HOME, exist_ok=True)
                with open(SD_CUDA_FAILED, "w") as f:
                    f.write(tail)
        if r.returncode == 0 and os.path.isfile(out) and os.path.getsize(out) > 0:
            if fast and any(x in (r.stdout + r.stderr).lower() for x in _SD_LORA_FAIL):
                say({"status": f"the {fast['label']} LoRA did not load; drawing with the full steps"})
                with contextlib.suppress(OSError):
                    os.remove(out)
                return make_image(prompt, negative, width, height, steps, seed, model, progress, "full")
            tight = tight or extra == small
            break
    else:
        raise EngineError("stable-diffusion.cpp made no image: " + tail.strip().splitlines()[-1:][0]
                          if tail.strip() else "stable-diffusion.cpp made no image", 500)
    with open(out, "rb") as f:
        png = f.read()
    with contextlib.suppress(OSError):
        os.remove(out)
    return png, {"model": name, "label": label, "width": w, "height": h, "steps": n, "seed": s,
                 "quality": "fast" if fast else "full", "build": str(sd_build().get("asset") or ""),
                 "chat_model_unloaded": unloaded, "offloaded": tight, "seconds": round(time.time() - t0, 1)}


# ------------------------------------------------------------------ runners
def keep_alive_secs(v, default=None):
    """Ollama's keep_alive: seconds as a number, or '30m' / '1h30m' / '45s'; negative = for ever."""
    if v is None or v == "":
        return keep_alive_secs(os.environ.get("GNOC_ENGINE_KEEP_ALIVE", "5m"), 300) if default is None else default
    if isinstance(v, bool):
        return 300
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().lower()
    with contextlib.suppress(ValueError):
        return float(s)
    total, hit = 0.0, False
    for num, unit in re.findall(r"(-?\d+(?:\.\d+)?)(ms|h|m|s)", s):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": .001}[unit]
        hit = True
    return total if hit else (300 if default is None else default)


_POOLING = {}


def pooling_type(man):
    """How a stored model pools its vectors: llama.cpp's pooling_type (1 mean, 2 cls, 3 last, 4 rank), or None.
    The manifest written since 1.9.0 carries it; an older one is read from the file once."""
    info = man.get("info") or {}
    p = info.get("pooling")
    if isinstance(p, int) and not isinstance(p, bool):
        return p
    path = blob_path(str(man.get("model") or ""))
    try:
        key = (path, os.stat(path).st_mtime_ns)
    except OSError:
        return None
    if key not in _POOLING:
        try:
            md = gguf_meta(path, limit=64)
            arch = str(md.get("general.architecture") or "")
            got = md.get(arch + ".pooling_type")
            _POOLING[key] = got if isinstance(got, int) and not isinstance(got, bool) else None
        except (OSError, ValueError, struct.error):
            _POOLING[key] = None
    return _POOLING[key]


def is_reranker(man):
    """True for a reranker (cross-encoder) model: it scores query-document pairs, it neither chats nor embeds."""
    info = man.get("info") or {}
    caps = info.get("capabilities") or []
    if "rerank" in caps:
        return True
    # A reranker stored before 1.9.0 was recorded as an embedding model; rank pooling (4) tells it apart.
    return "embedding" in caps and pooling_type(man) == 4


def is_embedder(man):
    info = man.get("info") or {}
    caps = info.get("capabilities") or []
    return "embedding" in caps and not is_reranker(man)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------------------------ what earlier loads taught
# llama.cpp tries a dozen splits before it loads a model bigger than the GPU: 5.2 s of a 19 s load on an RX 7700S,
# with the same answer every time (2026-12-29). The answer is kept, with the free GPU memory it was worked out for.
_OFF = ("0", "off", "no", "false")
_LOADS_LOCK = threading.Lock()
FIT_LESS_MIB, FIT_MORE_MIB, FIT_KEPT = 96, 600, 4   # less free than then: it may not fit. Much more: a better split does
_FIT_SET = re.compile(r"set ngl_per_device\[0\]\.\(n_layer, n_part, overflow_type\)=\((\d+), (\d+), (\w+)\), "
                      r"id_dense_start=0\b")
_FIT_SAID = re.compile(r": (\d+) layers \((\d+) overflowing\)")
_FIT_PART = {"ATTN": "ffn_(up|gate|gate_up|down).*", "UP": "ffn_(gate|gate_up|down).*"}   # llama.cpp's own patterns
LOADING_NOW: dict = {}     # {model: the Runner starting it}, for ps()


def _loads_file():
    return os.path.join(HOME, "loads.json")


def _loads():
    try:
        with open(_loads_file()) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {k: d[k] if isinstance(d, dict) and isinstance(d.get(k), dict) else {} for k in ("fit", "seconds")}


def _loads_change(change):
    """change(d) on what is kept, written whole. Quiet: without it a load only takes longer."""
    with _LOADS_LOCK, contextlib.suppress(OSError):
        d = _loads()
        change(d)
        os.makedirs(HOME, exist_ok=True)
        tmp = f"{_loads_file()}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, _loads_file())


def fit_from_log(log):
    """The llama-server arguments for the split its own fit chose, from its log, or None when this is not the one
    shape handled here: one GPU, every layer on it, the experts of the last layers in RAM."""
    chose, said = _FIT_SET.findall(log), _FIT_SAID.findall(log)
    ngl = re.search(r"offloaded (\d+)/\d+ layers to GPU", log)
    if not chose or not said or not ngl or re.search(r"ngl_per_device\[[1-9]", log):
        return None
    n, part, kind = int(chose[-1][0]), int(chose[-1][1]), chose[-1][2]
    if kind not in _FIT_PART or not 0 < part <= n or (str(n), str(part)) != said[-1]:
        return None
    rest = r"ffn_(up|down|gate_up|gate)_(ch|)exps"
    ot = [f"blk\\.{i}\\.{_FIT_PART[kind] if i == n - part else rest}=CPU" for i in range(n - part, n)]
    return ["-ngl", ngl[1], "-ot", ",".join(ot)]


LOAD_STAGES = (("common_params_fit_impl", "fitting it to the graphics card"), ("load_tensors:", "reading its weights"),
               ("warming up", "warming up"), ("load_hparams: projector", "loading the part that reads images"))


class Runner:
    """One llama-server process serving one model at one context size."""

    def __init__(self, man, ctx, embed=False, auto=False):
        self.name, self.man, self.ctx, self.embed = man["name"], man, ctx, embed
        self.rerank = is_reranker(man)   # a reranker runs as a vector runner with --reranking, not --embeddings
        self.auto = auto   # the window is llama.cpp's fit to the GPU (-c 0); self.ctx is learned once it loads
        self.digest = man.get("digest")
        self.hw = _hw(man)
        self.port = _free_port()
        self.active = 0
        self.used = time.time()
        self.expires = time.time() + 300
        self.loaded_in = 0.0
        self.log = os.path.join(runners_dir(), re.sub(r"[^\w.-]+", "_", self.name)[-80:] + ".log")
        self.proc = None

    def _slots(self, exe):
        """Requests this runner answers at once: 1 for vectors, and on a build without --kv-unified (plain -np N
        would split the window between the slots), else parallel_choice(). With -kvu the slots share the one
        window: a request alone still gets all of it, and several decode together."""
        self.parallel = 1
        if getattr(self, "embed", False) or not server_supports(exe, "--kv-unified"):
            return 1
        self.parallel = parallel_choice()
        return self.parallel

    def _command(self, exe):
        """The llama-server command line for this model: the whole window (shared by the slots when the build has
        unified KV), no web page, no network."""
        free = free_vram_mib() if not getattr(self, "cpu_only", False) else None
        free_b = (free << 20) if free is not None else gpu()[1]
        auto, size, kv, spill = getattr(self, "auto", False), int(self.man.get("size") or 0), [], False
        if not getattr(self, "cpu_only", False):
            # the cache at the smallest window this runner gets: auto never goes under AUTO_MIN (or the model's own).
            # A runner for vectors too: qwen3:8b asked for them projected 10.2 GB with its f16 cache on 7.4 GB free
            # and ran partly on the CPU (live check 2026-12-19); a q8_0 cache changes vectors by a rounding error
            trained = int((self.man.get("info") or {}).get("context_length") or 0)
            ctx, full = (AUTO_MIN, KV_FULL_WINDOW) if auto else (self.ctx, self.ctx)
            if trained:
                ctx, full = min(ctx, trained), min(full, trained)
            kv = overflow_args(exe, size, free_b, kv_bytes=kv_cache_bytes(self.man, full) if free_b else 0)
            need = kv_cache_bytes(self.man, ctx) if free_b else 0
            if kv:                        # f16 is 16 bits a value, q8_0 8.5 and q4_0 4.5 with their scales
                need = int(need * (4.5 if "q4_0" in kv else 8.5) / 16)
            spill = spills(size, free_b, need)
        self.spill = spill
        self.margin = FIT_MARGIN if getattr(self, "wide_margin", False) else fit_margin(spill)
        win = (["-c", "0", "--fit-target", str(self.margin), "--fit-ctx", str(AUTO_MIN)] if auto else
               ["-c", str(self.ctx)] + (["--fit-target", str(self.margin)]
                                        if self.margin != 1024 and server_supports(exe, "--fit-target") else []))
        slots = self._slots(exe)
        cmd = [exe, "-m", blob_path(self.man["model"]), "--host", "127.0.0.1", "--port", str(self.port),
               *win, "-np", str(slots), *(["-kvu"] if slots > 1 else []),
               "--no-webui", "--offline", "--jinja", "-lv", "4",
               # prompt batch 512, as Ollama runs it: 2048 was ~2-4% slower on long prompts on an RX 7700S (Vulkan),
               # and 1024/2048 micro-batches slower still (engine QAQC against Ollama, 2026-11-23)
               *self._batch_args()]
        if self.man.get("mmproj") and not self.text_only():
            cmd += ["--mmproj", blob_path(self.man["mmproj"])] + mmproj_offload_args(exe, self.man, free_b)
        if self.man.get("ple") and server_supports(exe, "--ple"):
            # a build without the flag does not know the architecture either: it says so, and a newer one is fetched
            cmd += ["--ple", blob_path(self.man["ple"])]
        cmd += kv
        if not self.embed:
            cmd += disk_cache_args(exe)
        if SPEC.lower() not in ("", "none", "off", "0") and not getattr(self, "embed", False) \
                and server_supports(exe, "--spec-type") and server_supports(exe, SPEC):
            cmd += ["--spec-type", SPEC]
        if self.embed:
            if getattr(self, "rerank", False):
                # A reranker serves /v1/rerank only when llama-server is started for reranking. Recent builds
                # turn the endpoint and rank pooling on with --reranking; an older build needs the embedding
                # server with rank pooling stated.
                cmd += (["--reranking"] if server_supports(exe, "--reranking")
                        else ["--embeddings", "--pooling", "rank"])
            else:
                # llama-server gives vectors only when started for it. A chat model started this way still chats,
                # and needs to be told how to pool; an embedding model carries its own pooling.
                cmd += ["--embeddings"] + ([] if is_embedder(self.man) else ["--pooling", "mean"])
        if getattr(self, "cpu_only", False) or soft_gpu_marked():
            # Vulkan's only device here is llvmpipe, a software rasteriser on the CPU: llama.cpp's own CPU backend is
            # far faster than "offloading" to it (GreyNOC 2026-11-23: "the models are automatically using cpu instead
            # of gpu on user computers")
            cmd += ["--device", "none"]
        for k, v in sorted(getattr(self, "hw", {}).items()):
            if k == "num_gpu" and getattr(self, "cpu_only", False):
                continue
            cmd += [_HW_OPT[k], str(v)]
        return cmd + shlex.split(os.environ.get("GNOC_ENGINE_ARGS", ""))

    def _batch_args(self):
        """-b for a chat runner. An embedding runner takes each input in ONE batch, so its batch (and micro-batch)
        is the longest input it accepts: with 512, a 400-word chunk from a document search failed with "input (1490
        tokens) is too large to process" (engine QAQC 2026-12-19)."""
        if not getattr(self, "embed", False):
            n = os.environ.get("GNOC_ENGINE_BATCH")
            if not n and getattr(self, "spill", False) and is_moe(self.man):
                # Experts in RAM are copied to the GPU for every micro-batch of the prompt, so fewer and bigger ones win:
                # Qwen3 30B-A3B on an RX 7700S read a prompt at 333 tokens/s with 512, 456 with 1024 and 620 with
                # 2048, and wrote at the same speed. llama.cpp's MoE expert cache wrote 20% slower there (2026-12-27).
                return ["-b", str(MOE_BATCH), "-ub", str(MOE_BATCH)]
            return ["-b", n or "512"]
        self.batch = max(512, min(int(self.ctx or EMBED_BATCH), EMBED_BATCH))
        return ["-b", str(self.batch), "-ub", str(self.batch)]

    def _fit_key(self, cmd):
        """What the split depends on besides free memory: the build, the model and every argument but the port."""
        i = cmd.index("--port")
        return hashlib.sha256("\0".join([str(gpu()), *cmd[:i], *cmd[i + 2:]]).encode()).hexdigest()[:24]

    def _known_fit(self, cmd):
        """cmd with the split that worked last time in place of llama.cpp's search for one, or cmd as it is."""
        self.fit_used, self.fit_key, self.fit_free = None, "", None
        if getattr(self, "no_known_fit", False) or getattr(self, "cpu_only", False) or "num_gpu" in self.hw \
                or os.environ.get("GNOC_ENGINE_ARGS") or not server_supports(cmd[0], "--fit-target") \
                or os.environ.get("GNOC_ENGINE_FIT_MEMORY", "1").strip().lower() in _OFF:
            return cmd
        free = free_vram_mib()
        if free is None:
            return cmd
        self.fit_key, self.fit_free = self._fit_key(cmd), free
        rows = _loads()["fit"].get(self.fit_key)
        try:
            fits = [r for r in rows or [] if -FIT_LESS_MIB <= free - int(r["free"]) <= FIT_MORE_MIB
                    and int(r["ctx"]) > 0 and int(r["gpu"]) > 0 and all(isinstance(a, str) for a in r["args"])]
            row = max(fits, key=lambda r: int(r["free"]))
        except (TypeError, ValueError, KeyError):   # nothing kept that suits, or a damaged file
            return cmd
        out, skip = [], False
        for i, a in enumerate(cmd):
            if skip:
                skip = False
            elif a in ("--fit-target", "--fit-ctx"):
                skip = True
            else:
                out.append(str(row["ctx"]) if i and cmd[i - 1] == "-c" else a)
        self.fit_used = row
        return out + list(row["args"]) + ["--fit", "off"]

    def forget_fit(self):
        key, used = getattr(self, "fit_key", ""), getattr(self, "fit_used", None)
        if key and used:
            _loads_change(lambda d: d["fit"].update({key: [r for r in d["fit"].get(key) or [] if r != used]}))

    def _learn_load(self):
        """After a load that worked: how long it took, and the split to use next time."""
        key, head = getattr(self, "fit_key", ""), self._log_head()
        on_gpu = (placement(head) or (0, 0))[0]
        used = getattr(self, "fit_used", None)
        if used and abs(on_gpu - int(used["gpu"])) > 0.02 * int(used["gpu"]):
            self.forget_fit()          # this build places it differently: let it work the split out again
        args = fit_from_log(head) if key and not used and on_gpu else None
        row = {"free": self.fit_free, "ctx": self.ctx, "gpu": on_gpu, "args": args} if args else None

        def change(d):
            d["seconds"][self.name] = round(self.loaded_in, 1)
            if row:
                d["fit"][key] = ([r for r in d["fit"].get(key) or [] if r.get("free") != row["free"]] + [row])[-FIT_KEPT:]
                for old in list(d["fit"])[:-40]:
                    del d["fit"][old]
        _loads_change(change)

    def load_progress(self):
        """{'stage', 'seconds', 'expect'} of the load in progress; expect is how long the last one took, or 0."""
        head = self._log_head() if self.proc else ""     # until it is started the log is the last load's
        at, stage = max(((head.rfind(mark), text) for mark, text in LOAD_STAGES), default=(-1, ""))
        return {"name": shown(self.name), "stage": stage if at >= 0 else "starting",
                "seconds": round(time.time() - getattr(self, "began", time.time()), 1),
                "expect": getattr(self, "expect", 0)}

    def _healthy(self):
        with contextlib.suppress(OSError, http.client.HTTPException):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                c.request("GET", "/health")
                return c.getresponse().status == 200
            finally:
                c.close()
        return False

    def start(self):
        """Start llama-server and wait until the model is loaded. Raises when it exits or takes too long."""
        self.began = getattr(self, "began", None) or time.time()
        with contextlib.suppress(TypeError, ValueError):
            self.expect = float(_loads()["seconds"].get(self.name) or 0)
        LOADING_NOW[self.name] = self
        try:
            return self._start_server()
        finally:
            if LOADING_NOW.get(self.name) is self:
                LOADING_NOW.pop(self.name, None)

    def _start_server(self):
        exe = server_path()
        if not exe:
            raise EngineError("llama.cpp is not installed: run  gnoc engine install", 503)
        cmd = self._known_fit(self._command(exe))
        self.disk_cache = "--cache-disk" in cmd
        if not self.embed:
            tidy_disk_cache(self.disk_cache)
        os.makedirs(os.path.dirname(self.log), exist_ok=True)
        t0 = time.time()
        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = os.pathsep.join(_lib_dirs(exe) + ([env["LD_LIBRARY_PATH"]]
                                                               if env.get("LD_LIBRARY_PATH") else []))
        with open(self.log, "wb") as lf:
            lf.write((" ".join(shlex.quote(c) for c in cmd) + "\n").encode())
            lf.flush()
            self.proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
        with contextlib.suppress(OSError):
            with open(self.log + ".pid", "w") as pf:     # for stop_orphans(), should this server be killed
                json.dump({"pid": self.proc.pid, "port": self.port}, pf)
        while True:
            if self.proc.poll() is not None:
                if re.search(r"(?i)couldn't bind|address already in use|failed to bind", self._log_end()) and \
                        not getattr(self, "_port_retry", False):
                    # the free port found a moment before was taken in between (another runner, another program)
                    self._port_retry = True
                    self.port = _free_port()
                    return self.start()
                raise EngineError(f"llama-server exited while loading {self.name}: {self.failure_text()}"
                                  + self._format_hint(), 500)
            if self._healthy():
                break
            if time.time() - t0 > LOAD_TIMEOUT:
                self.stop()
                raise EngineError(f"{self.name} did not finish loading in {LOAD_TIMEOUT:.0f}s: {self.log_tail()}", 504)
            time.sleep(0.15)
        self.loaded_in = time.time() - t0
        if not getattr(self, "cpu_only", False) and self.on_llvmpipe():
            print(f"gnoc-engine: {self.name}: Vulkan has no GPU driver here (llvmpipe, a CPU software driver); "
                  "restarting it on llama.cpp's faster CPU backend", flush=True)
            mark_soft_gpu(self.log)
            self.stop()
            self.cpu_only = True
            self.auto = False
            self.ctx = max(self.ctx, DEFAULT_CTX)
            self.port = _free_port()
            return self.start()
        if getattr(self, "auto", False):
            got = self.live_ctx()
            if got:
                self.ctx = got
            if self.ctx > AUTO_MAX:
                # a big card fits more than any prompt here needs: a fixed window keeps the rest of it free
                self.stop()
                self.auto, self.ctx, self.port = False, AUTO_MAX, _free_port()
                return self.start()
        self._learn_load()
        return self

    def live_ctx(self):
        """The window llama-server really has (with -c 0 its fit chose it): /props, else its log. 0 if unknown."""
        with contextlib.suppress(OSError, ValueError, http.client.HTTPException, TypeError):
            c = self.conn(5)
            try:
                c.request("GET", "/props")
                d = json.loads(c.getresponse().read())
            finally:
                c.close()
            n = int((d.get("default_generation_settings") or {}).get("n_ctx") or d.get("n_ctx") or 0)
            if n:
                return n
        m = re.findall(r"n_ctx_seq\s+=\s+(\d+)", self._log_head()) or re.findall(r"n_ctx\s+=\s+(\d+)", self._log_head())
        return int(m[-1]) if m else 0

    def _format_hint(self):
        """A model from Ollama's own library can be in a format only Ollama reads (qwen2.5vl:7b was): say what to
        do instead of leaving a bare 'failed to load model'."""
        src = str(self.man.get("source") or "")
        if src.startswith("ollama:") or not src.startswith(("hf.co/", "http", "/")):
            return _say("  (this copy came from Ollama's library, and some of those are in a format only Ollama "
                        "reads: pull a GGUF build of the model from Hugging Face instead, gnoc engine pull "
                        "<owner/repo>)")
        return ""

    def text_only(self):
        """True when this runner loads the model without its vision projector: the projector failed to load with
        this llama.cpp build (see Pool._start), here or on an earlier load."""
        return bool(getattr(self, "no_mmproj", False)) or (
            bool(self.man.get("mmproj")) and _projector_bad(self.man.get("mmproj")))

    def failure(self):
        """Why llama-server stopped while loading, from its log: (too_new, projector), see load_failure()."""
        return load_failure(self._log_head() + "\n" + self._log_end())

    def _log_end(self):
        try:
            with open(self.log, "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 20000))
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def failure_text(self):
        """The log's own reason for the failed load, short enough to survive a cut to one line: the error lines
        without llama.cpp's timestamp prefixes, the model's file paths shortened. gnoc chat printed 160 characters
        of the old text, and its 'E mtmd...' prefixes and blob paths pushed the reason ('unknown projector type:
        muse-glimmer-1.5') out of the window (2026-12-19)."""
        tail = self.log_tail()
        for rel, word in ((self.man.get("model"), "the model file"), (self.man.get("mmproj"), "its vision file"),
                          (self.man.get("ple"), "its engram table")):
            if rel:
                tail = tail.replace(f"'{blob_path(rel)}'", word).replace(blob_path(rel), word)
        return tail

    def log_tail(self, n=3):
        try:
            with open(self.log, errors="replace") as f:
                lines = [_LLAMA_PREFIX.sub("", ln).strip() for ln in f.read()[-4000:].splitlines() if ln.strip()]
            bad = [ln for ln in lines if re.search(r"(?i)error|failed|unable|cannot|invalid|unknown", ln)]
            # the first error is the cause; "exiting due to model loading error" after it only repeats that it failed
            # and so do "failed to load model" from each caller on the way out: three of them filled the message, and
            # the line before them ("tensor 'per_layer_token_embd.weight' not found") never showed (2026-12-24)
            bad = [ln for ln in bad if not _LOAD_ECHO.search(ln)] or bad
            return " | ".join(list(dict.fromkeys(bad or lines))[-n:])[:500]
        except OSError:
            return ""

    def _log_head(self):
        try:
            with open(self.log, errors="replace") as f:
                return f.read(300000)
        except OSError:
            return ""

    def on_llvmpipe(self):
        """True when this runner's Vulkan device is llvmpipe (the model 'offloaded' to a CPU software driver)."""
        head = self._log_head().lower()
        return "llvmpipe" in head and "using device" in head and "vulkan" in head

    def gpu_device(self):
        """The GPU this runner really uses ('AMD Radeon RX 7700S'), or '' when it found none. llama.cpp logs
        'offloaded 33/33 layers to GPU' even when Vulkan said 'No devices found' and every layer is on the CPU, so
        the layer count alone reported a CPU-only model as all on the GPU (engine QAQC, 2026-11-23)."""
        import re as _re
        head = self._log_head()
        m = _re.search(r"using device \S+ \(([^)]*)\)", head)
        if m and "llvmpipe" not in m.group(1).lower():
            return m.group(1)
        return ""

    def on_cpu(self):
        """True when no real GPU serves this runner (no device found, llvmpipe, or --device none)."""
        if getattr(self, "cpu_only", False):
            return True
        head = self._log_head()
        if not head or "load_tensors" not in head:
            return False   # still loading: unknown is not CPU
        low = head.lower()
        if self.on_llvmpipe():
            return True
        # explicit signs only: an older build may not log "using device", and silence is not the CPU
        no_dev = any(s in low for s in ("ggml_vulkan: no devices found", "no cuda-capable device",
                                        "ggml_cuda_init: failed", "cuda driver version is insufficient"))
        return no_dev and not self.gpu_device()

    def gpu_short(self):
        """MiB of GPU memory this runner wanted when it loaded with layers left on the CPU for lack of room, else 0
        (a model that does not fit the card at all, or a CPU-only build, is not 'short': nothing frees up for it)."""
        try:
            with open(self.log, errors="replace") as f:
                head = f.read(400000)
        except OSError:
            return 0
        off = re.findall(r"offloaded (\d+)/(\d+) layers to GPU", head)
        want = re.findall(r"projected to use (\d+) MiB of device memory vs\. (\d+) MiB of free device memory", head)
        if not off or not want or int(off[-1][0]) >= int(off[-1][1]):
            return 0
        need, free = int(want[0][0]), int(want[0][1])
        total = (gpu()[1] >> 20) or 0
        return need if free < need and (not total or need < total - 512) else 0

    def size_vram(self):
        """Bytes of the model on the GPU: the model buffers llama-server logged, else the layer split
        ('offloaded 29/29 layers'). llvmpipe and --device none are the CPU: 0, whatever the log says."""
        if self.on_cpu():
            return 0
        try:
            with open(self.log, errors="replace") as f:
                head = f.read(400000)
        except OSError:
            head = ""
        got = placement(head)
        if got is not None:
            return got[0]
        m = re.findall(r"offloaded (\d+)/(\d+) layers to GPU", head)
        if not m or not int(m[-1][1]):
            return 0
        return int(self.man.get("size", 0) * int(m[-1][0]) / int(m[-1][1]))

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def halt(self):
        """Ask llama-server to exit, without waiting for it (stop() waits). Once: a second SIGTERM makes it quit on
        the spot, with the conversation it was writing to disk lost."""
        if self.proc and self.proc.poll() is None and getattr(self, "_halted", None) is not self.proc:
            self._halted = self.proc
            with contextlib.suppress(OSError):
                self.proc.terminate()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.halt()
            try:
                self.proc.wait(60 if getattr(self, "disk_cache", False) else 8)   # it may be writing the conversation
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        with contextlib.suppress(OSError):
            os.remove(self.log + ".pid")

    def conn(self, timeout=None):
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)


def stop_orphans():
    """End llama-servers a previous engine left behind (it was killed, or the machine slept through its exit): a
    forgotten runner keeps its model in GPU memory. Only a process that still answers as llama-server on the
    port its pid file names is touched."""
    d = runners_dir()
    try:
        files = [f for f in os.listdir(d) if f.endswith(".pid")]
    except OSError:
        return 0
    n = 0
    for fn in files:
        path = os.path.join(d, fn)
        try:
            with open(path) as f:
                row = json.load(f)
            c = http.client.HTTPConnection("127.0.0.1", int(row["port"]), timeout=2)
            try:
                c.request("GET", "/health")
                is_runner = "llama" in (c.getresponse().getheader("Server") or "").lower()
            finally:
                c.close()
            if is_runner:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/PID", str(int(row["pid"]))], capture_output=True)
                else:
                    os.kill(int(row["pid"]), signal.SIGTERM)
                n += 1
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            pass
        with contextlib.suppress(OSError):
            os.remove(path)
    return n


def _log_line(name, text):
    """One line about model `name`, with the time, in engine.log. Never raises: it is called in the middle of an
    unload, with the pool's lock held."""
    with contextlib.suppress(Exception):
        print(f"{time.strftime('%H:%M:%S')} gnoc-engine: {shown(name)}: {text}", flush=True)


def _log_died(r):
    """r's llama-server is gone and nobody asked it to go: say so with its exit code (a big one as hex, how Windows'
    errors are looked up), and keep its log, which the next load of the model writes over."""
    code = getattr(getattr(r, "proc", None), "returncode", None)
    if isinstance(code, int) and (code > 255 or code < -64):
        code = f"0x{code & 0xffffffff:08X}"
    kept = ""
    with contextlib.suppress(OSError, AttributeError, TypeError):
        os.replace(r.log, r.log + ".died")
        kept = f"; its log is kept: {r.log}.died"
    _log_line(r.name, f"llama-server ended by itself (exit code {code}){kept}")


class Pool:
    """The loaded models. A request takes a runner (loading it, and unloading idle ones to make room), and gives
    it back when its answer is complete; a runner in use is never unloaded under the request using it."""

    def __init__(self):
        self.cv = threading.Condition()
        self.runners = {}
        self.loading = set()
        self.stopping = set()   # runners told to exit, not gone yet (their GPU memory is not free until they are)
        self.drop = set()       # models told to unload while they were still loading
        self.queue = collections.deque()   # requests waiting to load a model, first come first
        self.gpu_tried = {}     # {model: MiB there was for it when it was last loaded again to go on the GPU}
        self.closed = False

    def _retire(self, r, why="asked to"):
        """Unload r. Called with the lock held: it is only told to exit here, and waited for in a thread. Waiting
        under the lock (up to 13 s for a big model) held every other request, an answer's end included."""
        # said every time: a lead that was loaded again in the middle of a chat left nothing to find out why
        # (GreyNOC 2026-12-31, Windows)
        if r.alive():
            _log_line(r.name, f"unloading: {why}")
        else:
            _log_died(r)
        r.halt()
        self.stopping.add(r)

        def wait():
            try:
                r.stop()
            finally:
                with self.cv:
                    self.stopping.discard(r)
                    self.cv.notify_all()
        threading.Thread(target=wait, daemon=True, name=f"stop-{r.name}").start()

    def settle(self, timeout=65.0):    # a runner may take up to 60 s to write its conversation (Runner.stop)
        """Wait (without the lock held) until the runners being unloaded have exited and given their memory back."""
        with self.cv:
            self.cv.wait_for(lambda: not self.stopping, timeout=timeout)

    @staticmethod
    def _serves(r, man, want, embed):
        """True when loaded runner r can answer this request as it is: the same build of the model, at least the
        window asked for (a bigger one serves a smaller request: reloading to shrink it only threw away the prompt
        cache), and vectors if vectors are wanted."""
        return not Pool._differs(r, man, want, embed)

    @staticmethod
    def _differs(r, man, want, embed):
        """What this request needs that r was not loaded with, in words, or ''."""
        if want and want > r.ctx:
            return f"a request asks for a window of {want}, it has {r.ctx}"
        if r.digest != man.get("digest"):
            return "the model's files changed"
        if embed and not r.embed:
            return "a request asks for vectors"
        if getattr(r, "hw", {}) != _hw(man):
            return f"a request asks for other start-up options ({_hw(man)}, it has {getattr(r, 'hw', {})})"
        return ""

    def _make_room(self, wanted="", guest=False):
        """Unload idle models, least recently used first, until one more may load. True when there is room.
        guest: the wanted model loads beside the ones kept for good, which stay. Call with the lock held."""
        kept = [x for x in self.runners.values() if guest and x.expires == float("inf")]
        most = MAX_LOADED + len(kept)
        idle = sorted((x for x in self.runners.values() if x.active == 0 and x not in kept), key=lambda x: x.used)
        while len(self.runners) + len(self.loading) >= most and idle:
            self._retire(self.runners.pop(idle.pop(0).name), f"making room for {shown(wanted) if wanted else 'another model'}")
        return len(self.runners) + len(self.loading) < most

    def _guest(self, name, keep_alive):
        """True when model `name` should load BESIDE a model kept for good, not in its place.

        The user 2026-12-31, Windows: a 4B worker was asked for once, by some program other than the chat, the engine
        unloaded the 35B lead for it, and the next message loaded the lead again. Only another model that is itself to be
        kept (the lead was changed) takes that place. GNOC_ENGINE_MAX_LOADED, when it is set, is kept to exactly; and a
        model this computer cannot hold beside the kept one still takes its place, or it could never answer."""
        if os.environ.get("GNOC_ENGINE_MAX_LOADED") or keep_alive_secs(keep_alive) < 0:
            return False
        key = canon(name)
        end = time.time() + LOAD_TIMEOUT
        with self.cv:
            # a model still loading (the lead, as a chat opens) may be one to keep: known once it is in
            while self.loading - {key} and key not in self.runners and not self.closed and time.time() < end:
                self.cv.wait(timeout=5)
            if key in self.runners or not any(r.expires == float("inf") for r in self.runners.values()):
                return False
        size = int((need(name) or {}).get("size") or 0)
        return not memory_refusal(shown(key), size, (free_vram_mib() or 0) << 20, avail_ram_bytes())

    def take(self, name, ctx=None, keep_alive=None, embed=False, hw=None, load_only=False):
        """_take(), beside the model kept for good when there is one (_guest). load_only: the caller loads this model to
        use it next (a new lead being warmed up), so it takes the other's place."""
        if not load_only and self._guest(name, keep_alive):
            try:
                return self._take(name, ctx, keep_alive, embed, hw, guest=True)
            except EngineError as e:
                if e.status not in (500, 502, 507) or TOO_BIG_MARK in str(e):
                    raise      # a broken or missing model: unloading the kept one would not help it
                _log_line(name, f"did not load beside the model that is kept ({str(e)[:160]}); taking its place")
        if load_only or keep_alive_secs(keep_alive) < 0:
            self._replaces(name)
        return self._take(name, ctx, keep_alive, embed, hw)

    def _replaces(self, name):
        """Model `name` is the one to use from now on: another that was kept for good goes. Loading `name` made that room
        by itself, but one that was already in beside the old lead loaded nothing, and both stayed for good."""
        key = canon(name)
        if MAX_LOADED > 1:
            return
        with self.cv:
            r = self.runners.get(key)
            old = [k for k, x in self.runners.items() if k != key and x.expires == float("inf")]
            if not r or not r.alive() or not (old or getattr(r, "guest", False)):
                return
            for k in old:
                if self.runners[k].active == 0:
                    self._retire(self.runners.pop(k), f"{shown(key)} takes its place")
                else:      # it is answering: it goes when that answer is done (give)
                    self.runners[k].unload_pending = True
            # it was loaded beside the old lead, into what that one left of the GPU: loaded once more, when the GPU is its
            # own, or it would answer from the CPU for good. While either is answering, that waits for the next message
            if r.active == 0 and getattr(r, "guest", False) and not any(k in self.runners for k in old):
                r.guest = False
                if gpu()[1] and r.size_vram() < 0.95 * int(r.man.get("size") or 0):
                    self._retire(self.runners.pop(key), "it is the lead now, and gets the GPU")
            self.cv.notify_all()
        self.settle()

    def _take(self, name, ctx=None, keep_alive=None, embed=False, hw=None, guest=False):
        """The runner for this model, loaded if need be; the caller must give() it back. ctx: the window the
        request asks for (never more than the model was trained with). hw: the request's num_gpu / num_thread.
        Requests that must load wait their turn in order: with every slot busy, the one that came last could take
        the room the first was waiting for, again and again."""
        man = need(name)
        if hw:
            man = dict(man, params=dict(man.get("params") or {}, **hw))
        key = man["name"]
        embed = embed or is_embedder(man) or is_reranker(man)   # a reranker runs in the vector-runner shape
        trained = (man.get("info") or {}).get("context_length") or 0
        want = int(ctx or 0)
        if want and trained:
            want = min(want, trained)
        deadline = time.time() + LOAD_TIMEOUT
        ticket = object()
        with self.cv:
            self.drop.discard(key)   # wanted again since that unload was asked for
            try:
                while True:
                    if self.closed:
                        raise EngineError("the engine is shutting down", 503)
                    r = self.runners.get(key)
                    if r and not r.alive():
                        _log_died(r)
                        self.runners.pop(key, None)
                        r = None
                    if r and self._serves(r, man, want, embed) and r.active == 0 and \
                            time.time() - getattr(r, "gpu_checked", 0) > 20:
                        # loaded with layers on the CPU because another program held the GPU (an Ollama beside gnoc's
                        # engine): once that memory is free again, reload it on the GPU before this request, not
                        # keep answering at CPU speed for as long as he chats (engine QAQC 2026-11-23)
                        r.gpu_checked = time.time()
                        _need = r.gpu_short()
                        _free = free_vram_mib() if _need else None
                        _room = _free + (r.size_vram() >> 20) if _free is not None else 0
                        if not _need:
                            self.gpu_tried.pop(key, None)
                        # once for the same room. The driver's tool and llama.cpp do not count free memory alike
                        # (Windows holds some back), so a model could come back short again, and then it was loaded
                        # again before every message, for good (GreyNOC 2026-12-30)
                        elif _room >= _need + 256 and _room >= self.gpu_tried.get(key, -FIT_MORE_MIB) + FIT_MORE_MIB:
                            self.gpu_tried[key] = _room
                            print(f"gnoc-engine: {key}: GPU memory is free again; reloading it on the GPU", flush=True)
                            self._retire(self.runners.pop(key), "GPU memory is free again")
                            r = None
                    if r and self._serves(r, man, want, embed):
                        r.active += 1
                        r.used = time.time()
                        return r
                    if key not in self.loading:     # else another request is loading it: wait for that one
                        if ticket not in self.queue:
                            self.queue.append(ticket)
                        if r and r.active == 0:     # loaded, but not as this request needs it: reload
                            self._retire(self.runners.pop(key), self._differs(r, man, want, embed))
                            r = None
                        if not r and self.queue[0] is ticket and self._make_room(key, guest):
                            break
                    elif ticket in self.queue:
                        self.queue.remove(ticket)
                        self.cv.notify_all()
                    if not self.cv.wait(timeout=max(0.1, min(5, deadline - time.time()))) and time.time() > deadline:
                        raise EngineError(f"timed out waiting for room to load {key}", 503)
            finally:
                if ticket in self.queue:
                    self.queue.remove(ticket)
                    self.cv.notify_all()
            self.loading.add(key)
        try:
            self.settle()    # a model unloaded to make room has to be gone before the GPU is measured for this one
            r = self._load(man, want, trained, embed)
            _log_line(key, f"loaded in {getattr(r, 'loaded_in', 0):.1f}s, window {getattr(r, 'ctx', 0)}")
        except BaseException:
            with self.cv:
                self.loading.discard(key)
                self.drop.discard(key)
                self.cv.notify_all()
            raise
        with self.cv:
            self.loading.discard(key)
            r.active = 1
            secs = keep_alive_secs(keep_alive)
            r.expires = float("inf") if secs < 0 else time.time() + max(secs, 1)
            if key in self.drop:   # it goes as soon as the request that loaded it ends (give)
                self.drop.discard(key)
                r.unload_pending = True
            r.guest = guest
            r.first_take = True         # the request that loaded it reports the load time; the next ones 0
            self.runners[key] = r
            self.cv.notify_all()
        return r

    @staticmethod
    def _load(man, want, trained, embed):
        """Start a runner for this request. The window: the model's own num_ctx or the one `gnoc engine context`
        fixed for this GPU, else auto (fitted to the GPU), else DEFAULT_CTX; never under what the request asked."""
        def cap(n):
            return min(n, trained) if trained else n
        # FIRST: files deleted from the store answered with a memory refusal for weights that were not there, sized
        # from the manifest, and llama-server got no chance to say what was really wrong (2026-12-12). 410: the
        # model is gone until it is downloaded again; gnoc chat reads BROKEN_MARK and offers that.
        broke = health(man)
        if broke:
            # a table that was never fetched: the model's own file is whole and stays
            fix = "Download what is missing" if not man.get("ple") and missing_table(
                man["model"], str((man.get("info") or {}).get("family") or "")) \
                else "Erase what is left and download it again"
            raise EngineError(f"{shown(man['name'])}: {BROKEN_MARK} ({broke}). {fix}: "
                              f"gnoc engine repair {shown(man['name'])}", 410)
        if _kind_of(man) != "model":   # an adapter or projector stored before pulls refused them: say what it is
            raise EngineError(f"{shown(man['name'])}: " + not_a_model(_kind_of(man), man.get("source") or man["name"])
                              + f" Remove it with: gnoc engine rm {shown(man['name'])}", 422)
        free = free_vram_mib()
        # "never fits" before "does not fit now": closing programs cannot help the first
        never = too_big(shown(man["name"]), int(man.get("size") or 0))
        if never:   # a smaller copy that fits is made in the background, and answers from then on
            note = auto_quant_note(man)
            if note:    # "pick a smaller quantisation" is what the engine is doing: said once, short enough to show
                never = never.split(" Pick a smaller model")[0]
            raise EngineError(never + note, 507)
        vram_now = (free << 20) if free is not None else gpu()[1]
        why = memory_refusal(shown(man["name"]), int(man.get("size") or 0), vram_now, avail_ram_bytes()) \
            if vram_now or gpu_memory_known() else ""
        if why:
            raise EngineError(why, 507)
        fixed = int((man.get("params") or {}).get("num_ctx") or 0)
        choice = ctx_choice()
        if not fixed and isinstance(choice, int):
            fixed = choice
        if fixed:
            return Pool._start(lambda: Runner(man, cap(max(fixed, want)), embed))
        if embed or not can_fit_ctx():
            return Pool._start(lambda: Runner(man, cap(max(DEFAULT_CTX, want)), embed))
        r = Pool._start(lambda: Runner(man, cap(max(AUTO_MIN, want)), embed, auto=True))
        if want and r.ctx < want:
            # the request needs more than the GPU holds: give it that window, as Ollama would (layers go to the CPU)
            r.stop()
            r = Pool._start(lambda: Runner(man, cap(want), embed))
        return r

    @staticmethod
    def _start(make):
        """make().start(), and when that load fails for a reason a second try can fix: a model newer than this
        llama.cpp loads again on the newest build (fetched once), and a model whose vision projector this build
        cannot read loads without it, text only. The 2026-12-19 report: Muse-Glimmer 1.5 30B, a model llama.cpp
        b12608 runs, failed every message because its projector type was newer than the build."""
        r = make()
        try:
            return r.start()
        except EngineError as e:
            err, (too_new, proj) = e, r.failure()
        if getattr(r, "fit_used", None):
            print(f"gnoc-engine: {shown(r.name)}: the split kept from an earlier load did not work; working it out again",
                  flush=True)
            r.forget_fit()
            r = make()
            r.no_known_fit = True
            try:
                return r.start()
            except EngineError as e:
                err, (too_new, proj) = e, r.failure()
        if getattr(r, "margin", FIT_MARGIN) < FIT_MARGIN and _OUT_OF_MEMORY.search(r.failure_text() + r._log_end()):
            print(f"gnoc-engine: {shown(r.name)}: out of GPU memory with {r.margin} MiB left free; loading it again with "
                  f"{FIT_MARGIN}", flush=True)
            tight = make

            def wide():
                w = tight()
                w.wide_margin = True
                return w
            make = wide
            r = make()
            try:
                return r.start()
            except EngineError as e:
                err, (too_new, proj) = e, r.failure()
        why = (r.failure_text() + "\n" + r._log_end()) if too_new else ""
        if too_new and _TENSOR_ONLY.search(why) and not _NEWER_ONLY.search(why):
            # tensors missing: a newer llama.cpp may expect ones this file lacks, but a part of the file that is
            # missing or cut short says the same, and fetching a llama.cpp for it fixed nothing (engine QAQC
            # 2026-12-19). A damaged file is said as such, with how to fetch it again.
            broke = _problems(r.man, deep=False)
            if broke:
                raise EngineError(f"{shown(r.name)}: {BROKEN_MARK} ({broke[0][1]}). Erase what is left and download "
                                  f"it again: gnoc engine repair {shown(r.name)}", 410)
        if too_new and update_for_new_model(shown(r.name)):
            r = make()
            try:
                return r.start()
            except EngineError as e:
                err, (too_new, proj) = e, r.failure()
        if proj and r.man.get("mmproj") and not r.text_only():
            # remembered for this build only when it cannot read the projector at all; any other failure (out of
            # memory as it loaded, a driver error) loads text only this once and tries the projector next load
            if re.search(r"(?i)unknown projector type|unsupported projector", r.failure_text() + r._log_end()):
                _mark_projector_bad(r.man["mmproj"])
            print(f"gnoc-engine: {shown(r.name)}: llama.cpp {build_info().get('tag') or ''} cannot load its vision "
                  f"projector ({r.failure_text()[:200]}); loading it text only", flush=True)
            r = make()
            r.no_mmproj = True
            return r.start()
        raise err

    def give(self, r, keep_alive=None, load_only=False):
        """The request is done with r. Its keep_alive says how long r stays, except that an ordinary request does not
        put a time on a model kept for good: any program that used the lead once had it unloaded minutes later. A
        load-only request (gnoc's own way to say "from now on, this long") and keep_alive 0 still do."""
        with self.cv:
            held = r.expires == float("inf") and not load_only
            r.active = max(0, r.active - 1)
            r.used = time.time()
            secs = keep_alive_secs(keep_alive)
            if secs:
                r.expires = float("inf") if secs < 0 or held else time.time() + secs
            else:
                r.expires = 0
            # an unload asked for while this request ran: its "expires = 0" was overwritten just above, and the model
            # held the GPU for keep_alive more (engine QAQC 2026-12-19)
            if getattr(r, "unload_pending", False):
                secs, r.expires = 0, 0
            if secs == 0 and r.active == 0 and self.runners.get(r.name) is r:
                self._retire(self.runners.pop(r.name), "the request asked for it (keep_alive 0)")
            self.cv.notify_all()

    def unload(self, name):
        key = canon(name)
        with self.cv:
            r = self.runners.get(key)
            if r and r.active == 0:
                self._retire(self.runners.pop(key), "asked to (keep_alive 0, or the model was changed or removed)")
            elif r:
                r.expires = 0   # in use: goes as soon as the request holding it ends
                r.unload_pending = True
            elif key in self.loading:   # gnoc opened and closed again before the model was in: it stayed loaded
                self.drop.add(key)
            self.cv.notify_all()

    def reap(self):
        with self.cv:
            for k, r in list(self.runners.items()):
                if not r.alive() or (r.active == 0 and time.time() >= r.expires):
                    self._retire(self.runners.pop(k), "not used for as long as it was to be kept")
            self.cv.notify_all()

    def close(self):
        with self.cv:
            self.closed = True
            gone = list(self.runners.values())
            self.runners.clear()
            self.cv.notify_all()
        for r in gone:
            r.halt()
        for r in gone:
            r.stop()
        self.settle(10)

    def ps(self):
        with self.cv:
            return list(self.runners.values())


POOL = Pool()


# ------------------------------------------------------------------ Ollama <-> llama-server
_OPT = {"temperature": "temperature", "top_p": "top_p", "top_k": "top_k", "min_p": "min_p", "seed": "seed",
        "stop": "stop", "repeat_penalty": "repeat_penalty", "presence_penalty": "presence_penalty",
        "frequency_penalty": "frequency_penalty", "repeat_last_n": "repeat_last_n", "typical_p": "typical_p",
        "mirostat": "mirostat", "mirostat_tau": "mirostat_tau", "mirostat_eta": "mirostat_eta",
        "num_keep": "n_keep"}
# options that change how llama-server is started, not one answer: a request asking for others loads it again
_HW_OPT = {"num_gpu": "-ngl", "num_thread": "-t"}


def _hw(man):
    """{option: value} for the start-up options (num_gpu, num_thread) a model's parameters set; -1 is "let it choose"."""
    out = {}
    for k in _HW_OPT:
        v = (man.get("params") or {}).get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            out[k] = int(v)
    return out


# "think": false on a model whose chat template has no enable_thinking switch but always opens <think> (the
# Claude-4.6-Opus distills of Qwen3.5): the template ignored the switch, the model thought 100-200 tokens anyway, the
# thinking was dropped and a short reply came back EMPTY (desktop 35B, 2026-11-23). An already-closed think block as the
# start of the reply turns it off: 4 tokens instead of 112 for "laptop ok", tool calls still parsed.
THINK_OFF_PREFILL = "<think>\n\n</think>\n\n"
_FORCED_THINK = {}


def forced_think(man):
    """True for a model whose template opens <think> at every reply and has no enable_thinking switch."""
    path = blob_path(str((man or {}).get("model") or ""))
    if path not in _FORCED_THINK:
        try:
            tpl = str(gguf_meta(path).get("tokenizer.chat_template") or "")
        except (OSError, ValueError, struct.error):
            tpl = ""
        _FORCED_THINK[path] = "enable_thinking" not in tpl and bool(
            re.search(r"add_generation_prompt[\s\S]{0,300}<think>", tpl))
    return _FORCED_THINK[path]


def think_prefill(body, man):
    """The closed think block to start the reply with, or ''."""
    msgs = body.get("messages") or []
    if body.get("think") is not False or not msgs or (msgs[-1] or {}).get("role") == "assistant":
        return ""
    return THINK_OFF_PREFILL if forced_think(man) else ""


def to_openai(body, man):
    """An Ollama /api/chat body as a llama-server /v1/chat/completions body."""
    msgs = []
    for i, m in enumerate(body.get("messages") or []):
        if not isinstance(m, dict):
            continue
        role, content = m.get("role") or "user", m.get("content")
        content = "" if content is None else content
        out = {"role": role, "content": content}
        if m.get("images") and role == "user":
            parts = [{"type": "text", "text": content}] if content else []
            for im in m["images"]:
                url = im if str(im).startswith("data:") else "data:image/jpeg;base64," + str(im)
                parts.append({"type": "image_url", "image_url": {"url": url}})
            out["content"] = parts
        if role == "assistant" and m.get("tool_calls"):
            calls = []
            for j, c in enumerate(m["tool_calls"]):
                fn = (c or {}).get("function") or {}
                args = fn.get("arguments")
                calls.append({"id": c.get("id") or f"call_{i}_{j}", "type": "function",
                              "function": {"name": fn.get("name") or "",
                                           "arguments": args if isinstance(args, str) else json.dumps(args or {})}})
            out["tool_calls"] = calls
        if role == "assistant" and m.get("thinking"):
            # the model's own reasoning, given back as llama-server takes it: gpt-oss needs it beside its tool
            # calls, and a template that keeps the last turn's thinking gets it (it was dropped)
            out["reasoning_content"] = str(m["thinking"])
        if role == "tool":
            out["tool_call_id"] = m.get("tool_call_id") or _last_call_id(msgs)
            if not isinstance(content, str):
                out["content"] = json.dumps(content)
        msgs.append(out)
    pre = think_prefill(body, man)
    if pre:
        msgs.append({"role": "assistant", "content": pre})
    opts = dict(man.get("params") or {}, **(body.get("options") or {}))
    req = {"messages": msgs, "stream": True, "stream_options": {"include_usage": True}, "cache_prompt": True}
    for k, v in opts.items():
        if k in _OPT and v is not None:
            req[_OPT[k]] = v
    n = opts.get("num_predict")
    if isinstance(n, (int, float)) and n > 0:
        req["max_tokens"] = int(n)
    if body.get("tools"):
        req["tools"] = body["tools"]
    if body.get("logprobs"):
        req["logprobs"] = True
        top = body.get("top_logprobs")
        if isinstance(top, int) and not isinstance(top, bool) and top > 0:
            req["top_logprobs"] = min(top, 20)
    fmt = body.get("format")
    if fmt == "json":
        req["response_format"] = {"type": "json_object"}
    elif isinstance(fmt, dict) and fmt:
        req["response_format"] = {"type": "json_schema", "json_schema": {"name": "answer", "schema": fmt}}
    think = body.get("think")
    if isinstance(think, bool):
        req["chat_template_kwargs"] = {"enable_thinking": think}
    elif isinstance(think, str) and think:
        req["chat_template_kwargs"] = {"enable_thinking": True, "reasoning_effort": think}
        req["reasoning_effort"] = think
    budget = think_budget(body)
    if budget:
        req["reasoning_budget_tokens"], req["reasoning_budget_message"] = budget, THINK_BUDGET_SAYS
    if body.get("progress") is True:
        req["return_progress"] = True
    return req


# What the model reads as its own last thought when the thinking budget runs out: the think block is then closed for
# it and it goes on to the answer or the tool call, with everything it worked out still in front of it.
THINK_BUDGET_SAYS = "\n\nThat is enough thinking. I will act on what I have now.\n"
PROGRESS_EVERY_S = 0.4


def think_budget(body):
    """The tokens this request may think for ("think_budget", gnoc's own field; Ollama clients never send it), or 0."""
    n = body.get("think_budget")
    if body.get("think") is False or isinstance(n, bool) or not isinstance(n, int):
        return 0
    return max(n, 0)


def _last_call_id(msgs):
    answered = {m.get("tool_call_id") for m in msgs if m.get("role") == "tool"}
    for m in reversed(msgs):
        if m.get("role") == "assistant" and m.get("tool_calls"):
            for c in m["tool_calls"]:
                if c["id"] not in answered:
                    return c["id"]
            return m["tool_calls"][-1]["id"]
    return "call_0"


def _upstream_error(status, raw):
    """llama-server's error as Ollama would relay it: the text keeps the type and the token counts gnoc reads
    (exceed_context_size, n_prompt_tokens)."""
    try:
        e = json.loads(raw).get("error")
    except (ValueError, AttributeError):
        e = None
    text = json.dumps(e) if isinstance(e, dict) else (str(e) if e else raw.decode(errors="replace")[:600])
    return EngineError(text, status if 400 <= status < 600 else 500)


_UPSTREAM_LOST = (http.client.HTTPException, ConnectionError, TimeoutError)


def _dropped(r, e):
    """llama-server went away (or stopped answering) under a request: an error the caller can read, in place of
    a connection that just closes."""
    return EngineError(f"llama-server stopped answering for {shown(r.name)} ({type(e).__name__})"
                       + (f": {r.log_tail(2)}" if not r.alive() else ""), 502)


def _call_about(args):
    """The file or the command a half-written tool call is about, once the model has written that much of it."""
    m = re.search(r'"(?:path|file_path|filename|command|url|query)"\s*:\s*"((?:[^"\\]|\\.){1,200})"', args[:2000])
    return m.group(1)[:60] if m else ""


def chat_stream(r, body, man):
    """Yield Ollama /api/chat chunks (dicts) for one request against runner r."""
    images = any(isinstance(m, dict) and m.get("images") for m in body.get("messages") or [])
    if images and getattr(r, "text_only", lambda: False)():
        raise EngineError(f"{shown(r.name)} runs text only here: llama.cpp {build_info().get('tag') or ''} cannot "
                          "load the part of it that reads images (its vision projector is newer than this build). "
                          "Send the message without the image, or run  gnoc engine update  once a newer llama.cpp "
                          "is out.", 400)
    if images and isinstance(man, dict) and man.get("model") and not man.get("mmproj"):
        # llama-server's own answer was a raw 500 ("image input is not supported - hint: ... mmproj")
        raise EngineError(f"{shown(man['name'])} does not read images: it has no vision part. Send the message "
                          "without the image, or pick a model that reads images (one with vision).", 400)
    req = to_openai(body, man)
    think = body.get("think")
    pre = think_prefill(body, man)   # a prefilled closed think block comes back at the start of the content: cut it
    held = [""] if pre else None
    # "progress": true (gnoc's own field): rows with a "progress" object say what the model is doing while there is no
    # text to show. Reading the prompt and writing a long tool call were both minutes of silence, and people took a
    # working model for a stuck one (GreyNOC 2026-12-27).
    tell = body.get("progress") is True
    told, pieces = 0.0, 0
    t0 = time.time()
    c = r.conn(timeout=float(os.environ.get("GNOC_ENGINE_READ_TIMEOUT", "1800")))
    try:
        c.request("POST", "/v1/chat/completions", json.dumps(req).encode(), {"Content-Type": "application/json"})
        resp = c.getresponse()
        if resp.status != 200:
            raise _upstream_error(resp.status, resp.read())
        calls, usage, timings, finish = {}, {}, {}, "stop"

        def chunk(lp=None, **msg):
            out = {"model": shown(man["name"]), "created_at": _now().isoformat(),
                   "message": dict({"role": "assistant", "content": ""}, **msg), "done": False}
            if lp:
                out["logprobs"] = lp
            return out

        for raw in resp:
            line = raw.strip()
            if not line.startswith(b"data:"):
                if line.startswith(b"{") and b'"error"' in line:
                    raise _upstream_error(500, line)
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                break
            try:
                d = json.loads(data)
            except ValueError:
                continue
            if d.get("error"):
                raise _upstream_error(500, data)
            usage = d.get("usage") or usage
            timings = d.get("timings") or timings
            pp = d.get("prompt_progress")
            if tell and isinstance(pp, dict):
                yield dict(chunk(), progress={"phase": "read", "done": int(pp.get("processed") or 0),
                                              "cached": int(pp.get("cache") or 0), "total": int(pp.get("total") or 0),
                                              "think_budget": think_budget(body)})
            for ch in d.get("choices") or []:
                delta = ch.get("delta") or {}
                lp = [{k: t.get(k) for k in ("token", "logprob", "bytes", "top_logprobs") if k in t}
                      for t in ((ch.get("logprobs") or {}).get("content") or []) if isinstance(t, dict)]
                if ch.get("finish_reason"):
                    finish = ch["finish_reason"]
                if delta.get("reasoning_content") and think is not False:
                    yield chunk(thinking=delta["reasoning_content"])
                text = delta.get("content")
                if text and held is not None:
                    held[0] += text
                    if held[0].startswith(pre):
                        text, held = held[0][len(pre):], None
                    elif pre.startswith(held[0]):
                        text = ""            # still a piece of the prefill
                    else:
                        text, held = held[0], None
                if text or lp:
                    yield chunk(lp, content=text or "")
                for tc in delta.get("tool_calls") or []:
                    slot = calls.setdefault(tc.get("index", len(calls)), {"id": "", "name": "", "args": ""})
                    fn = tc.get("function") or {}
                    slot["id"] = tc.get("id") or slot["id"]
                    slot["name"] += fn.get("name") or ""
                    slot["args"] += fn.get("arguments") or ""
                    pieces += 1
                    if tell and time.time() - told >= PROGRESS_EVERY_S:
                        told = time.time()
                        yield dict(chunk(), progress={"phase": "call", "name": slot["name"], "chars": len(slot["args"]),
                                                      "n": len(calls), "pieces": pieces,
                                                      "about": _call_about(slot["args"])})
        if calls:
            out = []
            for i in sorted(calls):
                s = calls[i]
                args = repair_json_args(s["args"])
                out.append({"id": s["id"] or f"call_{i}",
                            "function": {"index": i, "name": s["name"], "arguments": args if isinstance(args, dict)
                                         else {"_raw": args}}})
            yield chunk(tool_calls=out)
        ns = lambda ms: int(float(ms or 0) * 1e6)   # noqa: E731
        yield {"model": shown(man["name"]), "created_at": _now().isoformat(),
               "message": {"role": "assistant", "content": ""}, "done": True,
               "done_reason": "length" if finish == "length" else "stop",
               "total_duration": int((time.time() - t0) * 1e9), "load_duration": int(_load_secs(r) * 1e9),
               "prompt_eval_count": int(usage.get("prompt_tokens") or timings.get("prompt_n") or 0),
               "prompt_eval_duration": ns(timings.get("prompt_ms")),
               "prompt_cached_count": _cached_tokens(usage, timings),    # not Ollama's: how much of it was not read again
               "eval_count": int(usage.get("completion_tokens") or timings.get("predicted_n") or 0),
               "eval_duration": ns(timings.get("predicted_ms")),
               # not Ollama's: the window this model is loaded with, so gnoc budgets its prompt to the real window
               # (fitted to the GPU) instead of a fixed 16k table. Ollama clients ignore a field they do not know.
               "context_length": int(getattr(r, "ctx", 0) or 0)}
    except _UPSTREAM_LOST as e:
        raise _dropped(r, e)
    finally:
        c.close()


def collect(chunks):
    """A stream of chat chunks folded into the one object a stream:false caller gets."""
    content, thinking, calls, lps, last = [], [], [], [], {}
    for ch in chunks:
        m = ch.get("message") or {}
        content.append(m.get("content") or "")
        thinking.append(m.get("thinking") or "")
        calls += m.get("tool_calls") or []
        lps += ch.get("logprobs") or []
        last = ch
    msg = {"role": "assistant", "content": "".join(content)}
    if "".join(thinking):
        msg["thinking"] = "".join(thinking)
    if calls:
        msg["tool_calls"] = calls
    out = dict(last, message=msg)
    if lps:
        out["logprobs"] = lps
    return out


_REQ = threading.local()     # per request (each runs on its own thread): what Handler._runner learned


def _load_secs(r):
    """Seconds this request spent loading the model: the runner's load time for the request that loaded it, 0 for
    every later one (each answer said the first load's time, as if it had loaded the model itself)."""
    return getattr(_REQ, "load_s", getattr(r, "loaded_in", 0.0))


def _completion_chunks(resp, man, think_state):
    """llama-server /completion or /infill stream -> (text, thinking, tokens, final row) per event."""
    for raw in resp:
        line = raw.strip()
        if not line.startswith(b"data:"):
            if line.startswith(b"{") and b'"error"' in line:
                raise _upstream_error(500, line)
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            return
        try:
            d = json.loads(data)
        except ValueError:
            continue
        if d.get("error"):
            raise _upstream_error(500, data)
        yield d
        if d.get("stop"):
            return


class _ThinkSplit:
    """Text from a raw completion split into thinking and answer at <think>...</think>, as the chat path gets it
    from llama-server: only when the model thinks and the caller did not say think: false."""

    def __init__(self, on, inside=False):
        self.on, self.inside, self.buf, self.started = on, inside, "", inside

    def feed(self, text):
        """-> (thinking, content) to send now."""
        if not self.on:
            return "", text
        self.buf += text
        think = out = ""
        while self.buf:
            if not self.started:
                lead = self.buf.lstrip()
                if "<think>".startswith(lead) and len(lead) < 7:
                    return think, out        # might still become <think>
                if lead.startswith("<think>"):
                    self.inside, self.buf = True, lead[7:]
                self.started = True
                continue
            if self.inside:
                i = self.buf.find("</think>")
                if i < 0:
                    keep = next((k for k in range(min(7, len(self.buf)), 0, -1)
                                 if "</think>".startswith(self.buf[-k:])), 0)
                    think += self.buf[:len(self.buf) - keep]
                    self.buf = self.buf[len(self.buf) - keep:]
                    return think, out
                think += self.buf[:i]
                self.buf, self.inside = self.buf[i + 8:].lstrip("\n"), False
                continue
            out += self.buf
            self.buf = ""
        return think, out

    def end(self):
        rest, self.buf = self.buf, ""
        return (rest, "") if self.inside else ("", rest)


def completion_stream(r, body, man):
    """/api/generate with raw (the prompt as it is, no template), suffix (fill in the middle: llama-server's /infill)
    or context (the tokens an earlier answer returned, the new prompt after them): llama-server's own completion
    endpoints. Yields chat chunks like chat_stream (Handler.h_generate shapes them); the last carries `context`,
    the prompt's and answer's tokens, which the next call can send back to go on from here."""
    if body.get("images"):
        raise EngineError("raw, suffix and context do not take images here: send the image without them", 400)
    opts = dict(man.get("params") or {}, **(body.get("options") or {}))
    req = {"stream": True, "cache_prompt": True, "return_tokens": True}
    for k, v in opts.items():
        if k in _OPT and v is not None:
            req[_OPT[k]] = v
    n = opts.get("num_predict")
    if isinstance(n, (int, float)) and n > 0:
        req["n_predict"] = int(n)
    fmt = body.get("format")
    if fmt == "json":
        req["json_schema"] = {"type": "object"}
    elif isinstance(fmt, dict) and fmt:
        req["json_schema"] = fmt
    prompt = str(body.get("prompt") or "")
    ctx = [int(t) for t in body.get("context") or [] if isinstance(t, int) and not isinstance(t, bool)]
    inside = False
    if body.get("suffix") not in (None, ""):
        path = "/infill"
        req.update(input_prefix=prompt, input_suffix=str(body["suffix"]), prompt="")
        prompt_tokens = []
    else:
        path = "/completion"
        if not body.get("raw"):
            # the chat template around the new prompt (and the system message), after the earlier context
            msgs = ([{"role": "system", "content": body["system"]}] if body.get("system") else []) + \
                [{"role": "user", "content": prompt}]
            oa = to_openai(dict(body, messages=msgs), man)
            prompt = str(_runner_json(r, "/apply-template", {k: oa[k] for k in ("messages", "chat_template_kwargs")
                                                             if k in oa}, timeout=60).get("prompt") or "")
            bos = str(_runner_props(r).get("bos_token") or "")
            if ctx and bos and prompt.startswith(bos):
                prompt = prompt[len(bos):]      # the context already starts with it
            inside = prompt.rstrip().endswith("<think>")
        req["prompt"] = (ctx + [prompt]) if ctx else prompt
        prompt_tokens = ctx + [t for t in _tokens(r, prompt, add_special=not ctx)]
    caps = (man.get("info") or {}).get("capabilities") or []
    split = _ThinkSplit("thinking" in caps and not body.get("raw") and body.get("think") is not False, inside)
    t0 = time.time()
    c = r.conn(timeout=float(os.environ.get("GNOC_ENGINE_READ_TIMEOUT", "1800")))
    out_tokens, last = [], {}

    def chunk(thinking="", content=""):
        m = {"role": "assistant", "content": content}
        if thinking:
            m["thinking"] = thinking
        return {"model": shown(man["name"]), "created_at": _now().isoformat(), "message": m, "done": False}
    try:
        c.request("POST", path, json.dumps(req).encode(), {"Content-Type": "application/json"})
        resp = c.getresponse()
        if resp.status != 200:
            raise _upstream_error(resp.status, resp.read())
        for d in _completion_chunks(resp, man, split):
            out_tokens += [t for t in d.get("tokens") or [] if isinstance(t, int)]
            th, text = split.feed(str(d.get("content") or ""))
            if th or text:
                yield chunk(th, text)
            last = d
        th, text = split.end()
        if th or text:
            yield chunk(th, text)
    except _UPSTREAM_LOST as e:
        raise _dropped(r, e)
    finally:
        c.close()
    tim = last.get("timings") or {}
    ns = lambda ms: int(float(ms or 0) * 1e6)   # noqa: E731
    yield {"model": shown(man["name"]), "created_at": _now().isoformat(),
           "message": {"role": "assistant", "content": ""}, "done": True,
           "done_reason": "length" if last.get("stop_type") == "limit" else "stop",
           "total_duration": int((time.time() - t0) * 1e9), "load_duration": int(_load_secs(r) * 1e9),
           "prompt_eval_count": int(last.get("tokens_evaluated") or tim.get("prompt_n") or 0),
           "prompt_eval_duration": ns(tim.get("prompt_ms")),
           "prompt_cached_count": _cached_tokens({}, tim),
           "eval_count": int(last.get("tokens_predicted") or tim.get("predicted_n") or 0),
           "eval_duration": ns(tim.get("predicted_ms")), "context_length": int(getattr(r, "ctx", 0) or 0),
           "context": (prompt_tokens + out_tokens) if path == "/completion" else []}


def _tokens(r, text, add_special=True):
    """text as the model's token ids (special tokens such as <|im_start|> read as one token each)."""
    got = _runner_json(r, "/tokenize", {"content": text, "add_special": add_special, "parse_special": True},
                       timeout=60).get("tokens") or []
    return [t if isinstance(t, int) else int((t or {}).get("id", 0)) for t in got]


def _runner_props(r):
    """llama-server's /props for runner r, read once."""
    if not hasattr(r, "_props"):
        c = r.conn(timeout=10)
        try:
            c.request("GET", "/props")
            r._props = json.loads(c.getresponse().read() or b"{}")
        except (OSError, ValueError, http.client.HTTPException):
            r._props = {}
        finally:
            c.close()
    return r._props if isinstance(r._props, dict) else {}


def generate_context(r, body, man, thinking, content):
    """The `context` an /api/generate answer returns (Ollama's): the templated prompt and the answer as token ids,
    for a caller that sends it back to go on. None when it cannot be made (the answer itself is never held up)."""
    try:
        oa = to_openai(body, man)
        text = str(_runner_json(r, "/apply-template", {k: oa[k] for k in ("messages", "chat_template_kwargs")
                                                       if k in oa}, timeout=30).get("prompt") or "")
        if thinking:
            text += ("" if text.rstrip().endswith("<think>") else "<think>\n") + thinking + "\n</think>\n\n"
        return _tokens(r, text + content)
    except (EngineError, ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
        return None


def _runner_json(r, path, body, timeout=600):
    """POST body to runner r's llama-server; its JSON answer, or its error raised as Ollama would relay it."""
    c = r.conn(timeout=timeout)
    try:
        c.request("POST", path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        resp = c.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise _upstream_error(resp.status, raw)
        return json.loads(raw)
    except _UPSTREAM_LOST as e:
        raise _dropped(r, e)
    finally:
        c.close()


def _cut_to(r, texts, limit):
    """texts with each one longer than `limit` tokens cut to its first `limit` (Ollama's truncate)."""
    out = []
    for t in texts:
        toks = _runner_json(r, "/tokenize", {"content": t}).get("tokens") or []
        out.append(t if len(toks) <= limit else str(_runner_json(r, "/detokenize", {"tokens": toks[:limit]})
                                                     .get("content") or ""))
    return out


def embed(r, texts, man, truncate=True):
    """Vectors for texts from runner r (llama-server's /v1/embeddings). Returns (vectors, prompt tokens). An input
    longer than the runner takes at once is cut to fit, as Ollama does, unless truncate is False."""
    try:
        d = _runner_json(r, "/v1/embeddings", {"input": texts})
    except EngineError as e:
        if "too large to process" not in str(e) and "exceeds the available context size" not in str(e):
            raise
        limit = max(16, int(getattr(r, "batch", 0) or 512) - 8)    # room for the tokens llama.cpp adds itself
        if not truncate:
            raise EngineError(f"an input is longer than {shown(man['name'])} embeds at once ({limit} tokens): send it "
                              "in smaller pieces, or without truncate:false to have it cut to fit", 400) from None
        d = _runner_json(r, "/v1/embeddings", {"input": _cut_to(r, texts, limit)})
    rows = sorted(d.get("data") or [], key=lambda x: x.get("index", 0))
    return [x.get("embedding") or [] for x in rows], int((d.get("usage") or {}).get("prompt_tokens") or 0)


RERANK_MAX_DOCS = 256       # passages in one /v1/rerank call: enough for a research pass, bounded for memory and time
RERANK_MAX_CHARS = 8000     # longest single query or document sent to the reranker


def rerank(r, query, docs, man, top_n=None):
    """Score candidate passages against `query` with runner r (llama-server's /v1/rerank, Jina/Cohere shape).
    Returns ([{index, relevance_score}] best first, prompt tokens). The caller keeps the original index mapping."""
    payload = {"model": shown(man["name"]), "query": query, "documents": docs}
    if top_n:
        payload["top_n"] = int(top_n)
    d = _runner_json(r, "/v1/rerank", payload)
    tokens = 0
    if isinstance(d, list):                       # TEI-style answer: [{index, score}]
        rows = [{"index": x.get("index"), "relevance_score": x.get("score", x.get("relevance_score"))}
                for x in d if isinstance(x, dict)]
    elif isinstance(d, dict) and isinstance(d.get("results"), list):
        rows = [{"index": x.get("index"), "relevance_score": x.get("relevance_score", x.get("score"))}
                for x in d["results"] if isinstance(x, dict)]
        tokens = int((d.get("usage") or {}).get("prompt_tokens") or 0)
    elif isinstance(d, dict) and isinstance(d.get("scores"), list):   # older build: parallel score list
        rows = [{"index": i, "relevance_score": s} for i, s in enumerate(d["scores"])]
    else:
        raise EngineError("llama-server returned an unexpected rerank answer", 502)
    out = []
    for x in rows:
        try:
            i, s = int(x["index"]), float(x["relevance_score"])
        except (KeyError, TypeError, ValueError):
            continue
        if 0 <= i < len(docs):
            out.append({"index": i, "relevance_score": s})
    out.sort(key=lambda x: (-x["relevance_score"], x["index"]))
    if top_n:
        out = out[:int(top_n)]
    return out, tokens


def show(name):
    man = need(name)
    info = man.get("info") or {}
    params = man.get("params") or {}
    flat = [(k, x) for k, v in params.items() for x in (v if isinstance(v, list) else [v])
            if not isinstance(x, (list, dict))]      # stop: ["a", "b"] is two lines, as Ollama writes it
    width = max((len(k) for k, _x in flat), default=0)
    lines = [f"FROM {blob_path(man['model'])}"] + [f"PARAMETER {k} {json.dumps(x) if isinstance(x, str) else x}"
                                                    for k, x in flat]
    caps = list(info.get("capabilities") or ["completion"])
    if is_reranker(man) and "rerank" not in caps:   # a reranker stored before 1.9.0 was recorded as embedding
        caps = ["rerank"] + [c for c in caps if c != "embedding"]
    if "vision" in caps and man.get("mmproj") and _projector_bad(man["mmproj"], build_info().get("tag") or ""):
        caps.remove("vision")      # it loads text only with this llama.cpp: a picker must not offer images
    tpl = ""
    with contextlib.suppress(OSError, ValueError, struct.error):
        tpl = str(gguf_meta(blob_path(man["model"])).get("tokenizer.chat_template") or "")
    return {"modelfile": "\n".join(lines) + "\n",
            "parameters": "\n".join(f"{k:<{width}} {json.dumps(x) if isinstance(x, str) else x}" for k, x in flat),
            "template": tpl, "details": _details(man), "capabilities": caps,
            "model_info": {"general.architecture": info.get("family"), "general.name": info.get("name"),
                           f"{info.get('family')}.context_length": info.get("context_length")},
            "modified_at": man.get("modified_at"), "source": man.get("source")}


def _details(man):
    info = man.get("info") or {}
    caps = list(info.get("capabilities") or ["completion"])
    if is_reranker(man) and "rerank" not in caps:   # a reranker stored before 1.9.0 was recorded as embedding
        caps = ["rerank"] + [c for c in caps if c != "embedding"]
    return {"parent_model": "", "format": "gguf", "family": info.get("family") or "",
            "families": [info.get("family") or ""], "parameter_size": info.get("parameter_size") or "",
            "quantization_level": info.get("quantization_level") or "unknown", "kind": _kind_of(man),
            "capabilities": caps}


_KIND_CACHE = {}


def _kind_of(man):
    """'model' or what else a stored entry is. Entries saved before the kind was recorded are read once."""
    k = (man.get("info") or {}).get("kind")
    if k:
        return k
    rel = man.get("model") or ""
    if rel not in _KIND_CACHE:
        try:
            _KIND_CACHE[rel] = gguf_kind(gguf_meta(blob_path(rel), limit=64))
        except (OSError, ValueError, struct.error):
            _KIND_CACHE[rel] = "model"
    return _KIND_CACHE[rel]


def tags(everything=False):
    """The models, as Ollama lists them. A stored file that is not a model (a LoRA adapter or projector pulled
    before pulls refused them) is left out, so no picker offers it; everything=True (/api/tags?all=1) lists it
    too, with details.kind, so it can still be found and removed."""
    have = models()
    rows = [{"name": shown(m["name"]), "model": shown(m["name"]), "modified_at": m.get("modified_at"),
             "size": m.get("size") or 0, "digest": m.get("digest") or "", "details": _details(m)}
            for m in have]
    vram, ram = memory_totals()
    for r, m in zip(rows, have):
        why = health(m)
        if why:   # still listed, so it can be repaired or removed; a picker shows it as broken (details.broken)
            r["details"]["broken"] = why
        size = int(m.get("size") or 0)
        big = too_big(shown(m["name"]), size, (vram, ram))
        if big:   # listed, so it can be removed; a picker shows WON'T FIT and gnoc chat will not make it a role
            r["details"]["too_big"] = big
        elif gpu_fit(size, vram):
            r["details"]["gpu_fit"] = gpu_fit(size, vram)
    return {"models": [r for r in rows if everything or r["details"]["kind"] == "model"]}


def ps():
    out = []
    for r in POOL.ps():
        exp = _now() + timedelta(seconds=min(max(r.expires - time.time(), 0), 3650 * 86400))
        out.append({"name": shown(r.name), "model": shown(r.name), "size": r.man.get("size") or 0,
                    "digest": r.man.get("digest") or "", "details": _details(r.man),
                    "expires_at": exp.isoformat(), "size_vram": r.size_vram(), "context_length": r.ctx,
                    "context_auto": bool(getattr(r, "auto", False)), "runner": "llamacpp",
                    "kept": r.expires == float("inf"),    # loaded for good: its expires_at is only a far-off date
                    "parallel": int(getattr(r, "parallel", 1) or 1),
                    "active": max(0, int(getattr(r, "active", 0) or 0) - int(getattr(r, "reading_ahead", 0)))})
        if r.man.get("mmproj") and r.text_only():
            out[-1]["vision_note"] = (f"text only: llama.cpp {build_info().get('tag') or ''} cannot load its vision "
                                      "projector, so it cannot read images (gnoc engine update)")
        k = gpu()[0] if r.on_cpu() else ""
        if k:   # a card exists and the model is not on it (no card at all: nothing to fix, nothing said)
            cuda = "cuda" in str((build_info() or {}).get("variant") or "")
            out[-1]["gpu_note"] = ("on the CPU (slow): llama.cpp found no GPU it can use here (no driver for the "
                                   "card, or only llvmpipe, a software one). " + (
                                       "Fix: the NVIDIA driver (nvidia-smi must work; under WSL, the Windows driver), "
                                       "then gnoc engine restart." if k == "nvidia" and cuda else
                                       f"Fix: gnoc engine install --variant {CUDA_HINT}, then gnoc engine restart."
                                       if k == "nvidia" else "Fix: install the graphics card's Vulkan driver (on "
                                       "Ubuntu/Debian: mesa-vulkan-drivers; under WSL use gnoc's Windows engine "
                                       "instead), then GNOC_ENGINE_RECHECK_GPU=1 gnoc engine restart."))
        elif r.gpu_short():
            # said where he sees it: 0/33 layers on the GPU answers at a fifth of the speed, with no word why
            out[-1]["gpu_note"] = ("partly or wholly on the CPU (slow): the GPU was full when it loaded"
                                   + (": " + gpu_holders() if gpu_holders() else "")
                                   + ". It moves back to the GPU by itself once that memory is free.")
    jobs = [dict(j, percent=(100 * j["done"] // j["total"]) if j.get("total") else 0)
            for j in QUANT_JOBS.values() if not j.get("finished")]
    jobs += [{"name": shown(k), "target": t, "est": e, "queued": True, "percent": 0}
             for k, (t, e) in list(_QUANT_QUEUE.items())]
    # a model being loaded is in no row yet: without its name a client sees "nothing loaded" and cannot say "loading"
    row = {"models": out, "loading": [shown(k) for k in sorted(POOL.loading)]}
    now = [r.load_progress() for r in list(LOADING_NOW.values())]
    if now:
        row["loading_progress"] = now
    return dict(row, quantizing=jobs) if jobs else row


def repair_json_args(text):
    """Tool-call arguments as a dict: the JSON as sent, or repaired when a small model cut it short (an open string,
    braces never closed: `{"command": "wc -l targets/x/scope.txt &&` from a 9B lead, drive 2026-11-23); else
    {"_raw": text}, which the caller reports as malformed."""
    s = str(text or "").strip()
    if not s:
        return {}
    try:
        v = json.loads(s)
        return v if isinstance(v, dict) else {"_raw": s}
    except ValueError:
        pass
    if s.startswith("{"):
        # walk it once: inside a string or not, and which brackets are still open, in order ({"a": [1, {"b": 2 ...)
        stack, in_str, esc = [], False, False
        for ch in s:
            if in_str:
                esc, in_str = (not esc and ch == "\\"), in_str and not (ch == '"' and not esc)
                continue
            if ch == '"':
                in_str = True
            elif ch in "{[":
                stack.append("}" if ch == "{" else "]")
            elif ch in "}]" and stack:
                stack.pop()
        fixed = s + ('"' if in_str else "")
        fixed = re.sub(r",\s*$", "", fixed)
        closed = fixed + "".join(reversed(stack))
        no_trailing = re.sub(r",(\s*[}\]])", r"\1", closed)     # {"a": 1,} and [1, 2,]
        for cand in (closed, no_trailing, re.sub(r',\s*"[^"]*"\s*:?\s*$', "", fixed) + "".join(reversed(stack))):
            try:
                v = json.loads(cand)
                if isinstance(v, dict):
                    return v
            except ValueError:
                continue
    return {"_raw": s}


def version():
    # "models": the folder this server reads and downloads into. A window that lets the person choose that folder
    # (gnoc code's Settings > Model) compares it with their choice: an engine started earlier, at sign-in or from a
    # terminal, kept fetching models into its old folder while the window said they went to the new one (2026-12-11).
    # "version" plain, as Ollama's: clients compare it as a semver ("gnoc-engine 1.5.1" read as no version at all)
    return {"version": VERSION, "engine": "gnoc", "name": f"gnoc-engine {VERSION}", "llama_cpp": build_info().get("tag") or "",
            "release": _release_version(), "standalone": standalone(), "variant": build_info().get("variant") or "",
            "max_loaded": MAX_LOADED,      # 1: a second model unloads the first (gnoc then keeps to the lead)
            "images": True, "image_model": pick_image_model(), "image_ready": image_ready(),
            "models": os.path.abspath(MODELS)}


def machine():
    """What this computer can hold and run, for a gnoc on another computer that is choosing where a model should
    be downloaded (gnoc models pull, GET /api/machine). Sizes in bytes; 0 means not known. The extra fields are
    the LAN compute-mesh inventory (`gnoc nodes`): CPU count, architecture, load, and the llama.cpp build, so a
    controller can show what each machine is without a second round of calls."""
    kind, vram = gpu()
    free = 0
    with contextlib.suppress(OSError):
        os.makedirs(MODELS, exist_ok=True)
        free = shutil.disk_usage(MODELS).free
    load1 = 0.0
    with contextlib.suppress(OSError, AttributeError):
        load1 = float(getattr(os, "getloadavg")()[0])
    return {"engine": "gnoc", "version": VERSION, "name": platform.node(), "os": sys.platform,
            "android": bool(on_android()), "gpu": kind, "vram": int(vram or 0), "ram": int(ram_bytes()),
            "disk_free": int(free), "llama_cpp": bool(server_path()), "models": len(models()),
            "cpu_count": int(os.cpu_count() or 0), "arch": platform.machine(),
            "load1": round(load1, 2), "variant": str(build_info().get("variant") or ""),
            "release": _release_version()}


# ------------------------------------------------------------------ HTTP
_LOCAL_NAMES = {"127.0.0.1", "localhost", "::1", "[::1]"}


_OWN_NAMES: set = set()


def _own_names():
    """This computer's names, lower case: its host name, the name with .local (mDNS) and its full name."""
    if not _OWN_NAMES:
        with contextlib.suppress(OSError):
            n = socket.gethostname().lower()
            _OWN_NAMES.update({n, n.split(".")[0], n.split(".")[0] + ".local", n + ".local"})
            fq = socket.getfqdn().lower()
            if fq:
                _OWN_NAMES.add(fq)
        _OWN_NAMES.update(x.lower() for x in os.environ.get("GNOC_ENGINE_HOSTNAMES", "").replace(",", " ").split())
    return _OWN_NAMES


def _is_local(ip):
    """True for a caller on this computer itself."""
    return ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "gnoc-engine/" + VERSION
    # a connection that sends nothing (or reads nothing) for this long is closed: 300 half-sent requests held 300
    # threads open for good (engine QAQC 2026-12-19). Waiting on a model is not counted: no read or write is pending.
    timeout = float(os.environ.get("GNOC_ENGINE_CONN_TIMEOUT", "120") or 120)

    def log_message(self, fmt, *args):   # noqa: D401 - one line per request in the engine log
        sys.stderr.write(f"{time.strftime('%H:%M:%S')} {self.address_string()} {fmt % args}\n")

    # a web page must not be able to drive the engine through the visitor's browser: no cross-site origins, and
    # the Host header has to be this server (a DNS-rebinding page reaches 127.0.0.1 under its own host name)
    def _keyed(self):
        """With GNOC_ENGINE_KEY set, a caller on another computer must send it. Callers on this computer need
        none, so gnoc itself and local tools keep working unchanged."""
        # the key it started with stays required: share.json deleted under a shared engine (`share off` whose stop
        # did not land) let every computer on the network in with no key (engine QAQC 2026-12-19)
        key = engine_key() or getattr(self.server, "start_key", "")
        if not key or _is_local(self.client_address[0]):
            return True
        sent = self.headers.get("Authorization") or ""
        return sent.startswith("Bearer ") and hmac.compare_digest(sent[7:].strip().encode(), key.encode())

    def _allowed(self):
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlsplit(origin).hostname not in _LOCAL_NAMES:
            return False
        raw = (self.headers.get("Host") or "").strip()
        host = raw[1:raw.index("]")] if raw.startswith("[") and "]" in raw else raw.rsplit(":", 1)[0] \
            if raw.count(":") == 1 else raw
        bound = self.server.server_address[0]
        if bound in ("127.0.0.1", "::1", "localhost"):
            return host in ("127.0.0.1", "localhost", "::1", "")
        # shared on the network: an address, localhost, or this computer's own name. Any other name is a page that
        # pointed its own domain at this computer (DNS rebinding) to read the engine through a visitor's browser;
        # a caller that sends the key is let through whatever name it used (a reverse proxy, a tunnel)
        if not host or host.lower() in ("localhost",) or host.lower() in _own_names():
            return True
        with contextlib.suppress(ValueError):
            ipaddress.ip_address(host.split("%")[0])
            return True
        key = engine_key() or getattr(self.server, "start_key", "")
        sent = self.headers.get("Authorization") or ""
        return bool(key) and sent.startswith("Bearer ") and hmac.compare_digest(sent[7:].strip().encode(),
                                                                                key.encode())

    def _length(self):
        """The request body's length: 400 for one that is not a number or below 0 (read(-1) waited for the caller to
        hang up), 413 over 256 MiB."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise EngineError("Content-Length is not a number", 400) from None
        if n < 0:
            raise EngineError("Content-Length is below 0", 400)
        if n > 256 << 20:
            raise EngineError("request too large", 413)
        return n

    def _raw_body(self):
        """The request body's bytes: by Content-Length, or chunk by chunk (Transfer-Encoding: chunked, which some
        HTTP clients send for a streamed upload: it was read as no body at all)."""
        if "chunked" not in (self.headers.get("Transfer-Encoding") or "").lower():
            n = self._length()
            return self.rfile.read(n) if n else b""
        out, total = [], 0
        while True:
            line = self.rfile.readline(1024)
            try:
                n = int(line.split(b";")[0].strip(), 16)
            except ValueError:
                self.close_connection = True
                raise EngineError("the chunked request body is malformed", 400) from None
            if n == 0:
                while self.rfile.readline(1024).strip():     # trailers, up to the blank line
                    pass
                return b"".join(out)
            total += n
            if total > 256 << 20:
                self.close_connection = True
                raise EngineError("request too large", 413)
            out.append(self.rfile.read(n))
            self.rfile.readline(8)                           # the CRLF after the chunk

    def _gone(self):
        """True when the caller has hung up (its end of the connection is closed). A caller that sent its next
        request already has bytes waiting, so it is not taken as gone."""
        try:
            ready, _w, _x = select.select([self.connection], [], [], 0)
            return bool(ready) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def _body(self):
        raw = self._raw_body()
        if not raw.strip():
            return {}
        try:
            d = json.loads(raw)
        except ValueError:
            raise EngineError("invalid JSON body", 400)
        if not isinstance(d, dict):
            raise EngineError("the body must be a JSON object", 400)
        return d

    def _send(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _stream(self, items, ctype="application/x-ndjson"):
        """Send dicts as NDJSON with chunked encoding. An error after the first byte goes out as an error line."""
        started = False
        try:
            for item in items:
                if not started:
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    started = True
                data = json.dumps(item).encode() + b"\n"
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()
        except EngineError as e:
            if not started:
                raise
            data = json.dumps({"error": _say(str(e))}).encode() + b"\n"
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        if not started:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _route(self, method):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        try:
            if not self._allowed():
                raise EngineError("forbidden", 403)
            if method in ("POST", "DELETE") and self.headers.get("Origin") and \
                    (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                # a page on any localhost port could POST text/plain (no CORS preflight) to pull, update or quantize;
                # a browser sends JSON only after a preflight, which this server does not grant (QAQC 2026-12-19)
                raise EngineError("a request from a web page must be application/json", 403)
            if not self._keyed():
                raise EngineError("this server needs its key: send Authorization: Bearer <GNOC_ENGINE_KEY>", 401)
            fn = ROUTES.get((method, path))
            if not fn:
                raise EngineError(f"no such endpoint: {method} {path}", 404)
            fn(self)
        except EngineError as e:
            self.close_connection = True   # the request body may be unread: do not reuse this connection
            with contextlib.suppress(OSError):
                self._send({"error": _say(str(e))}, e.status)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as e:  # noqa: BLE001 - one bad request must not take the server down
            self.close_connection = True   # as above: what is left of the request is never read as the next one
            with contextlib.suppress(OSError):
                self._send({"error": f"{type(e).__name__}: {e}"}, 500)

    def do_GET(self):
        self._route("GET")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")

    # ---- endpoints
    def h_gnoc_update(self):
        """POST /api/gnoc/update: install the newest signed engine release now (the paired gnoc chat's `gnoc update`
        asks for it). From another computer only when this engine has a key; then the key was already checked."""
        if not _is_local(self.client_address[0]) and not engine_key():
            raise EngineError("updating this engine from another computer needs its key: gnoc-engine share on", 403)
        if not _privacy_allows_updates():
            raise EngineError("updates are off on this computer (gnoc privacy, or GNOC_OFFLINE / "
                              "GNOC_NO_UPDATE_CHECK): turn them on to update the engine", 403)
        if not standalone():
            self._send(_update_whole_app())
            return
        res = self_update()
        if res.get("updated"):
            _restart_soon()
        self._send(res)

    def h_gnoc_image(self):
        """POST /api/gnoc/image {prompt, negative?, width?, height?, steps?, seed?, model?, quality?}: a PNG (base64)
        in the last streamed row; the rows before say what is being installed or drawn. A paired computer uses this
        card. quality: fast (default) or full."""
        b = self._body()

        def work(prog):
            png, info = make_image(b.get("prompt"), b.get("negative") or "", b.get("width"), b.get("height"),
                                   b.get("steps"), b.get("seed", -1), b.get("model"), prog, b.get("quality"))
            import base64
            prog(dict(info, status="image", image=base64.b64encode(png).decode()))
        self._progress_stream(b, work)

    def h_root(self):
        data = b"gnoc engine is running"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @contextlib.contextmanager
    def _runner(self, body, name, embed=False, load_only=False):
        """The loaded model for this request: taken with the request's window and keep_alive, given back when the
        answer is complete (or the caller is gone)."""
        ka = body.get("keep_alive")
        opts = body.get("options")
        num_ctx = opts.get("num_ctx") if isinstance(opts, dict) else None
        hw = _hw({"params": opts}) if isinstance(opts, dict) else {}
        only = {"load_only": True} if load_only else {}
        r = POOL.take(name, num_ctx, ka, embed=embed, hw=hw, **only)
        _REQ.load_s = r.loaded_in if r.__dict__.pop("first_take", False) else 0.0
        try:
            yield r
        finally:
            POOL.give(r, ka, **only)

    def _answer(self, body, chunks, shape=lambda ch: ch):
        """Send chat chunks as the caller asked: one object for stream:false, else a line per chunk."""
        if body.get("stream") is False:
            self._send(shape(collect(self._watched(chunks))))
        else:
            self._stream(shape(ch) for ch in chunks)

    def _watched(self, chunks):
        """chunks, stopped when the caller hangs up: an unstreamed answer has nothing to write until it is done, so
        a caller that gave up was never noticed and the model kept the GPU busy to the end of an answer nobody
        would read (engine QAQC 2026-12-19)."""
        last = time.monotonic()
        try:
            for ch in chunks:
                if time.monotonic() - last > 0.5:
                    last = time.monotonic()
                    if self._gone():
                        self.close_connection = True
                        raise Cancelled("the caller went away", 499)
                yield ch
        finally:
            close = getattr(chunks, "close", None)
            if close:
                close()

    @staticmethod
    def _refuse_embedder(man, instead, verb):
        raise EngineError(f"{shown(man['name'])} is an embedding model: it makes vectors{instead}, it does not "
                          f"{verb}", 400)

    @staticmethod
    def _refuse_reranker(man, instead, verb):
        raise EngineError(f"{shown(man['name'])} is a reranker model: it scores passages against a query{instead}, "
                          f"it does not {verb}", 400)

    def h_chat(self):
        body = self._body()
        name = body.get("model") or ""
        man = need(name)
        if not body.get("messages"):
            return self._load_only(name, body, "message")
        if not isinstance(body["messages"], list) or not any(isinstance(m, dict) for m in body["messages"]):
            raise EngineError('messages must be a list of {"role": ..., "content": ...}', 400)
        if is_reranker(man):
            self._refuse_reranker(man, " (/v1/rerank)", "chat")
        if is_embedder(man):
            self._refuse_embedder(man, " (/api/embed)", "chat")
        with self._runner(body, name) as r:
            self._answer(body, chat_stream(r, body, man))

    def _load_only(self, name, body, field):
        """No prompt: keep_alive 0 unloads the model, anything else loads it (how gnoc frees and warms a card)."""
        ka = body.get("keep_alive")
        base = {"model": shown(canon(name)), "created_at": _now().isoformat(), "done": True}
        base[field] = {"role": "assistant", "content": ""} if field == "message" else ""
        if ka is not None:
            keep_resident(name, body if keep_alive_secs(ka) < 0 else None)
        if ka is not None and keep_alive_secs(ka) == 0:
            POOL.unload(name)
            return self._send(dict(base, done_reason="unload"))
        # with a time it is gnoc saying which model it uses next and for how long; without one it is any program warming
        # a model up, and that one loads beside a lead that is kept
        with self._runner(body, name, load_only=ka is not None) as r:
            read_ahead(r, body.get("read_ahead"))
        self._send(dict(base, done_reason="load"))

    def _embed(self, body, texts):
        """Shared by /api/embed and /api/embeddings: (vectors, prompt tokens, seconds, runner load seconds, the
        model), or None when there was nothing to embed and the call only loaded or unloaded the model."""
        name = body.get("model") or ""
        man = need(name)
        if is_reranker(man):
            self._refuse_reranker(man, " (/v1/rerank)", "make vectors")
        if not texts:
            self._load_only(name, body, "response")
            return None
        if not all(isinstance(t, str) for t in texts):
            raise EngineError("input must be a string or a list of strings", 400)
        t0 = time.time()
        with self._runner(body, name, embed=True) as r:
            vecs, n = embed(r, texts, man, truncate=body.get("truncate") is not False)
            load = _load_secs(r)
        return vecs, n, time.time() - t0, load, man

    def h_embed(self):
        b = self._body()
        inp = b.get("input")
        got = self._embed(b, [inp] if isinstance(inp, str) else list(inp or []))
        if got:
            vecs, n, secs, load, man = got
            self._send({"model": shown(man["name"]), "embeddings": vecs, "total_duration": int(secs * 1e9),
                        "load_duration": int(load * 1e9), "prompt_eval_count": n})

    def h_embeddings(self):
        """The older single-text call some clients still make."""
        b = self._body()
        got = self._embed(b, [b["prompt"]] if b.get("prompt") else [])
        if got:
            self._send({"embedding": got[0][0] if got[0] else []})

    def _rerank_name(self, body):
        """The reranker a /v1/rerank call names; with none named, the only stored reranker (or a clear refusal)."""
        name = str(body.get("model") or "").strip()
        if name:
            return name
        have = [m["name"] for m in models() if is_reranker(m)]
        if len(have) == 1:
            return have[0]
        if not have:
            raise EngineError("no reranker model is stored: pull one (gnoc engine pull <owner/repo>), then ask again",
                              400)
        raise EngineError("say which reranker model to use; stored rerankers: "
                          + ", ".join(shown(n) for n in have), 400)

    def h_rerank(self):
        """POST /v1/rerank (and /rerank, /reranking, /v1/reranking, /api/rerank): score passages against a query.
        Request accepts Jina/Cohere documents=[...] or TEI texts=[...]; the answer carries results sorted best
        first, each with the original index and relevance_score."""
        b = self._body()
        name = self._rerank_name(b)
        man = need(name)
        if not is_reranker(man):
            raise EngineError(f"{shown(man['name'])} is not a reranker model: it cannot rank passages. Pull a "
                              "reranker GGUF (for example gpustack/bge-reranker-v2-m3-GGUF:Q8_0).", 400)
        query = b.get("query")
        if not isinstance(query, str) or not query.strip():
            raise EngineError("query must be a non-empty string", 400)
        if len(query) > RERANK_MAX_CHARS:
            raise EngineError(f"query is too long ({RERANK_MAX_CHARS} characters at most)", 400)
        docs_in = b.get("documents") if b.get("documents") is not None else b.get("texts")
        if not isinstance(docs_in, list) or not docs_in:
            raise EngineError("documents must be a non-empty list of strings", 400)
        if len(docs_in) > RERANK_MAX_DOCS:
            raise EngineError(f"at most {RERANK_MAX_DOCS} documents in one rerank call", 400)
        docs = []
        for x in docs_in:
            if isinstance(x, dict):
                x = x.get("text")
            if not isinstance(x, str):
                raise EngineError("each document must be a string (or an object with a text string)", 400)
            docs.append(x[:RERANK_MAX_CHARS])
        top_n = b.get("top_n")
        if top_n is not None:
            try:
                top_n = int(top_n)
            except (TypeError, ValueError):
                raise EngineError("top_n must be a whole number", 400) from None
            if top_n < 1:
                raise EngineError("top_n must be at least 1", 400)
            top_n = min(top_n, len(docs))
        t0 = time.time()
        with self._runner(b, name, embed=True) as r:
            results, n = rerank(r, query, docs, man, top_n=top_n)
            load = _load_secs(r)
        if b.get("return_documents") is True or b.get("return_text") is True:
            for row in results:
                row["document"] = {"text": docs[row["index"]]}
        self._send({"model": shown(man["name"]), "object": "list", "results": results,
                    "usage": {"prompt_tokens": n, "total_tokens": n},
                    "total_duration": int((time.time() - t0) * 1e9), "load_duration": int(load * 1e9)})

    def h_generate(self):
        body = self._body()
        name = body.get("model") or ""
        man = need(name)
        if not body.get("prompt") and not body.get("images"):
            return self._load_only(name, body, "response")
        if is_reranker(man):
            self._refuse_reranker(man, " (/v1/rerank)", "write")
        if is_embedder(man):
            self._refuse_embedder(man, " (/api/embed)", "write")
        msgs = ([{"role": "system", "content": body["system"]}] if body.get("system") else []) + [
            {"role": "user", "content": body.get("prompt") or "", "images": body.get("images") or []}]

        def as_generate(ch):
            m = ch.pop("message", {})
            ch["response"] = m.get("content") or ""
            if m.get("thinking"):
                ch["thinking"] = m["thinking"]
            return ch

        def with_context(r, chunks):
            # Ollama's `context`: the prompt and the answer as tokens, for a caller that sends it back to go on
            content, thinking = [], []
            for ch in chunks:
                m = ch.get("message") or {}
                content.append(m.get("content") or "")
                thinking.append(m.get("thinking") or "")
                if ch.get("done") and not body.get("images"):
                    got = generate_context(r, dict(body, messages=msgs), man, "".join(thinking), "".join(content))
                    if got is not None:
                        ch["context"] = got
                yield ch
        own = body.get("raw") or body.get("suffix") not in (None, "") or body.get("context")
        with self._runner(body, name) as r:
            if own:     # raw, fill in the middle, or going on from a context: llama-server's completion endpoints
                self._answer(body, completion_stream(r, body, man), as_generate)
            else:
                self._answer(body, with_context(r, chat_stream(r, dict(body, messages=msgs), man)), as_generate)

    def h_show(self):
        b = self._body()
        self._send(show(b.get("model") or b.get("name") or ""))

    def _progress_stream(self, body, work):
        """Run work(progress) on a thread; its progress dicts are the response stream (or only the end, unstreamed).
        When the caller hangs up, the next progress report stops the work: nobody is left to want the download."""
        import queue
        q = queue.Queue()
        gone = threading.Event()

        def report(row):
            if gone.is_set():
                raise Cancelled("the caller went away", 499)
            q.put(row)

        def run():
            try:
                work(report)
                q.put({"status": "success"})
            except EngineError as e:
                q.put({"error": _say(str(e)), "_status": e.status})
            except Exception as e:  # noqa: BLE001
                q.put({"error": f"{type(e).__name__}: {e}", "_status": 500})
            q.put(None)

        threading.Thread(target=run, daemon=True).start()

        def items():
            while True:
                it = q.get()
                if it is None:
                    return
                yield it
        if body.get("stream") is False:
            last = {}
            for it in items():
                if it.get("status") == "success" and last:
                    # keep the last row's payload (result, image, counts): folding the terminal success row
                    # over it used to drop a repair result or the picture from a stream:false call
                    last = dict(last, status="success")
                else:
                    last = it
            status = last.pop("_status", 200) if "error" in last else 200
            return self._send(last, status)
        try:
            self._stream({k: v for k, v in it.items() if k != "_status"} for it in items())
        except OSError:
            gone.set()
            raise

    def h_pull(self):
        b = self._body()
        src = b.get("model") or b.get("name") or ""
        local = _is_local(self.client_address[0])
        self._progress_stream(b, lambda prog: pull(src, b.get("as") or None, b.get("parameters"), prog, local))

    def h_create(self):
        b = self._body()
        name, src = b.get("model") or b.get("name") or "", b.get("from") or ""
        if not name or not src:
            raise EngineError("create needs model and from", 400)

        def work(prog):
            prog({"status": f"using existing layer {src}"})
            create(name, src, b.get("parameters"))
        self._progress_stream(b, work)

    def h_delete(self):
        b = self._body()
        name = b.get("model") or b.get("name") or ""
        need(name)
        POOL.unload(name)
        delete(name)
        self._send({})

    def h_gnoc_check(self):
        """GET /api/gnoc/check: every stored model whose files are missing or damaged, and what is wrong with each.
        gnoc chat asks this at start, so a role whose model was deleted is offered a repair before the first turn."""
        def size(m):    # what a repair downloads: only the engram table when that is all that is missing
            whole = all(os.path.isfile(p) for p in _parts(m["model"]))
            table = missing_table(m["model"], str((m.get("info") or {}).get("family") or "")) \
                if whole and not m.get("ple") else None
            return table[2] if table else m.get("size") or 0
        self._send({"models": [{"name": shown(m["name"]), "why": why, "source": m.get("source") or "",
                                "size": size(m)} for m, why in broken()]})

    def h_gnoc_repair(self):
        """POST /api/gnoc/repair {model, deep?, stream?}: erase what is left of a broken model and download it again
        (repair()). The progress rows of a pull, then one row {"status": "repaired" | "whole", "result": {...}}."""
        b = self._body()
        name = b.get("model") or b.get("name") or ""
        if not name:
            raise EngineError("repair needs a model", 400)
        local = _is_local(self.client_address[0])

        def work(prog):
            res = repair(name, prog, local_ok=local, deep=bool(b.get("deep")))
            prog({"status": "repaired" if res["repaired"] else "whole", "result": res})
        self._progress_stream(b, work)

    def h_gnoc_quantize(self):
        """POST /api/gnoc/quantize {model, quant?, stream?}: make a stored model smaller with llama-quantize
        (quantize()). The progress rows, then one row {"status": "success", "result": {name, size, quant}}."""
        b = self._body()
        name = b.get("model") or b.get("name") or ""
        if not name:
            raise EngineError("quantize needs a model", 400)
        if b.get("cancel"):     # {"cancel": true}: stop the copy being made (or waiting), the model stays as it was
            self._send({"status": "cancelled" if cancel_quantize(name) else "nothing to cancel"})
            return

        def work(prog):
            man = quantize(name, b.get("quant") or None, prog)
            prog({"status": "quantized", "result": {"name": shown(man["name"]), "size": man.get("size") or 0,
                                                    "quant": (man.get("quantized") or {}).get("to") or ""}})
        self._progress_stream(b, work)

    def h_v1_models(self):
        self._send({"object": "list", "data": [{"id": shown(m["name"]), "object": "model", "owned_by": "gnoc",
                                                 "created": 0} for m in models()]})

    def h_v1(self):
        """The OpenAI-compatible endpoints go to llama-server as they are, once the model they name is loaded."""
        raw = self._raw_body() or b"{}"
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise AttributeError("not an object")
            name = body.get("model") or ""
        except (ValueError, AttributeError):
            raise EngineError("invalid JSON body", 400)
        man = need(name)
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        vectors = path.endswith("/embeddings")
        if is_reranker(man):
            self._refuse_reranker(man, " (/v1/rerank)", "chat")
        if is_embedder(man) and not vectors:
            self._refuse_embedder(man, "", "chat")
        with self._runner(body, name, embed=vectors) as r:
            c = r.conn(timeout=1800)
            try:
                try:
                    c.request("POST", path, raw, {"Content-Type": "application/json"})
                    resp = c.getresponse()
                except _UPSTREAM_LOST as e:
                    raise _dropped(r, e)
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.getheader("Content-Type") or "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                # llama-server names the model by its file (blobs/sha256-...): the caller gets the name it asked for
                def fix(b):
                    return (b.replace(json.dumps(blob_path(man["model"]))[1:-1].encode(), shown(man["name"]).encode())
                            .replace(b'"model":"' + os.path.basename(blob_path(man["model"])).encode() + b'"',
                                     b'"model":"' + shown(man["name"]).encode() + b'"'))
                events = (resp.getheader("Content-Type") or "").startswith("text/event")
                tail = b""
                try:
                    while True:
                        data = resp.read1(65536) if events else resp.read()
                        if not data:
                            break
                        if events:     # whole lines only, so a name is never split between two reads
                            data, tail = tail + data, b""
                            cut = data.rfind(b"\n") + 1
                            data, tail = data[:cut], data[cut:]
                            if not data:
                                continue
                        data = fix(data)
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                        self.wfile.flush()
                    if tail:
                        data = fix(tail)
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                except _UPSTREAM_LOST:
                    # llama-server went away in the middle: the chunks end (with an error event for a stream), so
                    # the caller sees a finished response rather than a connection that hangs
                    if events:
                        err = json.dumps({"error": {"message": f"llama-server stopped answering for {shown(r.name)}",
                                                    "type": "server_error"}}).encode()
                        data = b"data: " + err + b"\n\n"
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                    self.close_connection = True
                self.wfile.write(b"0\r\n\r\n")
            finally:
                c.close()


ROUTES = {("GET", "/"): Handler.h_root,
          ("GET", "/api/version"): lambda h: h._send(version()),
          ("POST", "/api/gnoc/update"): Handler.h_gnoc_update,
          ("POST", "/api/gnoc/image"): Handler.h_gnoc_image,
          ("GET", "/api/gnoc/check"): Handler.h_gnoc_check,
          ("POST", "/api/gnoc/repair"): Handler.h_gnoc_repair,
          ("POST", "/api/gnoc/quantize"): Handler.h_gnoc_quantize,
          ("GET", "/api/tags"): lambda h: h._send(tags(
              "all=1" in (urllib.parse.urlsplit(h.path).query or "").split("&"))),
          ("GET", "/api/machine"): lambda h: h._send(machine()),
          ("GET", "/api/ps"): lambda h: h._send(ps()),
          ("POST", "/api/show"): Handler.h_show,
          ("POST", "/api/chat"): Handler.h_chat,
          ("POST", "/api/generate"): Handler.h_generate,
          ("POST", "/api/embed"): Handler.h_embed,
          ("POST", "/api/embeddings"): Handler.h_embeddings,
          ("POST", "/api/rerank"): Handler.h_rerank,
          ("POST", "/v1/rerank"): Handler.h_rerank,
          ("POST", "/rerank"): Handler.h_rerank,
          ("POST", "/reranking"): Handler.h_rerank,
          ("POST", "/v1/reranking"): Handler.h_rerank,
          ("POST", "/api/pull"): Handler.h_pull,
          ("POST", "/api/create"): Handler.h_create,
          ("DELETE", "/api/delete"): Handler.h_delete,
          ("GET", "/v1/models"): Handler.h_v1_models,
          ("POST", "/v1/chat/completions"): Handler.h_v1,
          ("POST", "/v1/completions"): Handler.h_v1,
          ("POST", "/v1/embeddings"): Handler.h_v1}


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # SO_REUSEADDR on Windows lets a second program bind the same port and take requests meant for the engine:
    # there it is SO_EXCLUSIVEADDRUSE instead (engine QAQC 2026-12-19)
    allow_reuse_address = os.name != "nt"
    request_queue_size = 64
    # connections open at once from one other computer: each holds a thread, and a shared engine's network could
    # open thousands (callers on this computer are not counted)
    PER_HOST = int(os.environ.get("GNOC_ENGINE_MAX_CONN", "32") or 32)

    def __init__(self, *a, **kw):
        self._conns = collections.Counter()
        self._conns_lock = threading.Lock()
        super().__init__(*a, **kw)

    def process_request(self, request, client_address):
        ip = client_address[0]
        if not _is_local(ip):
            with self._conns_lock:
                if self._conns[ip] >= self.PER_HOST:
                    self.shutdown_request(request)   # too many open from there: this one is closed at once
                    return
                self._conns[ip] += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            ip = client_address[0]
            if not _is_local(ip):
                with self._conns_lock:
                    self._conns[ip] -= 1
                    if self._conns[ip] <= 0:
                        del self._conns[ip]

    def server_bind(self):
        # HTTPServer.server_bind asks reverse DNS for its own address (socket.getfqdn) before it listens: where the
        # resolver does not answer for 127.0.0.1 (the macOS CI runner, ~30 s) the port stayed shut that long
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), self.server_address[1]


def _resident_file():
    return os.path.join(HOME, "resident.json" if _PORT in (None, 11434) else f"resident-{_PORT}.json")


def _resident():
    try:
        with open(_resident_file()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("model"), str) else None
    except (OSError, ValueError):
        return None


def keep_resident(name, body):
    """Write down the model a caller loaded for good (keep_alive below 0), so a restarted engine loads it again before
    anybody asks. body None: this model is no longer kept for good."""
    with contextlib.suppress(OSError):
        if body is None:
            if canon((_resident() or {}).get("model") or "") == canon(name):
                os.remove(_resident_file())
            return
        opts = body.get("options")
        row = {"model": name, "num_ctx": opts.get("num_ctx") if isinstance(opts, dict) else None,
               "read_ahead": body.get("read_ahead")}
        os.makedirs(HOME, exist_ok=True)
        tmp = f"{_resident_file()}.{os.getpid()}.{threading.get_ident()}.tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:   # it holds a prompt
            json.dump(row, f)
        os.replace(tmp, _resident_file())


# A few words too, not only the prompt: writing one token at a time runs other GPU programs and touches other experts than
# reading does, and the first real answer waited up to 1.5 s after its first token for them (35B, RX 7700S, 2026-12-29).
READ_AHEAD_TOKENS = 8


def _cached_tokens(usage, timings):
    """The prompt tokens llama-server had read already (its timings say cache_n, its usage block cached_tokens)."""
    det = usage.get("prompt_tokens_details")
    try:
        return int(timings.get("cache_n") or (det.get("cached_tokens") if isinstance(det, dict) else 0) or 0)
    except (TypeError, ValueError):
        return 0


def read_ahead(r, ask):
    """Have a loaded model read a prompt nobody is waiting for ("read_ahead": a chat body, gnoc's own field), so the
    first message that starts the same way finds it read, and the model's pages in memory. Never beside another request."""
    if not isinstance(ask, dict) or not isinstance(ask.get("messages"), list) or not ask["messages"] or r.active != 1:
        return
    body = {"messages": ask["messages"], "think": ask.get("think"), "options": {"num_predict": READ_AHEAD_TOKENS}}
    r.reading_ahead = 1
    try:
        for _ in chat_stream(r, body, r.man):
            pass
    except Exception as e:  # noqa: BLE001 - the message itself says what is wrong
        print(f"gnoc-engine: {shown(r.name)}: reading ahead failed: {str(e)[:200]}", flush=True)
    finally:
        r.reading_ahead = 0


def load_resident():
    """Load the model that was in memory for good when the last engine stopped. -> its name, or ''."""
    row = _resident()
    if not row or os.environ.get("GNOC_PRELOAD", "1").strip().lower() in _OFF:
        return ""
    try:
        ctx = row.get("num_ctx")
        r = POOL.take(row["model"], ctx if isinstance(ctx, int) else None, -1)
        try:
            read_ahead(r, row.get("read_ahead"))
        finally:
            POOL.give(r, -1)
    except Exception as e:  # noqa: BLE001 - removed, or no room for it now: the first message says it properly
        print(f"gnoc-engine: {row['model']} was not loaded at start: {str(e)[:200]}", flush=True)
        return ""
    return str(row["model"])


def serve(host=None, port=None):
    h, p = addr()
    host, port = host or h, port or p
    os.makedirs(HOME, exist_ok=True)
    srv = _Server((host, port), Handler)
    _restart_on_windows.server = srv
    global _PORT
    _PORT = srv.server_address[1]
    srv.start_key = engine_key()
    stop_orphans()
    sweep_quant_parts()
    with open(pidfile(), "w") as f:
        json.dump({"pid": os.getpid(), "addr": f"{host}:{port}"}, f)

    def reaper():
        while not POOL.closed:
            time.sleep(2)
            POOL.reap()

    threading.Thread(target=reaper, daemon=True).start()
    threading.Thread(target=load_resident, daemon=True, name="gnoc-engine-resident").start()

    def bye(*_a):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, bye)
    if share_conf().get("auto_update") and standalone():
        threading.Thread(target=_auto_update_loop, daemon=True, name="gnoc-engine-self-update").start()
    if host not in ("127.0.0.1", "::1", "localhost") and not engine_key():
        sys.stderr.write(f"WARNING: listening on {host} with no key: anyone who can reach this address can use and "
                         "change your models. Set GNOC_ENGINE_KEY, or only do this on a network you trust.\n")
    sys.stderr.write(f"gnoc engine {VERSION} listening on {host}:{port}  models: {MODELS}  "
                     f"llama-server: {server_path() or 'NOT INSTALLED (gnoc engine install)'}\n")
    try:
        srv.serve_forever()
    finally:
        stop_quantizers()
        POOL.close()
        srv.server_close()
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            with open(pidfile()) as f:
                mine = int(json.load(f)["pid"]) == os.getpid()
            if mine:        # another engine started since owns the file now
                os.remove(pidfile())


# ------------------------------------------------------------------ talking to a server (the engine or an Ollama)
def _client_headers():
    key = os.environ.get("GNOC_ENGINE_KEY")
    return dict({"Content-Type": "application/json"}, **({"Authorization": f"Bearer {key}"} if key else {}))


def api(host, path, body=None, method=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://{host}{path}", data, _client_headers(),
                                 method=method or ("POST" if data is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        with e:
            raw = e.read().decode(errors="replace")
        raise EngineError(_error_text(raw)[:400] or f"HTTP {e.code}", e.code)
    except (urllib.error.URLError, OSError) as e:
        raise EngineError(f"the model server at {host} did not answer: {getattr(e, 'reason', e)}", 502)
    except ValueError as e:
        raise EngineError(f"the model server at {host} sent an unreadable answer: {e}", 502)


def who(host, timeout=2):
    """'gnoc' when gnoc's engine answers at host, 'ollama' when an Ollama does, '' when nothing does."""
    try:
        v = api(host, "/api/version", timeout=timeout)
    except Exception:  # noqa: BLE001
        return ""
    return "gnoc" if v.get("engine") == "gnoc" else ("ollama" if v.get("version") else "")


def _bar(row, state):
    if not sys.stdout.isatty():
        if row.get("status") != state.get("last"):
            state["last"] = row.get("status")
            print("  " + str(row.get("status")), flush=True)
        return
    total, done = row.get("total") or 0, row.get("completed") or 0
    if total:
        t0 = state.setdefault(("t", row.get("status")), (time.time(), done))
        rate = (done - t0[1]) / max(time.time() - t0[0], .5) / 1e6
        sys.stdout.write(f"\r\x1b[2K  {str(row.get('status'))[:56]:<56} {100 * done / total:5.1f}%  "
                         f"{done / 1e9:.2f}/{total / 1e9:.2f} GB  {rate:.0f} MB/s")
    else:
        sys.stdout.write(f"\r\x1b[2K  {row.get('status')}\n")
    sys.stdout.flush()


def _error_text(raw):
    """The message in a server's error body: its JSON "error" when it has one, else the body as it is."""
    try:
        return str(json.loads(raw).get("error") or raw)
    except (ValueError, AttributeError):
        return str(raw)


@contextlib.contextmanager
def _rows(host, path, body, timeout, lost, limit=400, method="POST"):
    """POST body and hand back the response's JSON lines, one dict at a time. Every way the call can fail
    becomes an EngineError here: an error line in the stream, an HTTP error (with the server's own message), a
    dropped connection (`lost` says whose)."""
    req = urllib.request.Request(f"http://{host}{path}", json.dumps(body).encode(), _client_headers(), method=method)

    def rows(resp):
        for line in resp:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as e:
                raise EngineError(f"{lost}: {e}", 502)
            if row.get("error"):
                raise EngineError(str(row["error"]))
            yield row
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            yield rows(resp)
    except urllib.error.HTTPError as e:
        with e:
            raw = e.read().decode(errors="replace")
        raise EngineError(_error_text(raw)[:limit], e.code)
    except (urllib.error.URLError, OSError) as e:
        raise EngineError(f"{lost}: {getattr(e, 'reason', e)}", 502)


def _streamed(host, path, body, show=True, method="POST", timeout=None, on_row=None):
    """POST and follow a progress stream (/api/pull, /api/create) on the engine or an Ollama. Raises EngineError.
    on_row gets every progress row instead of the terminal bar: a caller with its own display (gnoc chat's status
    line) draws it there, because a raw carriage-return bar under the chat's input bar is never seen."""
    state = {}
    try:
        with _rows(host, path, body, timeout or 86400, f"the model server at {host} did not finish",
                   method=method) as rows:
            for row in rows:
                if on_row is not None:
                    on_row(row)
                elif show:
                    _bar(row, state)
    finally:
        if on_row is None and show and sys.stdout.isatty():
            sys.stdout.write("\r\x1b[2K")
            sys.stdout.flush()


def remote_pull(host, source, show=True, on_row=None):
    _streamed(host, "/api/pull", {"model": source, "stream": True}, show, on_row=on_row)


def remote_create(host, name, source, params=None, show=False):
    _streamed(host, "/api/create", {"model": name, "from": source, "parameters": params or {}, "stream": True}, show)


def remote_repair(host, name, on_row=None, deep=False):
    """Ask the engine at host to repair a model (POST /api/gnoc/repair). Returns repair()'s result. An engine
    older than the endpoint answers 404 'no such endpoint', which is raised as it is."""
    out = {}

    def row(r):
        if isinstance(r.get("result"), dict):
            out.update(r["result"])
        if on_row is not None:
            on_row(r)
    _streamed(host, "/api/gnoc/repair", {"model": name, "deep": bool(deep), "stream": True}, show=False,
              on_row=row)
    return out


def remote_check(host, timeout=3):
    """[{name, why, source, size}] for the broken models of the engine at host; None when it cannot say (not
    running, an Ollama, or an engine older than GET /api/gnoc/check)."""
    try:
        got = api(host, "/api/gnoc/check", timeout=timeout)
    except Exception:  # noqa: BLE001 - not a gnoc engine, or not reachable: nothing known
        return None
    rows = got.get("models") if isinstance(got, dict) else None
    return [r for r in rows if isinstance(r, dict) and r.get("name")] if isinstance(rows, list) else None


def remote_delete(host, name):
    api(host, "/api/delete", {"model": name}, method="DELETE", timeout=180)   # api() says what went wrong


# ------------------------------------------------------------------ running it in the background
def running():
    """{'pid', 'addr'} of the background engine when it is alive, else None."""
    try:
        with open(pidfile()) as f:
            d = json.load(f)
        int(d["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # asked over HTTP, not with a signal: os.kill(pid, 0) ENDS the process on Windows, and a pid can be reused
    return d if who(_dial(d.get("addr")), 1) == "gnoc" else None


def _console_python():
    """python.exe, not pythonw.exe, for the server on Windows: pythonw has no console even a hidden one, so each console
    program it starts (nvidia-smi every few seconds, llama-server) would flash a terminal window of its own. Started
    with CREATE_NO_WINDOW, python.exe gets a hidden console that all of them share."""
    exe = sys.executable
    if os.name == "nt" and os.path.basename(exe).lower() == "pythonw.exe":
        alt = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.isfile(alt):
            return alt
    return exe


def _hide_child_consoles():
    """The same, for a server already started without a console (an older start, or pythonw by hand)."""
    if os.name == "nt":
        with contextlib.suppress(Exception):
            import gnoc_compat
            gnoc_compat.hide_child_consoles()


def start(wait=15):
    """Start the engine in the background unless something already answers on its address. Returns
    ('started'|'running'|'ollama'|'no-llama'|'failed', detail)."""
    host, port = addr()
    at = f"{'127.0.0.1' if host in ('0.0.0.0', '::', '') else host}:{port}"   # a shared engine is asked locally
    kind = who(at, 1)
    if kind == "gnoc":
        return "running", at
    if kind == "ollama":
        return "ollama", at
    if not server_path():
        return "no-llama", at
    os.makedirs(HOME, exist_ok=True)
    # Windows: CREATE_NO_WINDOW, never DETACHED_PROCESS. A detached server has no console at all, so every console
    # program it starts (llama-server, nvidia-smi, the --help probes) got a NEW visible terminal window of its own:
    # the "terminal keeps popping up" reported 2026-12-01. A hidden console is inherited by all of them.
    kw = {"creationflags": 0x08000000 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
    with open(LOG, "ab") as lf:
        subprocess.Popen([_console_python(), os.path.abspath(__file__), "serve"], stdout=lf, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, **kw)
    end = time.time() + wait
    while time.time() < end:
        if who(at, 1) == "gnoc":
            return "started", at
        time.sleep(0.2)
    return "failed", f"nothing answered at {at} in {wait}s (see {LOG})"


def stop():
    """End the background engine. True when it stopped, None when it was not running, False when it is still
    answering a minute later (a loaded model writes its conversation to disk first) (it said "stopped" then too)."""
    d = running()
    if not d:
        return None
    with contextlib.suppress(OSError):    # a pid file another engine's start replaced: the check below says
        if os.name == "nt":   # no SIGTERM handler there: end the server and the llama-server under it
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(int(d["pid"]))], capture_output=True)
        else:
            os.kill(int(d["pid"]), signal.SIGTERM)
    for _ in range(600):
        if not running():
            return True
        time.sleep(0.1)
    return False


def enabled():
    """True when this install uses gnoc's engine as its local model server (set by setup, or `gnoc engine start`)."""
    return os.path.exists(os.path.join(HOME, "enabled"))


def enable(on=True):
    os.makedirs(HOME, exist_ok=True)
    p = os.path.join(HOME, "enabled")
    if on:
        open(p, "w").close()
    else:
        with contextlib.suppress(OSError):
            os.remove(p)


def ensure():
    """Called when gnoc starts: bring the engine up if this install uses it and nothing is listening. Quiet, and
    never raises."""
    try:
        if enabled() and server_path():
            return start(wait=10)[0] in ("started", "running")
    except Exception:  # noqa: BLE001
        pass
    return False


# ------------------------------------------------------------------ a chat in the terminal
def _ask(at, model, messages, out=sys.stdout):
    """Stream one answer to the terminal; returns its text. The model's reasoning is not printed."""
    body = {"model": model, "messages": messages, "stream": True, "keep_alive": "30m"}
    said, thinking = [], False
    with _rows(at, "/api/chat", body, 1800, f"the engine at {at} stopped answering", limit=500) as rows:
        for row in rows:
            msg = row.get("message") or {}
            if msg.get("thinking") and not thinking and not said:
                thinking = True
                out.write("(thinking...)\r")
                out.flush()
            if msg.get("content"):
                if thinking:
                    out.write("              \r")
                    thinking = False
                said.append(msg["content"])
                out.write(msg["content"])
                out.flush()
    out.write("\n")
    return "".join(said)


def run_chat(model, prompt=None, ask=input, out=sys.stdout):
    """`run <model>`: a plain conversation with a stored model. One question when prompt is given."""
    need(model)
    st, detail = start()
    if st == "ollama":
        raise EngineError(f"an Ollama is listening on {detail}, not the engine: stop it, or set GNOC_ENGINE_ADDR")
    if st == "no-llama":
        raise EngineError(_say("llama.cpp is not installed yet: gnoc engine install"), 503)
    if st == "failed":
        raise EngineError(detail)
    at = "%s:%d" % addr()
    messages = []
    if prompt:
        _ask(at, model, [{"role": "user", "content": prompt}], out)
        return 0
    out.write(f"{shown(canon(model))}  ·  /bye to leave, /clear to start over (the first answer waits for the "
              "model to load)\n")
    while True:
        try:
            line = ask(">>> ").strip()
        except (EOFError, KeyboardInterrupt):
            out.write("\n")
            return 0
        if not line:
            continue
        if line in ("/bye", "/exit", "/quit"):
            return 0
        if line == "/clear":
            messages = []
            continue
        messages.append({"role": "user", "content": line})
        try:
            messages.append({"role": "assistant", "content": _ask(at, model, messages, out)})
        except KeyboardInterrupt:
            messages.pop()
            out.write("\n(stopped)\n")
        except EngineError as e:
            messages.pop()
            out.write(f"\n{e}\n")


# ------------------------------------------------------------------ command line
def _where(m):
    """'9.1 GB on the GPU, 4.2 GB in RAM' for a loaded model row of /api/ps."""
    on, size = int(m.get("size_vram") or 0), int(m.get("size") or 0)
    ram = max(0, size - on)
    return f"{_gb(on)} on the GPU" + (f", {_gb(ram)} in RAM (runs on the CPU)" if ram > size * 0.02 else "")


def _gb(n):
    return f"{(n or 0) / 1e9:.1f} GB"


def _status():
    host, port = addr()
    at = f"{host}:{port}"
    kind = who(at, 1)
    b = build_info()
    print(f"gnoc engine {VERSION}")
    print(f"  server      {at}  " + {"gnoc": "running", "ollama": "an Ollama is listening here, not the engine",
                                     "": _say("not running  (gnoc engine start)")}[kind])
    sp = server_path()
    print(f"  llama.cpp   {(b.get('tag', '') + ' ' + b.get('variant', '')).strip() or 'on PATH' if sp else ''}"
          + (f"  {sp}" if sp else _say("not installed  (gnoc engine install)")))
    kind_gpu, vram = gpu()
    print(f"  gpu         {kind_gpu or 'none found'}" + (f"  {_gb(vram)}" if vram else ""))
    _im = pick_image_model()
    print(f"  images      {IMAGE_MODELS[_im]['label']} ({IMAGE_MODELS[_im]['licence']}): "
          + ("ready" if image_ready(_im) else "installed on the first picture request (stable-diffusion.cpp and the "
             "model, " + ("about 5.4 GB" if _im == "sdxl" else "about 1.8 GB") + ")"))
    if software_vulkan():
        print(_say("  ⚠ Vulkan is running on llvmpipe, a software driver on the CPU: the GPU is not used and every "
                   "answer is slow.") + (f"  Fix: gnoc engine install --variant {CUDA_HINT}  then  gnoc engine restart"
                                         if kind_gpu == "nvidia" else "  Install the card's Vulkan driver, or: "
                                         "gnoc engine install --variant cpu"))
    elif kind_gpu == "nvidia" and "vulkan" in str(b.get("variant") or "") and os.path.isdir("/usr/lib/wsl/lib"):
        print("  tip         an NVIDIA card under WSL runs best on the CUDA build: gnoc engine install --variant "
              "cuda-12.8  then  gnoc engine restart")
    print(f"  store       {MODELS}  ({len(models())} models)")
    if kind == "gnoc":
        for m in api(at, "/api/ps", timeout=5).get("models") or []:
            print(f"  loaded      {m['name']}  ctx {m.get('context_length')}  {_where(m)}"
                  + (f"  {int(m['parallel'])} slots at once" if int(m.get("parallel") or 1) > 1 else ""))
    return 0


def _dial(a):
    """host:port to connect to for an engine listening at `a`: 0.0.0.0 and :: are every address, and Windows
    cannot connect to them (stop, share off and run silently did nothing there)."""
    host, _, port = str(a or "").rpartition(":")
    return f"{'127.0.0.1' if host.strip('[]') in ('0.0.0.0', '::', '') else host}:{port}"


def _at():
    return _dial("%s:%d" % addr())


def _cmd_help(rest, opt):
    print(_say(__doc__))


def _cmd_run(rest, opt):
    return run_chat(rest[0], " ".join(rest[1:]) or None)


def _cmd_serve(rest, opt):
    _hide_child_consoles()
    serve()


def _cmd_start(rest, opt):
    st, detail = start()
    enable(st in ("started", "running"))
    print({"started": f"engine started on {detail}", "running": f"engine already running on {detail}",
           "ollama": f"an Ollama is already listening on {detail}: stop it first, or give the engine its own "
                     f"address with GNOC_ENGINE_ADDR=127.0.0.1:11439 (and point gnoc at the same address)",
           "no-llama": _say("llama.cpp is not installed yet: gnoc engine install"),
           "failed": detail}[st])
    return 0 if st in ("started", "running") else 1


def _cmd_stop(rest, opt):
    enable(False)
    got = stop()
    if got is False:
        print(f"the engine is still answering on {_at()}: stop it there (or end process {running().get('pid')})"
              if running() else "the engine did not stop in time", file=sys.stderr)
        return 1
    print("engine stopped" if got else "the engine was not running")
    return 0


def _cmd_restart(rest, opt):
    stop()
    st, detail = start()
    print(f"engine restarted on {detail}" if st == "started" else _say(
        {"ollama": f"an Ollama is listening on {detail}", "no-llama": "llama.cpp is not installed yet: "
         "gnoc engine install", "running": f"something is still answering on {detail}"}.get(st, detail)))
    return 0 if st == "started" else 1


def _cmd_update(rest, opt):
    state = {}
    got = update(lambda r: _bar(r, state))
    print(f"\r\x1b[2Kllama.cpp {got['tag']} installed (was {got['was'] or 'none'}); models load with it from now on"
          if got["changed"] else f"llama.cpp {got['tag']} is the newest build")


def _cmd_install(rest, opt):
    state = {}
    got = install(opt("--variant"), opt("--tag"), lambda r: _bar(r, state))
    print(f"\r\x1b[2Kllama.cpp {got['tag']} ({got['variant']}) installed: {got['server']}")


def _cmd_ps(rest, opt):
    if who(_at(), 1) != "gnoc":
        print(_say("the engine is not running  (gnoc engine start)"))
        return 1
    rows = api(_at(), "/api/ps", timeout=5).get("models") or []
    for m in rows:
        print(f"  {m['name']:<60} ctx {m.get('context_length')}"
              + (f"  {int(m['parallel'])} slots" if int(m.get("parallel") or 1) > 1 else "")
              + f"  {_where(m)}  " + ("kept loaded" if m.get("kept") else f"until {str(m.get('expires_at'))[11:19]}"))
        if m.get("gpu_note"):
            print(f"    {m['gpu_note']}")
        if m.get("vision_note"):
            print(f"    {m['vision_note']}")
    for j in api(_at(), "/api/ps", timeout=5).get("quantizing") or []:
        print(f"  making {j.get('name')} smaller: {j.get('target')}, " + (
            "waiting for the one before it" if j.get("queued") else f"{j.get('percent', 0)}% done"))
    if not rows:
        print("  nothing is loaded")


def _ctx_words(v):
    return ("auto: the biggest window that keeps the whole model on the GPU" if v == "auto"
            else f"{int(v):,} tokens")


def _cmd_context(rest, opt):
    """gnoc engine context [auto | N] [--gpu NAME | --gpu all]: show or set the window for each GPU."""
    target = opt("--gpu")
    d = ctx_settings()
    here = gpu_name()
    up = who(_at(), 1) == "gnoc"
    rows = (api(_at(), "/api/ps", timeout=5).get("models") or []) if up else []
    if not rest:
        none = (f"none found: models run on the CPU at {DEFAULT_CTX:,} tokens" if server_path()
                else "not known until llama.cpp is installed (gnoc engine install)")
        print(f"  GPU        {here or none}")
        print(f"  context    {_ctx_words(ctx_choice(here))}"
              + ("   (set by GNOC_ENGINE_CTX)" if parse_ctx(os.environ.get("GNOC_ENGINE_CTX", "")) else ""))
        for k, v in sorted(d.items()):
            if k != here:
                print(f"  saved      {'every GPU' if k == '*' else k}: {_ctx_words(parse_ctx(v) or 'auto')}")
        for m in rows:
            print(f"  loaded     {m['name']}  {int(m.get('context_length') or 0):,} tokens"
                  + ("  (fitted to the GPU)" if m.get("context_auto") else ""))
        print(_say("  change it: gnoc engine context auto | 32k | 65536   (--gpu all: every GPU)"))
        return 0
    v = parse_ctx(rest[0])
    if not v:
        print(_say("usage: gnoc engine context [auto | N]  [--gpu NAME | --gpu all]   (N in tokens, at least 2048, "
                   "or with k: 32k, 64k)"))
        return 2
    key = "*" if (target or "").lower() == "all" else (target or here or "*")
    d[key] = v
    os.makedirs(HOME, exist_ok=True)
    tmp = _ctx_file() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, _ctx_file())
    print(f"context for {'every GPU' if key == '*' else key}: {_ctx_words(v)}")
    if key == "*" and here and here in d and here != key:
        print(_say(f"  ({here} has its own setting, which wins: gnoc engine context {v} --gpu \"{here}\")"))
    for m in rows:   # the window is set when a model loads: free the loaded one so its next request uses the new one
        with contextlib.suppress(Exception):
            api(_at(), "/api/generate", {"model": m["name"], "keep_alive": 0}, timeout=60)
            print(f"  unloaded {m['name']}: it loads with the new window on its next request")
    if isinstance(v, int) and v > 32768:
        print(_say("  a fixed window bigger than the GPU holds moves model layers to the CPU, which is much slower: "
                   "auto never does"))
    return 0


def _parallel_words(v):
    return ("auto: 4 slots (several agents answer together)" if v == "auto"
            else f"{int(v)} slot" + ("s" if int(v) != 1 else ""))


def _cmd_parallel(rest, opt):
    """gnoc engine parallel [auto | N]: how many requests one loaded model answers at once (slots share the window)."""
    if not rest:
        print(f"  parallel   {_parallel_words(parallel_choice())}"
              + ("   (set by GNOC_ENGINE_PARALLEL)"
                 if isinstance(parse_parallel(os.environ.get("GNOC_ENGINE_PARALLEL")), int) else ""))
        saved = parse_parallel(parallel_settings().get("slots"))
        if isinstance(saved, int):
            print(f"  saved      {_parallel_words(saved)}")
        print(_say("  change it: gnoc engine parallel auto | 4 | 1   (1 = one request at a time; the slots share "
                   "the window)"))
        return 0
    v = parse_parallel(rest[0])
    if v is None:
        print(_say("usage: gnoc engine parallel [auto | N]   (N slots, 1..16; 0 or off = 1)"))
        return 2
    os.makedirs(HOME, exist_ok=True)
    tmp = _parallel_file() + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"slots": v}, f, indent=1)
    os.replace(tmp, _parallel_file())
    print(f"parallel: {_parallel_words(v)}")
    at = _at()
    if who(at, 1) == "gnoc":   # a runner keeps the slots it was started with: free it so the next load uses them
        for m in api(at, "/api/ps", timeout=5).get("models") or []:
            with contextlib.suppress(Exception):
                api(at, "/api/generate", {"model": m["name"], "keep_alive": 0}, timeout=60)
                print(f"  unloaded {m['name']}: it loads with {_parallel_words(v)} on its next request")
    return 0


def _cmd_unload(rest, opt):
    api(_at(), "/api/generate", {"model": rest[0], "keep_alive": 0}, timeout=60)
    print(f"unloaded {rest[0]}")


def _cmd_logs(rest, opt):
    n = int(opt("-n", "40"))
    path = LOG if not rest else os.path.join(runners_dir(addr()[1]), re.sub(r"[^\w.-]+", "_", canon(rest[0]))[-80:] + ".log")
    try:
        with open(path, errors="replace") as f:
            print("".join(f.readlines()[-n:]), end="")
    except OSError:
        print(f"no log yet at {path}")
        return 1


def _cmd_search(rest, opt):
    q = urllib.parse.urlencode({"search": " ".join(rest), "filter": "gguf", "sort": "downloads", "limit": 20})
    for m in _json(f"https://huggingface.co/api/models?{q}"):
        print(f"  {m['id']:<72} {m.get('downloads', 0):>10,} downloads")
    print(_say("next: gnoc engine files <owner/repo>"))


def _cmd_files(rest, opt):
    repo = parse_hf(rest[0])[0]
    rows, mm = hf_files(repo)
    if not rows:
        raise EngineError(f"{repo} has no .gguf files", 404)
    budget = fit_budget()
    by = _by_quant(rows)
    best = pick_quant(by, budget)[0]
    for r in sorted(by.values(), key=lambda r: r[1]):
        print(f"  {r[0]:<10} {_gb(r[1]):>9}  {fit_word(r[1], budget):<32}"
              + ("  <- the one a plain pull takes" if r[0] == best else ""))
    if mm:
        print(f"  + {os.path.basename(mm[0])} ({_gb(mm[1])}): the part that lets it see images, fetched with it")
    print(_say(f"next: gnoc engine pull {repo}:{best}"))


def _cmd_pull(rest, opt):
    name, ctx = opt("--as"), opt("--ctx")
    if not rest:
        print(_say("usage: gnoc engine pull <source> [--as NAME] [--ctx N]"))
        return 2
    params = None
    if ctx:
        try:
            params = {"num_ctx": int(ctx)}
        except (TypeError, ValueError):
            print(_say("--ctx needs a number of tokens (for example 32768)"), file=sys.stderr)
            return 2
    state = {}
    m = pull(rest[0], name, params, lambda r: _bar(r, state))
    if sys.stdout.isatty():
        sys.stdout.write("\r\x1b[2K")
    info = m["info"]
    print(f"ready: {shown(m['name'])}  {_gb(m['size'])}  {info.get('parameter_size')} "
          f"{info.get('quantization_level')}  can: {', '.join(info.get('capabilities') or [])}")


def _cmd_list(rest, opt):
    have = models()
    for m in have:
        i = m.get("info") or {}
        why = health(m)
        print(f"  {shown(m['name']):<64} {_gb(m.get('size')):>9}  {i.get('parameter_size') or '':<6} "
              f"{i.get('quantization_level') or '':<8} {','.join(i.get('capabilities') or [])}"
              + (f"  BROKEN: {why}" if why else ""))
    if not have:
        print(_say("  no models yet: gnoc engine pull <owner/repo[:QUANT]>"))
    elif any(health(m) for m in have):
        print(_say("  a BROKEN model cannot load: gnoc engine repair <model> erases what is left and downloads it "
                   "again"))


def _cmd_show(rest, opt):
    print(json.dumps(dict(show(rest[0]), manifest=need(rest[0])), indent=1))


def _cmd_rm(rest, opt):
    if who(_at(), 1) == "gnoc":     # a running server also has to let go of the loaded model
        remote_delete(_at(), rest[0])
    else:
        delete(rest[0])
    print(f"removed {rest[0]}")


def _cmd_import_ollama(rest, opt):
    made = import_ollama(rest or None, lambda r: print("  " + r["status"]))
    print(f"{len(made)} model(s) adopted from Ollama's store" if made else
          "nothing to adopt (no Ollama store found here, or no model by that name)")


def _cmd_check(rest, opt):
    deep = "--deep" in rest
    state = {}
    have = models()
    if not have:
        print(_say("  no models yet: gnoc engine pull <owner/repo[:QUANT]>"))
        return 0
    bad = broken(deep, (lambda r: _bar(r, state)) if deep else None)
    if deep and sys.stdout.isatty():
        sys.stdout.write("\r\x1b[2K")
    for m, why in bad:
        print(f"  {shown(m['name']):<64} {why}")
    if bad:
        print(_say(f"{len(bad)} of {len(have)} models cannot load. Erase what is left and download again: "
                   "gnoc engine repair <model>  (or --all)"))
        return 1
    print(f"all {len(have)} models are whole" + ("" if deep else
          _say("  (gnoc engine check --deep also reads every byte against its checksum: slow for big models)")))
    return 0


def _cmd_quantize(rest, opt):
    """gnoc engine quantize <model> [Q4_K_M]: make a stored model smaller. With no quantisation, the best one
    that fits this computer."""
    cancel = "--cancel" in rest
    rest = [r for r in rest if r != "--cancel"]
    name = rest[0]
    target = rest[1] if len(rest) > 1 else None
    if cancel:
        if who(_at(), 1) != "gnoc":
            print("the engine is not running: nothing is being made smaller")
            return 1
        print(f"  {api(_at(), '/api/gnoc/quantize', {'model': name, 'cancel': True}).get('status')}")
        return 0
    state = {}
    try:
        if who(_at(), 1) == "gnoc":    # the running server lets go of the model first
            out = {}

            def row(r):
                if isinstance(r.get("result"), dict):
                    out.update(r["result"])
                _bar(r, state)
            _streamed(_at(), "/api/gnoc/quantize", {"model": name, "quant": target, "stream": True}, show=False,
                      on_row=row)
            size, quant = out.get("size") or 0, out.get("quant") or target or ""
        else:
            man = quantize(name, target, lambda r: _bar(r, state))
            size, quant = man.get("size") or 0, (man.get("quantized") or {}).get("to") or ""
    finally:
        if sys.stdout.isatty():
            sys.stdout.write("\r\x1b[2K")
    print(f"{shown(canon(name))} is now {quant}: {size / 1e9:.1f} GB")
    return 0


def _cmd_repair(rest, opt):
    deep = "--deep" in rest
    rest = [x for x in rest if x != "--deep"]
    names = [shown(m["name"]) for m, _w in broken(deep)] if rest == ["--all"] else rest
    if not names:
        print("nothing to repair: every model is whole")
        return 0
    failed = 0
    for n in names:
        state = {}
        try:
            if who(_at(), 1) == "gnoc":    # the running server also lets go of the model and its open files
                res = remote_repair(_at(), n, on_row=lambda r: _bar(r, state), deep=deep)
            else:
                res = repair(n, lambda r: _bar(r, state), deep=deep)
        except EngineError as e:
            failed += 1
            print(f"{PROG}: {n}: {_say(str(e))}", file=sys.stderr)
            continue
        finally:
            if sys.stdout.isatty():
                sys.stdout.write("\r\x1b[2K")
        if not res.get("repaired"):
            print(f"{res.get('name') or n} is whole: nothing to repair")
            continue
        also = f"  (also fixed: {', '.join(res['repointed'])})" if res.get("repointed") else ""
        print(f"repaired {res.get('name') or n}: downloaded again from {res.get('source')}{also}")
    return 1 if failed else 0


# command -> (what runs it, whether it needs an argument). A command given without the argument it needs, and
# anything not listed, prints the help and exits 2.
# ------------------------------------------------------------------ serving other computers, and staying current
# GreyNOC 2026-11-23: "i dont want to have to install ollama on the external machines". A second computer runs only
# this engine, shared on the network behind a key; the computer with gnoc chat pairs with it (gnoc pair) and keeps it
# current. A standalone engine also checks for a new signed release once a day by itself.

def _share_path():
    return os.path.join(HOME, "share.json")


def share_conf():
    """{"addr", "port", "key", "auto_update"} when this engine serves other computers, else {}."""
    try:
        with open(_share_path()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def engine_key():
    """The key callers on other computers must send: GNOC_ENGINE_KEY, else the one `share on` made."""
    return os.environ.get("GNOC_ENGINE_KEY") or str(share_conf().get("key") or "")


def lan_addresses():
    """This computer's address on its network (the one a route to the internet would use), for the pairing line."""
    out = []
    with contextlib.suppress(OSError):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))   # a documentation address: nothing is sent, the route picks the interface
            out.append(s.getsockname()[0])
        finally:
            s.close()
    return [a for a in out if a and not a.startswith("127.")]


def on_wsl():
    """True inside Windows' Subsystem for Linux."""
    if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
        return True
    with contextlib.suppress(OSError):
        with open("/proc/version") as f:
            return "microsoft" in f.read().lower()
    return False


def wsl_networking():
    """'mirrored' (WSL shares Windows' own network address), 'nat' (WSL sits behind Windows on a 172.x address no
    other computer reaches), or '' when this is not WSL."""
    if not on_wsl():
        return ""
    with contextlib.suppress(Exception):
        r = subprocess.run(["wslinfo", "--networking-mode"], capture_output=True, text=True, timeout=5)
        mode = (r.stdout or "").strip().lower()
        if mode in ("nat", "mirrored", "virtioproxy", "none"):
            return mode
    ips = lan_addresses()
    return "nat" if any(re.match(r"172\.(1[6-9]|2\d|3[01])\.", a) for a in ips) else "mirrored"


def wsl_share_steps(port):
    """What Windows needs once so another computer reaches a shared engine inside WSL (NAT mode). The user 2026-11-23:
    "it should be able to set up the desktop using the engine" - their desktop runs gnoc in WSL, where share on
    listened on a 172.x address nothing else could reach."""
    return [
        "This engine runs in WSL behind Windows (NAT): its address is inside this PC and no other computer reaches",
        "it. Once, in Windows (Windows 11 22H2 or newer):",
        "  1. Add to %UserProfile%\\.wslconfig (create it if missing):",
        "         [wsl2]",
        "         networkingMode=mirrored",
        "  2. In PowerShell:  wsl --shutdown     then open WSL again and run:  gnoc engine share on",
        "  3. In PowerShell as administrator (lets ONLY this port into WSL):",
        "         New-NetFirewallHyperVRule -Name gnoc-engine -DisplayName \"gnoc engine\" -Direction Inbound "
        f"-VMCreatorId '{{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}}' -Protocol TCP -LocalPorts {port}",
        "The pairing line then shows this PC's own address. WSL starts the engine when WSL starts, not when Windows",
        "does: open WSL once after a reboot (or add `wsl -e true` to Windows' startup).",
    ]


_AUTOSTART_TAG = "# gnoc-engine autostart"


def boot_autostart(on=True):
    """Start the engine when this computer starts (a crontab @reboot line; at logon on Windows). No administrator
    rights. -> (ok, how)."""
    me = os.path.abspath(__file__)
    if os.name == "nt":
        if on:
            # pythonw: python.exe at logon opens a terminal window on the desktop
            exe = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = exe if os.path.isfile(exe) else sys.executable
            r = subprocess.run(["schtasks", "/create", "/f", "/sc", "onlogon", "/tn", "gnoc-engine", "/tr",
                                f'"{exe}" "{me}" start'], capture_output=True, text=True)
        else:
            r = subprocess.run(["schtasks", "/delete", "/f", "/tn", "gnoc-engine"], capture_output=True, text=True)
        return r.returncode == 0, "a Windows scheduled task at logon (gnoc-engine)"
    if on and on_android():
        # Termux's crond starts with Termux, never at boot, so an @reboot line there never fires; the Termux:Boot
        # app runs ~/.termux/boot/ at boot instead (gnoc phone setup writes that script)
        return False, ("Android never runs a crontab @reboot line: install the Termux:Boot app and put  gnoc-engine "
                       "start  in a script under ~/.termux/boot/ (gnoc phone setup does this for you)")
    if not shutil.which("crontab"):
        return False, "no crontab on this computer: start it after a reboot with  gnoc-engine start"
    cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    lines = [ln for ln in (cur.stdout.splitlines() if cur.returncode == 0 else []) if _AUTOSTART_TAG not in ln]
    if on:
        lines.append(f"@reboot {shlex.quote(sys.executable)} {shlex.quote(me)} start >/dev/null 2>&1 {_AUTOSTART_TAG}")
    r = subprocess.run(["crontab", "-"], input="\n".join(lines) + ("\n" if lines else ""), capture_output=True,
                       text=True)
    return r.returncode == 0, "a crontab @reboot line (crontab -l shows it)"


def share(on=True, port=None):
    """Serve other computers (on) or only this one (off). On: listen on every interface at `port` (11434 by default)
    behind a key made here, start at boot, and keep the engine current by itself. -> the share settings."""
    path = _share_path()
    if not on:
        with contextlib.suppress(OSError):
            os.remove(path)
        boot_autostart(False)
        return {}
    conf = share_conf()
    p = int(port or conf.get("port") or 11434)
    conf.update(key=conf.get("key") or secrets.token_urlsafe(24), addr=f"0.0.0.0:{p}", port=p,
                auto_update=conf.get("auto_update", True))
    os.makedirs(HOME, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(conf, f)
    os.replace(tmp, path)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    enable(True)
    return conf


def _release_version():
    """The release this engine came in: the VERSION file beside it (the standalone package), or gnoc chat's."""
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "VERSION"), os.path.join(os.path.dirname(here), "VERSION")):
        with contextlib.suppress(OSError):
            with open(p) as f:
                v = f.read().strip()
            if v:
                return v
    return ""


def standalone():
    """True for the gnoc-engine package on its own (it may replace its own files); False inside gnoc chat, whose
    whole release `gnoc update` installs."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.basename(here) == "gnoc-engine" or os.environ.get("GNOC_ENGINE_PROG") == "gnoc-engine"


_UPDATE_LOCK = threading.Lock()


def self_update(apply=True, llama=False):
    """Bring this engine to the newest SIGNED release: the manifest must carry the release key's signature and the
    package its SHA-256 (gnoc_update, beside this file, checks both); never an older or equal release. A standalone
    engine replaces its own files; one inside gnoc chat only reports (gnoc update installs the whole app). The
    llama.cpp build only with llama=True: llama.cpp publishes almost daily, and the CUDA build is ~800 MB.
    -> {"have", "latest", "updated", "llama", "note"}."""
    out = {"have": _release_version(), "latest": "", "updated": False, "llama": "", "note": ""}
    if not _UPDATE_LOCK.acquire(blocking=False):
        out["note"] = "an update is already running"
        return out
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        try:
            import gnoc_update as U
        except ImportError:
            out["note"] = "gnoc_update.py is not beside the engine: install the engine package once more"
            return out
        try:
            m = U.latest_release()
        except Exception as e:  # noqa: BLE001 - U.UpdateError and the rest: say why, change nothing
            out["note"] = f"no signed release could be read ({e})"
            return out
        out["latest"] = str(m.get("version") or "")
        if not U.newer(out["latest"], out["have"]):
            out["note"] = "already the newest release"
        elif not standalone():
            out["note"] = f"{out['latest']} is out: this engine is part of gnoc chat here, so run  gnoc update  on it"
        elif apply:
            meta = (m.get("files") or {}).get("engine_zip" if os.name == "nt" else "engine")
            if not isinstance(meta, dict):
                out["note"] = "the release has no engine package"
                return out
            tmp = tempfile.mkdtemp(prefix="gnoc-engine-update-")
            try:
                arc = U._download(meta, tmp)
                stage = os.path.join(tmp, "x")
                _unpack(arc, stage, os.path.basename(arc))
                top = next((os.path.join(stage, d) for d in os.listdir(stage)
                            if os.path.isdir(os.path.join(stage, d))), stage)
                for fn in ("gnoc_engine.py", "gnoc_update.py", "VERSION", "README.md"):
                    src = os.path.join(top, fn)
                    if os.path.isfile(src):
                        shutil.copy2(src, os.path.join(here, fn + ".new"))
                        os.replace(os.path.join(here, fn + ".new"), os.path.join(here, fn))
                out["updated"] = True
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        with contextlib.suppress(Exception):
            if llama and server_path() and build_info().get("tag"):
                r = update()
                out["llama"] = r.get("tag", "") if r.get("changed") else ""
        return out
    finally:
        _UPDATE_LOCK.release()


_APP_UPDATE = {"running": False}
_APP_UPDATE_LOCK = threading.Lock()


def _update_whole_app():
    """A paired computer's `gnoc update` asked this engine, which is part of a gnoc chat install here, to update: the
    whole app installs in the background (the signed release, checked here by gnoc_update) and this engine restarts on
    the new folder's copy. Not while a gnoc chat is open here (a restart would cut its answer); this computer's own
    paired machines are left alone (no update ping-pong). The user 2026-11-23: "it should communicate with all the
    attached machines about the restart and update"."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import gnoc_update as U
    except Exception as e:  # noqa: BLE001
        return {"updating": False, "note": f"no updater beside this engine ({e.__class__.__name__}): gnoc update there"}
    with _APP_UPDATE_LOCK:     # two requests at once both saw "not running" and both installed
        if _APP_UPDATE["running"]:
            return {"updating": True, "note": "an update is already installing there"}
        _APP_UPDATE["running"] = True

    def job():
        try:
            rc = U.update(["--yes"], quiet=True, paired=False, restart=False)
            # the folder now installed: the new one, or (nothing newer) the current one, which an earlier update put
            # there while this engine kept running an older folder's copy
            new = os.path.join(U._LAST_INSTALLED[0] or U.APP, "scripts", "gnoc_engine.py")
            moved = os.path.realpath(new) != os.path.realpath(os.path.abspath(__file__))
            if rc == 0 and os.path.isfile(new) and (U._LAST_INSTALLED[0] or moved) and not U._chat_open_besides_me():
                _restart_soon(path=new)
        except Exception:  # noqa: BLE001 - a failed update leaves the running engine as it was
            pass
        finally:
            _APP_UPDATE["running"] = False
    threading.Thread(target=job, daemon=True, name="gnoc-app-update").start()
    return {"updating": True, "note": "installing the newest gnoc chat there; its engine restarts on it when done"}


def _restart_soon(delay=2.0, path=None):
    """Re-run this server from the (possibly new) file, after the current answer has gone out. `path`: the engine of
    a newly installed gnoc chat (each release has its own folder, so this file is the OLD one)."""
    def go():
        time.sleep(delay)
        with contextlib.suppress(Exception):
            POOL.close()
        new = [sys.executable, os.path.abspath(path or __file__), "serve"]
        if os.name != "nt":
            os.execv(sys.executable, new)
        # Windows has no exec: os.execv starts a new process and ends this one AT ONCE, while it still holds the
        # port, so the new engine could not listen and nothing answered. Here the port is let go first, the new
        # engine started, and if it does not answer, the old file is started again (the update rolls back).
        h, p = addr()
        _restart_on_windows(new, [sys.executable, os.path.abspath(__file__), "serve"], _dial(f"{h}:{p}"))
    threading.Thread(target=go, daemon=True).start()


def _restart_on_windows(new, old, at):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    srv = getattr(_restart_on_windows, "server", None)
    if srv is not None:
        with contextlib.suppress(Exception):
            srv.server_close()      # the port is free for the new engine
    for cmd in (new, old) if new != old else (new,):
        with contextlib.suppress(OSError):
            subprocess.Popen(cmd, creationflags=flags, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, close_fds=True)
            for _ in range(60):
                time.sleep(0.5)
                if who(at, 1) == "gnoc":
                    os._exit(0)
    os._exit(1)


def _privacy_allows_updates():
    """The user's update switch, for a standalone engine that has no gnoc_privacy.py beside it.

    The gnoc-engine download is six files: gnoc_engine.py, gnoc_update.py, VERSION, README, LICENSE and the
    installer. It does not carry gnoc_privacy.py, which lives in a gnoc chat install. The old fallback here was
    `_priv_ok = True` on ImportError, so `/privacy updates off` and local-only could not stop a shared engine's
    daily check. Read the same privacy.json the chat app writes instead; a missing or unreadable file keeps the
    old default (updates on), and the environment switches still win.
    """
    if os.environ.get("GNOC_OFFLINE") == "1" or os.environ.get("GNOC_NO_UPDATE_CHECK") == "1":
        return False
    try:
        import gnoc_privacy
    except Exception:  # noqa: BLE001 - no module beside a standalone engine: use the shared file below
        pass
    else:
        return gnoc_privacy.allowed("updates")
    path = os.environ.get("GNOC_PRIVACY_FILE") or os.path.expanduser("~/.local/share/gnoc-chat/privacy.json")
    try:
        with open(path) as f:
            got = json.load(f)
    except (OSError, ValueError):
        return True
    if not isinstance(got, dict):
        return True
    if got.get("local_only"):
        return False
    return bool(got.get("updates", True))


def _auto_update_loop():
    """A shared standalone engine checks once a day by itself and restarts on what it installed."""
    stamp = os.path.join(HOME, "self-update.json")
    time.sleep(300)
    while True:
        try:
            with open(stamp) as f:
                last = float(json.load(f).get("checked", 0))
        except (OSError, ValueError, TypeError, AttributeError):
            last = 0.0
        if _privacy_allows_updates() and time.time() - last > 20 * 3600:
            res = self_update()
            with contextlib.suppress(OSError):
                with open(stamp, "w") as f:
                    json.dump(dict(res, checked=time.time()), f)
            if res.get("updated") or res.get("llama"):
                sys.stderr.write(f"self-update: {res}\n")
                _restart_soon(1.0)
                return
        time.sleep(6 * 3600)


def _cmd_share(rest, opt):
    """gnoc engine share [on [--port N] | off]: serve other computers behind a key (the pairing line to type on the
    computer with gnoc chat), or stop."""
    port = opt("--port")
    what = (rest[0] if rest else "show").lower()
    if what in ("off", "stop", "no"):
        share(False)
        stop()
        start()
        print("  this engine serves only this computer again (and does not start at boot any more)")
        return 0
    if what in ("on", "start", "yes"):
        conf = share(True, port)
        ok, how = boot_autostart(True)
        stop()
        st, detail = start()
        print(f"  shared on port {conf['port']}: {st}" + ("" if st in ("started", "running") else f" ({detail})"))
        print(f"  starts with this computer: {'yes, ' + how if ok else 'no (' + how + ')'}")
        print(f"  updates itself once a day from signed releases: {'yes' if standalone() else 'no (gnoc update does)'}")
        if not server_path():
            print("  llama.cpp is not installed yet:  gnoc-engine install")
    conf = share_conf()
    if not conf:
        print("  not shared: only this computer can use it  (gnoc-engine share on)")
        return 0
    mode = wsl_networking()
    if mode and mode != "mirrored":
        print()
        for ln in wsl_share_steps(conf["port"]):
            print("  " + ln)
        return 0
    ips = lan_addresses() or ["<this computer's address>"]
    print("\n  On the computer with gnoc chat, type:\n")
    for ip in ips:
        print(f"    gnoc pair {ip}:{conf['port']} {conf['key']}")
    print("\n  Let port %s through this computer's firewall from that computer only. The key is the password: "
          "anyone with it can use and change these models." % conf["port"])
    return 0


def _cmd_image(rest, opt):
    """gnoc engine image "<prompt>" [-o file.png] [--model sd15|sdxl] [--size WxH] [--quality fast|full]: through the
    running engine when there is one (it holds the card and frees it), else here."""
    valued = ("-o", "--output", "--model", "--size", "--quality")
    # an option's value is not part of the prompt ("--model sdxl" drew "a cat sdxl")
    prompt = " ".join(x for i, x in enumerate(rest or []) if not x.startswith("-") and (i == 0 or rest[i - 1] not in valued))
    out = opt("-o") or opt("--output") or os.path.join(os.getcwd(), "gnoc-image-%d.png" % int(time.time()))
    w = h = None
    size = opt("--size")                                  # opt() takes the flag out: read each once
    if size and "x" in size.lower():
        w, h = size.lower().split("x", 1)
    model, quality = opt("--model"), opt("--quality")
    body = {"prompt": prompt, "model": model, "width": w, "height": h, "quality": quality, "stream": True}
    import base64
    if running():
        host, port = addr()
        at = f"{'127.0.0.1' if host in ('0.0.0.0', '::', '') else host}:{port}"
        req = urllib.request.Request(f"http://{at}/api/gnoc/image", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"}, method="POST")
        last = {}
        with urllib.request.urlopen(req, timeout=3600) as r:
            for line in r:
                row = json.loads(line or b"{}")
                if row.get("error"):
                    print("  " + row["error"])
                    return 1
                if row.get("image"):
                    last = row
                elif row.get("status") and row.get("status") != "success":
                    print("  " + str(row["status"]))
        png = base64.b64decode(last.get("image") or b"")
    else:
        png, last = make_image(prompt, "", w, h, None, -1, model,
                               lambda row: row.get("status") and print("  " + str(row["status"])), quality)
    if not png:
        print("  no image came back")
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "wb") as f:
        f.write(png)
    print(f"  saved {out}  ({last.get('label', '')}, {last.get('width')}x{last.get('height')}, {last.get('seconds')} s)")
    return 0


def _cmd_image_install(rest, opt):
    name = opt("--model") or pick_image_model()
    st = {}
    if not sd_path() or sd_build_stale():
        print("  " + str(install_sd(lambda r: _bar(r, st))["tag"]))
    pull_image_model(name, lambda r: _bar(r, st), image_quality() == "fast")
    print(f"\r\x1b[2K  image generation ready: {IMAGE_MODELS[name]['label']} ({IMAGE_MODELS[name]['licence']})")
    return 0


def _cmd_self_update(rest, opt):
    res = self_update(llama="--llama" in rest)
    print(f"  release {res['have'] or '?'} -> newest {res['latest'] or '?'}: "
          + ("UPDATED (restart: gnoc-engine restart)" if res["updated"] else res["note"] or "unchanged")
          + (f"; llama.cpp {res['llama']}" if res["llama"] else ""))
    return 0


COMMANDS = {"help": (_cmd_help, False), "-h": (_cmd_help, False), "--help": (_cmd_help, False),
            "status": (lambda rest, opt: _status(), False), "serve": (_cmd_serve, False),
            "start": (_cmd_start, False), "stop": (_cmd_stop, False), "restart": (_cmd_restart, False),
            "install": (_cmd_install, False), "update": (_cmd_update, False),
            "pull": (_cmd_pull, True), "list": (_cmd_list, False), "ls": (_cmd_list, False),
            "show": (_cmd_show, True), "rm": (_cmd_rm, True), "import-ollama": (_cmd_import_ollama, False),
            "run": (_cmd_run, True), "ps": (_cmd_ps, False), "unload": (_cmd_unload, True),
            "logs": (_cmd_logs, False), "search": (_cmd_search, True), "files": (_cmd_files, True),
            "share": (_cmd_share, False), "self-update": (_cmd_self_update, False),
            "image": (_cmd_image, True), "image-install": (_cmd_image_install, False),
            "context": (_cmd_context, False), "parallel": (_cmd_parallel, False),
            "check": (_cmd_check, False), "repair": (_cmd_repair, True),
            "quantize": (_cmd_quantize, True)}


def main(a=None):
    a = list(sys.argv[1:] if a is None else a)
    cmd, rest = (a[0], a[1:]) if a else ("status", [])

    def opt(flag, default=None):
        """The value after flag, taken out of the arguments."""
        if flag in rest:
            i = rest.index(flag)
            v = rest[i + 1] if i + 1 < len(rest) else default
            del rest[i:i + 2]
            return v
        return default

    run, needs_arg = COMMANDS.get(cmd, (None, False))
    try:
        if run is None or (needs_arg and not rest):
            print(_say(__doc__))
            return 2
        return run(rest, opt) or 0
    except EngineError as e:
        print(f"{PROG}: {_say(str(e))}", file=sys.stderr)
        return 1
    except urllib.error.HTTPError as e:
        print(f"{PROG}: the engine answered {e.code}: {e.reason}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as e:
        print(f"{PROG}: {getattr(e, 'reason', None) or e}", file=sys.stderr)
        return 1
    except ValueError as e:     # a number that is not one (-n x), an unreadable answer
        print(f"{PROG}: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted (a pull resumes where it stopped)", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
