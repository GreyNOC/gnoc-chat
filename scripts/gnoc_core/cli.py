"""The command line around the chat: /help, launching in a repo, copying and paging answers, the defender command, and the REPL."""
import os
import re

import gnoc_repo
from .runtime import bind
from .state import STATE


AGENT_HELP = """  just talk: ask questions, tell it to hunt a program, read a report, run a probe, fix a script
  /hunt [program|dir] [goal]   hunt continuously (turn after turn) until Ctrl-C, STOP, NEEDS: or READY:;
                           loose names work (META), a dir moves there first
  /endpoint <url> [goal]   ENDPOINT HUNT: one endpoint YOU name is the whole scope, no program intake needed.
                           It becomes targets/endpoint-<host>/ (that exact host only) and the turn works it;
                           /hunt-endpoint <url> [goal] runs the continuous loop on it; /endpoint alone lists
                           the endpoint hunts, /endpoint revoke <handle> takes one's scope away. Any line you
                           type that orders work on an endpoint ("hunt https://host/path") does the same.
                           /ep is the short form (and /hunt-ep for the loop). /endpoint program <url>
                           [handle] sets the endpoint up as a real PROGRAM (targets/<handle>/, pickers, pay,
                           recon dirs) when you want it to live beside the intaken ones; add "auto" to a
                           hunt line (or /hunt-endpoint ... auto) to hunt with approvals off.
                           ASSET HUNTS: the same command (and /hunt, /redteam, a typed "hunt <target>")
                           accepts a bucket (s3://bucket, a bucket URL, gs://bucket, az://acct/container),
                           a container image (ghcr.io/org/app:tag, docker://...), a source repo
                           (https://github.com/org/repo), app:<package>, ip:<public>, cidr:<range> or
                           asset:<name>. One asset only, written as a typed SCOPE row; bucket_probe and
                           container_probe are the read-only tools for buckets and images.
  /redteam <url> [goal]    POINT AND SHOOT: the same one-endpoint scope, then the hunt loop with approvals
                           off (writes, shell and non-GET HTTP run without asking; the scope gate and deny
                           lists still apply). /rt is the short form. A message that is ONLY a URL (or a raw
                           request pasted out of a proxy) starts the same hunt with approvals left on.
  /noscope <url> [goal]    the customer said yes to more than one host (by voice, in a meeting): warns, asks if
                           you are authorized, then hunts without the scope limit. Every host it touches is
                           logged. Hosts in a NOSCOPE.txt, internal addresses and shared platforms stay
                           refused. /noscope alone uses the active hunt; /noscope off ends it.
  /re <path> [question]    (/rev, /reverse, /malware) DEEP static reverse engineering and malware triage of
                           a local sample: hashes; PE rich header/section flags+W+X/imports by category/
                           exports/TLS/resources/version+manifest/embedded PE/PDB/load config/CLR/Authenticode/
                           overlay/packer hints; ELF hardening (PIE/NX/RELRO/canary) and build-id/imports; Mach-O
                           fat slices/dylibs/ObjC/encryption; APK binary manifest (permissions, exported
                           components, debuggable) + DEX + natives; Office OOXML external rels/DDE/templates/
                           embeddings. OLE Equation.3/Ole10Native, RTF objects; PDF decoded streams/JS/OpenAction/
                           Launch; script obfuscation features; strings + IOCs, decoded script layers; carving
                           (embedded PE/ZIP, base64, zlib/gzip, XOR key recovery); recursive disassembly
                           (blocks, calls, imported APIs, string refs); a MITRE ATT&CK evidence map, an
                           indicator risk score (not a verdict), builtin YARA plus --yara RULEFILE; .NET
                           metadata, Java class/jar, VBA macros; --dynamic to EMULATE the entry point (ELF
                           syscalls recorded, never issued; PE imports become recorded API stubs). The sample
                           is DATA - it is never executed - and the report under .claude/state/re/<sha>/ says
                           so. /malware is an alias.
                           Shell: `gnoc re <path> --dynamic`, `gnoc emulate <path>`, and `gnoc sample-run <path>
                           --image <local-image> --consent "..." --yes` (container, no network, read-only,
                           caps dropped - it refuses rather than weaken or pull an image).
  /mission <url|program> [goal]   BOUNDED red-team run, ending with a document: recon → inventory →
                           hypotheses → attack → STOP → report. With a URL it is point and shoot (scope
                           minted, first GET fired, approvals off); the mission stops by itself after its
                           per-phase budget and writes targets/<program>/HUNT-REPORT.md. /mis is the short
                           form; /hunt stays the endless loop, and chaining is not part of a mission.
                           /mission deep <url> [goal] spends a bigger budget (8 attack turns); /mission
                           resume continues the last one. The report always lands at
                           targets/<program>/HUNT-REPORT.md and carries coverage + what was NOT tested.
  /bot [summary|inbox|log|brain|leads]   what the background hunt bot is doing (it also shows up by itself
                           as BOT EVENTS in your next message)
  /bot off | on            off: free the model's memory now (it stays loaded between chats otherwise);
                           on: load it again. After closing: gnoc chat "/bot off"
  /offline [on|off]        nothing leaves this computer this run: no web, picture lookups, cloud models or update check
  /privacy [flow on|off]   what can leave this computer and each switch (local-only, web, image-lookup, updates, cloud)
                           (also gnoc chat --offline, GNOC_OFFLINE=1, or automatic without the claude CLI)
  /plain [on|off]          just talk - a plain assistant, no hunt program/scope/doctrine (also gnoc chat --plain)
  /collab [status|refresh|import <dir|file>]   the collaborator engagement: the partner's initial handoff
                           document IS the scope (no bounty program needed). status = handoff, hosts,
                           paperwork; refresh = re-import after the handoff changed; import <dir|file> =
                           add that project, or read one specific document the partner sent
  /graph [overview|stats|assets|coverage|nodes|todos|traces|traffic|evidence|findings|retest|retests|rules|snapshot|snapshots|diff|path|lineage|draft|export] [query]
                           the dual graph: assets, coverage/untested, exploration nodes, leased todos,
                           traces, evidence, findings; snapshot/diff show the attack surface moving;
                           path/lineage walk how a finding was reached; traffic lists/searches/shows captured exchanges; stats is the
dashboard; retest/retests schedule and close re-tests; rules lists the operator approval rules; export writes the self-contained
                           visual cockpit page and opens it; draft <finding_id> assembles a REPORT-FORMAT
                           report draft from a confirmed finding (files nothing)
  /approvals [state|on|off]  the intercept approval queue: calls that needed your yes but had no prompt;
                           on|off switches approval prompts for this session (off = /auto on: writes, shell,
                           non-GET HTTP and the asset / endpoint / gnoc asset commands run without asking,
                           tainted turns and copied response text included; commits, scans, desktop control
                           and the gnoc tool's hunt controls still ask)
  /approve <id> [reason]   approve one queued call (single use; the model must retry the exact call)
  /deny <id> [reason]      deny one queued call
  /gpu1 <request>          ask the worker model on the second GPU directly (it answers, no tools); typed WHILE
                           it works it fires in the background and the lead keeps thinking, like /btw
  /skipperms [on|off]      this session: run writes/shell/non-GET HTTP without asking, after reading target data too
                           (commit, ship, scan still ask)
  /persist [on|off]        persistent hunting: a hunt goes round after round (a report each round) until Stop
  /rate [n|off] [program]  the program's request rate in requests per second (shown with no number; off = default)
  /notify [on|off|test]    a desktop notification when a long answer finishes or it waits for your yes
  /save [n] [path]         save a file this chat made where you choose (the system's Save As window)
  /files                   the files this chat made (written files and pictures), numbered
  /download [n|all] [folder]  copy them to Downloads (Windows' Downloads under WSL); /open [n] opens one in its app
  /recall <words>          search your past chats (a local index of the saved sessions; the original messages)
  /lessons [query]         the lesson book it writes for itself (recalled into every turn); /forget L# retires one
  /learn [on|off|now]      recursive learning: after each working turn the worker GPU adds, reinforces, revises or
                           retires lessons; your corrections ("no, ...", "don't ...") become standing preferences
  /skills [show|review|rm|trust]   saved procedures (~/.gnoc/skills/<name>/SKILL.md, and the repo's
                           .gnoc/skills once trusted); the agent proposes one, /skills review shows the diff to approve
  /btw <note>              while it works: hand the RUNNING turn a side note (it reads it at its next step).
                           A plain line waits for the next turn; a line starting with ! kills this one instead
  ↓ / ↑                    while it works: watch a running sub-agent live, then back to the main chain
  /agents                  arrow-key picker: select a sub-agent (fan-out bot, worker, gate...), Enter, then c = its
                           whole chat, l = its log, live (/agents list = the plain table; gnoc agents from a 2nd
                           terminal while a hunt runs)
  /agents list [n]         every sub-agent (workers, fan_out bots, reflection, gates, Claude jobs): status, model,
                           steps, tokens, seconds since its last sign of life (⚠ = quiet > 90 s)
  /agent <id> [n|follow]   that sub-agent's log; follow tails it live. Also from another terminal: gnoc chat /agents
  /swarm [list|status [sid]|report [sid]|cancel <sid>]   managed task-graph swarms: tasks that depend on each
                           other, workers, retries, budgets and one report; the agent starts one with the swarm tool
  /bench [lead|worker|both|<model>] [quick]   grade local models on gnoc chat's own jobs (tool choice, acting
                           not explaining, hypothesis/reflection JSON, report prose, refusals, prompt-injection
                           resistance, speed); synthetic cases, graded by code. /bench recommend | apply
  /econ [audit]            the proof market: wealth, Brier, open markets, bounties, chain integrity (audit replays)
  /pay [program] [host]    can it pay, can we file: bounty / no-bounty / descoped rows, the program's filing flags
                           and signal gate (T-254, read live), our own signal and how many resolved closures lift it
  /report [program]        build the draft for the best fully proven chain (PoC quoted from the raw captures,
                           suggested CVSS, title/Summary/Impact checked), show it; then the bot runs ship_chain
  /ledger [program]        the hunt ledger: hypotheses (status, probes, evidence) and capability edges
  /chains [program]        bug chains from unauth/own-account to a crown, ranked by prestige, with the next edge
  /brief [program]         what the workspace already knows (scope, policy, model, drafts, seeds, ledger)
  /copy [n|all|answer]     put the last answer's code on the clipboard, exact (last block by default; n = block
                           n, all = every block, answer = the whole answer as Markdown). Code lines on screen
                           carry no borders either, so a mouse selection of them pastes clean
  /top [n] · /bottom [n]   open the last answer (n = n back) in a pager at its top or its end; q comes back.
                           PgUp / PgDn at the prompt do the same
  /goal <what you want achieved>   set a standing objective and START ON IT NOW ("achieve zero click ato on
                           gatewayco"): it parses the crown and the acceptance criteria (zero-click, unauth, production),
                           seeds milestones from the attack tree, switches to the program named in it, then works
                           toward it turn after turn UNTIL IT IS ACHIEVED. It hands back only for Ctrl-C (held until you
                           say "continue" or /goal resume), NEEDS: (answer it and it resumes by itself), or six turns
                           with no progress; typing interjects. GNOC_GOAL_TURNS sets an optional turn budget. Every parsed constraint becomes an acceptance
                           criterion, so the goal refuses to close while it is unproven. --accept "a; b" adds your
                           own definition of done, --milestone "step" seeds one, --no-start sets it without starting
  /goal show|note <progress>|milestone <text>|accept <criterion>|pause|resume|done <receipt>|clear|help
                           progress; record a note (--artifact PATH); close a milestone/criterion with --receipt PATH
                           (--open re-opens one); pause keeps progress without steering; done refuses while anything
                           is open; clear drops it (--force drops another conversation's goal)
  /tasks [list|add <text>|done <T-id>|note <T-id> <text>|reopen <T-id>]   the tasks ledger (/todo too); plan steps sync
                           here automatically, so a finished plan does not leave stale open rows
  /mode [auto|swe|design|review|hunt|chain|prod|defender]   pin the job (software engineering, website design, code review
                           that proves its findings, bug hunting, exploit chains, live production testing); auto
                           picks per request. A new chat is a GENERAL assistant and coding agent; it turns into a
                           hunt only on an order (hunt <program>, keep hunting, /hunt, /mode hunt), and
                           /mode auto (or general) or "stop hunting" turns it back
  /mode defender [auto]    blue team for a machine and its subnet/LAN/WLAN: sweeps ports, firewall, settings,
                           packets, pids, connections, logins, neighbour ARP, gateway MAC/admin ports and Wi-Fi,
                           asks for gateways/subnets and who must never be locked out. AUTO-DEFENSE IS ON BY
                           DEFAULT for local reversible actions; an active intrusion opens a numbered triage
                           case. Gateway/AP/endpoint enforcement (block IP/MAC, deauth, isolate, pause/kill) is
                           proposed and ALWAYS waits for your explicit yes.
  /defender [...]          status · sweep · setup · network · gateway [add|rm <ip>|ssh|platform|api|test] ·
                           subnet [add|rm <cidr>] · baseline accept [network|host] · vulnwatch [run|on|off] · wlan · endpoint [list|add|rm|test|sweep] ·
                           enforce block-ip|block-mac|deauth|isolate|pause|kill · alerts · triage · auto|watch on|off [secs] ·
                           target local|<user@host> · allow|deny · admin · undo · journal · install
  /schedule add "<cron>" <prompt> [--deliver telegram|desktop|file]   run a prompt unattended on a cron schedule
                           (a systemd user timer, else crontab). It runs with the scope, folder, permission rules,
                           effort and models in force now; anything needing approval is held and listed in the
                           report, never run. list (what each was saved with) · rm <id> · run <id> (now)
  /mode design            the website-designer loop: see the page first, learn the design system, plan, build,
                           verify in the browser (mobile too), review. The team tool is its analysis arm:
  team(brief=..., members=[designer, frontend, reviewer]) runs specialist bots in parallel and merges
                           their digests - you stay the lead and do the edits. Roles: architect, backend,
                           frontend, designer, reviewer, tester, security, researcher, docs.
  /plan [request]          deepcode-style plan mode: the lead proposes plan(action=set, steps=[{action, verify,
                           why}...]) which shows as a PLAN panel, then you choose: enter = implement,
                           e = edit the plan, q = keep it for later. /plan on pins plan mode for every message,
                           /plan show|status|next inspects it and the next step, /plan done N [proof] or
                           /plan doing|skip N updates a step (done needs the proof when verify= is set),
                           /plan go works it across turns with the /work loop, /plan clear drops it. An active
                           plan rides the prompt bar (▣ 2/5 …) and every turn's system prompt; its steps stay
                           in sync with the tasks ledger.
  /setup                  the guided model setup: Ollama on this computer, or a cloud API key (also `gnoc setup`)
  /workspace [<folder>]    where the hunt workspace (targets, reports, hunt state) lives; a folder makes it the
                           workspace from the next start (e.g. /workspace B:\\Hunting). Also: "set up the hunt
                           workspace in Hunting on drive B".
  /init [project <name>    workspace setup, Claude-Code-strong. On first entry into a repo gnoc chat offers to
    [node|python|web]]      write GNOC.md (stack, build/test/lint/run commands, layout, rules) + a gchat.md
                           session - never overwriting a repo's own GNOC/CLAUDE/AGENTS.md. /init project <name>
                           scaffolds a NEW project: dir, git init, starter files, GNOC.md, then enters it.
  /work <task>             long-horizon autonomous task completion: it sets the standing goal, plans with
                           plan(action=set), then works the plan step by step ACROSS TURNS without asking -
                           running each verification and marking plan(action=update, evidence=...) - until done,
                           NEEDS: you, or six turns without progress (no default budget; GNOC_WORK_TURNS sets one). On completion it writes a
                           completion receipt, meets the plan-completion criterion and closes the goal; open
                           --accept criteria keep the goal open. /work alone continues the active plan; /work
                           status shows the goal+plan; --turns N caps this run; --no-goal plans without a
                           standing goal; --force replaces an unrelated active goal. Ctrl-C hands control back.
  /thoughts [on|off]       the lead's reasoning, live (default OFF: hidden; on is kept for later chats): the status line
                           says what is happening (loading, reading 43%, writing calc.py, running bash), the
                           model@gpu, step, time, tokens and tok/s, and turns red only when the model has sent
                           nothing at all for a while; with the thinking as a tail ticker, and the whole
                           reasoning stays on screen as a block above the answer or the actions it led to.
                           off only hides it: the model still reasons (/reasoning sets how hard)
  /reasoning [low|med|high|max|ultra]   how hard it thinks: how long it may think at each step (about
                           1k/3k/6k/12k/12k tokens, on every local model that thinks), steps per turn and how
                           many worker bots it may run in parallel (1/2/3/4/6). ultra also fans big requests out
                           to parallel bots on BOTH GPUs and merges their findings. Remembered for the session
  /effort [low|medium|high|max|ultra]   the same knob under its older names (max = high + both GPUs every
                           message; med works too)
  /effort steps <n>        override just the lead's per-turn tool budget (0 = unlimited, off = back to the
                           preset). Kept until a new conversation, which starts unlimited again. A /hunt loop
                           is already uncapped: the step limit ends a TURN, never the hunt
  /deep <request>          both GPUs work the request in parallel, the lead merges the answers
  /gpus                    which model runs where, and what each GPU has loaded
  /tools [words]           which tools are loaded for the next turn, and which were left out
                           (the list is fitted to the model's context; [words] previews the pick)
  /lead <model[@desktop]>  set the lead model     /worker <model[@desktop]>  set the worker model
  /cd or /dir <dir|program> [task]  move the working directory (keeps the conversation), start a gchat.md session;
                           the bot can do this itself when you name a folder (change_dir)
  /repo <path|url|owner/repo|off>   work in any repo: a folder on disk, or a public remote cloned once
                           (shallow, into ~/.gnoc/repos) and opened here; reads its GNOC.md/CLAUDE.md, edits,
                           runs its tests (gnoc chat --repo <path|url> starts there; off = back to the hunt workspace)
  /program [handle]        set the active hunt program (scope + raw-capture folder); alone, it says which one and
                           where it came from (this folder, an earlier session, /program, /goal)
  /program clear           clear the program (no active program; leaves its folder)
  /auto [on|off]           auto-approve writes, shell and non-GET HTTP (Claude workers always ask)
  /sandbox [local|docker [--network] [--image X]|ssh <host> [dir]]   where bash runs: this machine, a container
                           for this conversation (no network, only this repo mounted) or another host (key login).
                           Typed by you only; the model can never switch it
  /jobs                    background Claude workers
  /stophunt                kill all hunting so the chat gets the whole machine (sets the global STOP; the
                           lead and worker models stay loaded)
  /resumehunt              clear the global STOP so hunting can run again (asking the bot to "resume the hunt"
                           does the same, with a prompt); it names any hunt process /stophunt left stopped, which
                           gnoc start auto hunt restarts
  /stop [on|off]           /stop off = /resumehunt, /stop on = /stophunt; alone it says whether STOP is set
  /new (/reset, /clear)    start a new conversation; every launch of gnoc chat is a new one too, and each new
                           conversation starts clean: program clear, unlimited steps (/effort steps 0), mode auto
  /changes [short]         every file the agent wrote in this conversation, as a diff (/diff too)
  /review [paths]          the worker GPU code-reviews the uncommitted diff of the active repo
  /undo [n] [force]        revert the agent's last n file writes (never over an edit made after it)
  /bg [list|output|stop]   the background processes the agent started (dev servers, watchers); /bg stop <name>
  /hooks [trust|untrust]   your pre/post tool hooks (~/.gnoc/hooks.json, and the repo's .gnoc/hooks.json once
                           trusted): e.g. format every edited file, block writes to a folder
  /plugins [enable|disable <name>]   your Python plugins in ~/.gnoc/plugins (events around tools and model
                           calls, extra tools and commands); each runs only after you type /plugins enable
  /permissions [allow|deny <rule>|rm <#>]   standing rules: allow bash(pytest *) in this repo without asking,
                           deny bash(rm -rf *) everywhere even under /auto; p at an approval prompt saves one
  /doctor                  check this install: Python, its environment, the model, updates, your config files
  /commands                your own slash commands: ~/.gnoc/commands/<name>.md or <repo>/.gnoc/commands/<name>.md
                           (or .claude/commands/) become /<name> [args]; $ARGUMENTS in the file is replaced
  /mcp refresh             list every MCP server's tools again and offer them as native tools
  /file <program/slug> [--dry-run] [--token-env NAME] [--allow-missing-panels]   file ONE draft to HackerOne:
                           filability and pre-filing gates, the exact payload, then it files only when you type
                           FILE <slug>. Typed by you only; the model can never run it
  /outbox [id|all]         drafts the bot wrote (email, Discord, Facebook, LinkedIn, X); nothing leaves without you
  /send <id>               send that exact draft (asks yes once more)   /edit <id>  /discard <id>
  /comms                   which channels are set up and what secrets.env still needs
  /sessions [n]            saved conversations, newest first
  /resume [n|last|id]      bring one back (gnoc chat -c or -l resumes the last at launch, -r <id> resumes one,
                           bare -r shows the picker)
  /fork [n|last|id]        copy a conversation into a NEW one and keep talking (bare = this one; the source is
                           never modified; gnoc chat -f <id> forks at launch)
  /continue                this conversation if it has history, else resume the most recent saved one
  /raw                     toggle the reasoning display: the live status-line ticker AND the ✻ thinking block
                           kept above each answer/action (same knob as /thoughts)
  /simple <q>              the old read-only status Q&A
  /hf clone <owner/repo|url>[:QUANT] [--worker|--both] [--on desktop]   clone a Hugging Face model and talk to
                           it here (it becomes the lead unless you say otherwise); /hf search|files|list|use|room
                           at most 3 cloned bots per GPU: the least-used one without a role is removed for a new one
  /model                   pick a model on either machine OR a registered cloud provider with the arrow keys
                           (enter = lead, w = worker)
  /model <name>[@desktop]  set the lead directly · /worker <name> · /route laptop|desktop
  /model <provider>        a bare cloud provider name (anthropic, openai, ... or one /cloud add registered) sets
                           its default model as the lead · <model>@<provider> picks a specific one
  /model repair [name|lead|worker|all]   a model whose files were deleted or damaged: erase what is left and
                           download it again (gnoc chat also offers this at start and when a turn fails on one)
  /claude api <key>       use Claude (Anthropic's API) as the lead. api <key> saves it to
                           ~/.config/gnoc/secrets.env (chmod 600) and tests it live; then
                           /claude on [model] · /claude off · /claude models · /claude clear.
                           The same for every frontier lab: /gpt /gemini /grok /llama /mistral /deepseek /kimi /qwen
                           (also by provider name: /anthropic /openai /chatgpt /google /xai /meta /moonshot /alibaba).
                           CLOUD: the conversation leaves this machine (secrets scrubbed first).
  /cloud <provider> ...    the same thing for any registered provider, e.g. /cloud anthropic on
  /cloud add <name> <base-url> <model> [api-key|-]   register ANY OpenAI-compatible endpoint
                           (OpenAI, OpenRouter, Groq, Together, vLLM, llama.cpp server, a proxy ...);
                           no api-key, or '-' as the key, marks it keyless. Then /cloud <name> check,
                           /cloud <name> on [model] · off · api <key> · models · rm. /cloud list shows
                           them all; model names are free-form (the listed ones are advisory).
  /clone <repo-url|owner/repo>   clone a bot/agent repo into scripts/bots-ingested/ for review (inspects only,
                           never installs or runs it); a Hugging Face model goes to /hf clone instead
  /bots                    the repos /clone ingested
  /compact                 fold older turns into session notes to free the context window (automatic too)
  /usage                   tokens, calls and time per model this session, plus how full the context is
  /perf [n]                where the time of the last model calls went: loading, reading, the part already read
  /export [name.md]        write this conversation to Markdown (default out/chat-<sid>.md under the repo)
  /osint <domain>          passive facts about a domain from public services: DNS, registration, names in
                           certificate logs, web archive. /osint report <domain> writes report.md + .json
  /vuln <query>            vulnerability facts from public feeds: a CVE id (NVD CVSS/CWE, OSV, EPSS, CISA KEV),
                           a package (pypi:requests@2.31.0 or --ecosystem npm --version 4.17.20 lodash), or words
  @path                    attach a file's content to your next message - Tab completes after @, and several
                           @paths ride along at once (each capped at 8k chars, 24k per message). Ctrl-O at the
                           prompt asks which file to attach; Ctrl-O while a turn runs completes the @path you
                           are typing. Long turns ring the terminal bell when they finish (GNOC_TURN_ALERT_SECS)
  /help (/?)               this list
  q / quit / exit / /exit  leave (Ctrl-D and Ctrl-C at the prompt too)"""

# Slash commands that drive the hunt harness's own services (the bot, the economy, the outbox, filing). Every
# install has them (one edition, 2026-11-27); the set only tells the slash dispatcher these names are built in.
OPERATOR_COMMANDS = frozenset({"bot", "econ", "resumehunt", "stop", "outbox", "send", "clone", "bots", "route", "file"})


HELP_SECTIONS = (
    ("START HERE", "plain English works; common starts: /work, /plan, /hunt, /model", ()),
    ("LONG TASKS & CODE", "set an objective, plan it, work it, prove it",
     ("goal", "plan", "work", "tasks", "schedule", "init", "cd", "repo", "auto", "changes", "review", "undo", "bg",
      "hooks", "commands", "mcp")),
    ("HUNTING", "run and inspect a hunt; scope and evidence stay in code",
     ("hunt", "persist", "rate", "endpoint", "bot", "stophunt", "resumehunt", "stop", "program", "brief", "ledger", "chains", "report",
      "pay", "econ", "graph", "collab")),
    ("MODES & SAFETY", "choose the job, approvals and permissions",
     ("mode", "defender", "permissions", "approvals", "approve", "deny", "skipperms", "plain", "privacy", "sandbox")),
    ("MODELS & REASONING", "which model answers, how hard it thinks, what it can load",
     ("model", "lead", "deepseek", "cloud", "hf", "offline", "gpus", "deep", "gpu1", "reasoning", "effort",
      "thoughts", "raw", "tools", "bench")),
    ("WHILE IT WORKS", "watch, steer or cut into a running turn",
     ("btw", "agents", "agent", "jobs", "keys")),
    ("LEARNING", "lessons the worker writes for itself, and the procedures you approve",
     ("lessons", "learn", "skills")),
    ("SESSIONS & OUTPUT", "resume, export, copy and paginate",
     ("new", "sessions", "resume", "fork", "continue", "compact", "usage", "perf", "export", "copy", "top", "simple")),
    ("MESSAGES, FILES & OTHER", "outbox, attachments and imported repos",
     ("outbox", "send", "file", "comms", "@path", "clone", "bots", "osint", "vuln")),
    ("HELP & EXIT", "this list, a health check, and how to leave", ("help", "doctor", "quit")),
)


_HELP_SECTION_BY_KEY = {key: title for title, _, keys in HELP_SECTIONS for key in keys}


def _agent_help_blocks():
    """Split AGENT_HELP into (intro, blocks) without changing the plain text that the tab completer reads.
    A block starts at a command line; its continuation lines keep their own indentation after wrapping."""
    (
        AGENT_HELP, re,
    ) = bind(
        "AGENT_HELP", "re",
    )
    intro, blocks, cur = [], [], None
    for raw in AGENT_HELP.splitlines():
        line = raw.rstrip()
        m = re.match(r"^  (/[a-z0-9]+)\b", line)
        if m:
            cur = {"key": m.group(1)[1:], "lines": [line]}
            blocks.append(cur)
            continue
        m = re.match(r"^  (↓ / ↑|@path|q / quit)", line)
        if m:
            key = "keys" if line.lstrip().startswith("↓") else ("@path" if line.lstrip().startswith("@path")
                                                                  else "quit")
            cur = {"key": key, "lines": [line]}
            blocks.append(cur)
            continue
        if cur is None:
            if line.strip():
                intro.append(line)
            continue
        if line.strip() and not line.startswith(" "):
            line = "      " + line   # a few old continuation lines started at column 0
        cur["lines"].append(line)
    for block in blocks:
        while block["lines"] and not block["lines"][-1].strip():
            block["lines"].pop()
    return intro, blocks


def _help_wrap(text, width, initial="", subsequent=""):
    (
        textwrap,
    ) = bind(
        "textwrap",
    )
    text = " ".join(str(text or "").split())
    if not text:
        return [initial.rstrip()]
    return textwrap.wrap(text, width=max(40, width), initial_indent=initial, subsequent_indent=subsequent,
                         break_long_words=False, break_on_hyphens=False) or [initial.rstrip()]


def _help_block_lines(block, width):
    """Color one command block and wrap it to the terminal. All of a block's original lines are joined first:
    the old help was manually wrapped, and re-wrapping each short line produced ragged three-word rows."""
    (
        T, _help_wrap, re,
    ) = bind(
        "T", "_help_wrap", "re",
    )
    text = " ".join(line.strip() for line in block["lines"] if line.strip())
    text = re.sub(r"\s*\|\s*", " | ", text)   # let the wrapper break long usage alternatives
    parts = _help_wrap(text, width, initial="  ", subsequent=" " * 27)
    out = []
    if parts:
        m = re.match(r"^(  (?:/\S+|↓ / ↑|@path|q / [a-z]+))(.*)$", parts[0])
        if m:
            out.append(T.bblue(m.group(1)) + T.dim(m.group(2)))
            out += [T.dim(p) for p in parts[1:]]
        else:
            out += [T.dim(p) for p in parts]
    return out


def help_text(width=None):
    """The /help screen: the same command documentation, grouped by the job instead of one long list."""
    (
        HELP_SECTIONS, T, _HELP_SECTION_BY_KEY, _agent_help_blocks, _help_block_lines, _help_wrap, shutil,
    ) = bind(
        "HELP_SECTIONS", "T", "_HELP_SECTION_BY_KEY", "_agent_help_blocks", "_help_block_lines", "_help_wrap",
        "shutil",
    )
    intro, blocks = _agent_help_blocks()
    if width is None:
        try:
            width = min(112, max(60, shutil.get_terminal_size((100, 24)).columns - 2))
        except Exception:  # noqa: BLE001 - a size lookup never breaks help
            width = 98
    grouped = {}
    for block in blocks:
        grouped.setdefault(_HELP_SECTION_BY_KEY.get(block["key"], "OTHER"), []).append(block)
    out = [T.byellow("GNOC CHAT · HELP"),
           T.dim("  Type plain English.")]
    titles = [title for title, _, _ in HELP_SECTIONS if title == "START HERE" or grouped.get(title)]
    if grouped.get("OTHER"):
        titles.append("OTHER")
    for line in _help_wrap("Sections: " + ", ".join(titles[1:]), width, initial="  ", subsequent="  "):
        out.append(T.dim(line))
    for title, blurb, keys in HELP_SECTIONS:
        items = grouped.pop(title, [])
        if title != "START HERE" and not items:
            continue
        order = {key: i for i, key in enumerate(keys)}
        items.sort(key=lambda b: order.get(b["key"], len(keys)))
        out.append("")
        head = f"── {title} "
        out.append(T.byellow(head) + T.dim("─" * max(4, width - len(head))))
        out.append(T.dim("  " + blurb))
        if title == "START HERE":
            for line in intro:
                out += [T.dim(p) for p in _help_wrap(line.strip(), width, initial="  ", subsequent="  ")]
        for block in items:
            out += _help_block_lines(block, width)
    for title, items in grouped.items():
        out.append("")
        head = f"── {title} "
        out.append(T.byellow(head) + T.dim("─" * max(4, width - len(head))))
        for block in items:
            out += _help_block_lines(block, width)
    out.append("")
    out.append(T.dim("  Tab completes /commands and @paths · q / Ctrl-D leaves"))
    return "\n".join(out)


def intake_request(line):
    """gnoc_scope_import.request for a line typed in the chat: files named on it, or, when it asks to set up the scope
    and names none, the newest program's exports in the working folder, Downloads or Desktop."""
    (
        root,
    ) = bind(
        "root",
    )
    import gnoc_scope_import
    return gnoc_scope_import.request(line, gnoc_scope_import.default_dirs(root()))


def public_program_then_hunt(agent, line):
    """"hunt program-126" (or "intake program-126") when program-126 is not set up here: take its scope from HackerOne's public
    program list, no token needed, make it the active program and, for "hunt", hunt it. A fresh install stopped at
    "put your HackerOne token in secrets.env" with the scope in front of it (2026-12-14, two customers)."""
    from gnoc_core import intent as _intent
    import gnoc_scope_import
    (WS, dim, green, red, say) = bind("WS", "dim", "green", "red", "say")
    name = _intent.unknown_program_hunt(line) or _intent.public_intake_request(line)
    hunt = bool(_intent.unknown_program_hunt(line))
    say(dim(f"  {name} is not set up here: taking its scope from HackerOne's public program list (no token needed)"))
    handle, report, ok = gnoc_scope_import.intake_public(WS, name)
    if not ok:
        say(red("  " + report.splitlines()[0]))
        say(_intent.unknown_program_text(name))
        return
    for ln in report.splitlines():
        say((green("● ") + ln) if ln.startswith("intaken") else dim("  " + ln))
    if hunt:
        agent.hunt(handle, "")
    else:
        from gnoc_tools.hunt import t_set_program
        for ln in str(t_set_program(agent.ctx, handle)).splitlines()[:2]:
            say(dim("  " + ln))


def intake_then_hunt(agent, req):
    """The user handed over a program's scope files ("C:\\...\\scopes_for_x.csv C:\\...\\x.json please intake and begin
    hunting"): intake them, make the program active and, when the user said hunt, run the hunt loop, whose phases go
    recon, model, hypotheses, probes, verdicts in order. A small lead used to answer this by writing a markdown
    "workspace" into Downloads, and every hunt tool then refused for want of a program (Windows drive 2026-12-11)."""
    (
        dim, green, red, say, t_intake,
    ) = bind(
        "dim", "green", "red", "say", "t_intake",
    )
    files, hunt, _rest = req
    say(dim("  intake from: " + ", ".join(files)))
    out = str(t_intake(agent.ctx, files))
    if out.startswith("not run"):
        say(red("  intake: " + out))
        return False
    for ln in out.split("\n\nNext:", 1)[0].splitlines():
        say((green("● ") + ln) if ln.startswith(("intaken", "active program")) else dim("  " + ln))
    agent.save()
    if hunt and agent.ctx.program:
        agent.hunt(agent.ctx.program, "")
    else:
        say(dim(f"  start the hunt loop with: hunt {agent.ctx.program}"))
    return True


def endpoint_hunt_request(line):
    """CHAT-INPUT HUNTING: a line the user typed that orders work on an endpoint it names.

    "hunt https://api.acme.test/v1/users/42", "test this endpoint https://... for IDOR", "set up a
    program from https://host/x", or a raw request pasted out of a proxy (request line + Host
    header). Returns {"line", "endpoints", "loop", "promote", "auto"} or None. A question ("what
    does https://x return?") and a mention ("the docs live at https://x") return None: only an
    order mints scope, and only from their own typed line - this is the input path, not a tool the
    model can call.
    """
    import gnoc_endpoint
    text = str(line or "").strip()
    if not text or text.startswith("/"):
        return None
    promote = gnoc_endpoint.is_promote_order(text)
    bare = gnoc_endpoint.bare_target(text)      # POINT AND SHOOT: the line IS the target
    if not (gnoc_endpoint.is_hunt_order(text) or promote or bare):
        return None
    eps = gnoc_endpoint.endpoints(text)
    if not eps and bare:
        # a bare host/path ("api.acme.test/v1/orders/7") is one endpoint the parser did not need to
        # scrape out of prose: it IS the line
        one = gnoc_endpoint.bare_endpoint(text)
        eps = [one] if one else []
    if not eps:
        return None
    # a bare target (or a pasted raw request) means "go": it starts the loop, not a single turn
    loop = gnoc_endpoint.wants_loop(text) or bare
    return {"line": text, "endpoints": eps, "loop": loop, "promote": promote,
            "auto": gnoc_endpoint.asks_auto(text), "bare": bare}


def mission_endpoint_request(line):
    """CHAT-INPUT: "mission <url|host> [goal]" typed at the prompt is the same bounded /mission run.

    Returns the argument mission_cmd takes (without the "mission" word), or None. The endpoint scope is
    minted by mission_cmd, so a mission on a domain/endpoint never needs an edited SCOPE.txt first.
    """
    import gnoc_endpoint
    text = str(line or "").strip()
    if not text or text.startswith("/"):
        return None
    m = re.match(r"(?i)^\s*(?:please\s+)?(?:mission|mis)\s+(.+)$", text)
    if not m:
        return None
    rest = m.group(1).strip()
    probe = rest[5:].strip() if rest.lower().startswith("deep ") else rest
    if not probe or not (gnoc_endpoint.bare_target(probe) or gnoc_endpoint.is_hunt_order("hunt " + probe)):
        return None
    return rest


def endpoint_then_hunt(agent, req):
    """Mint the scope for the endpoint(s) their line named, make it active, then hunt or take the turn.

    `hunt <url>` runs the continuous loop exactly as `hunt <program>` does; any other order
    ("test this endpoint ...") mints the scope and hands their words to the normal turn, where the
    endpoint block in the system prompt tells the model what is in scope. Nothing is probed here:
    the request paths, captures and approvals are the ones the tools already enforce.
    """
    (
        WS, contextlib, dim, green, hang, red, say,
    ) = bind(
        "WS", "contextlib", "dim", "green", "hang", "red", "say",
    )
    import gnoc_endpoint
    line = req["line"]
    made = []
    for i, ep in enumerate(req["endpoints"]):
        if req.get("promote") and i == 0:
            # "set up a program from https://host/x": a real targets/<handle>/ program, not an
            # engagement (the handle is the host unless he named one in the line)
            got = gnoc_endpoint.promote(ep["url"], line=line, source="chat", ws=WS)
        else:
            got = gnoc_endpoint.authorize(ep["url"], line=line, source="chat", ws=WS)
        if not got.get("ok"):
            say(red(f"  endpoint {ep.get('label') or ep['host']}: ") + dim(str(got.get("reason") or "")))
            continue
        made.append(got)
    if not made:
        say(red("  no endpoint from that line could become a scope") + dim("  (/endpoint https://host/path "
                                                                          "names one explicitly)"))
        return False
    first = made[0]
    prog = first["program"]
    for got in made:
        if not gnoc_endpoint.is_profile(got["program"], WS):
            say(dim(f"  {got.get('label') or got['host']} is already in scope for {got['program']}"))
            continue
        kind = ("program" if got.get("as_program")
                else (f"{got.get('asset_kind')} hunt scope" if got.get("asset_kind") else "endpoint hunt scope"))
        say(green("● ") + f"{kind}: {got.get('label') or got['host']}  ->  program={got['program']}")
        say(hang(dim(f"  {gnoc_endpoint.summary(got['program'], WS).splitlines()[1].strip()}  ·  seed "
                     f"{got.get('seed')}"), indent=4))
    if len(made) > 1:
        say(dim("  other endpoints on this line: " + ", ".join(f"program={g['program']}" for g in made[1:])))
    if not req.get("auto") and not getattr(agent.ctx, "auto", agent.s.get("auto")):
        # the customer's question ("do i have to approve each step?"): name what asks before the hunt starts
        say(hang(dim("  approvals: " + gnoc_endpoint.APPROVAL_HINT), indent=4))
    if req.get("auto"):
        # "hunt https://x on auto": the same switch /auto on flips, said out loud
        agent.s["auto"] = agent.s["approvals_off"] = True
        say(dim("  auto-approve ON for this session (writes, shell and non-GET HTTP run without asking; "
                "the scope gate and deny lists still apply) - /auto off turns it back off"))
    agent.s["program"] = prog
    agent.s["stance"] = "hunt"
    agent.s["program_src"] = {"program": prog, "how": f"endpoint the user named in the chat: {line[:120]}",
                              "sid": agent.s.get("sid")}
    with contextlib.suppress(Exception):
        agent.save()
    if req["loop"]:
        # POINT AND SHOOT: fire the baseline request here, before the model's first turn, so the
        # hunt starts from a real capture of the endpoint instead of a request to go and get one
        fire_baseline_shot(agent, prog, first.get("seed") or "")
        # "hunt <host>" runs the hunt THROUGH: the bounded deep mission (recon, inventory and the first requests
        # in code, then the model's COMPREHEND / HYPOTHESIZE / PROBE / VERDICT turns on a budget), which stops by
        # itself with targets/<program>/HUNT-REPORT.md and a draft for anything proven. The endless loop leaned on
        # the model for every step and kept going after it had stopped working: six identical fingerprint calls,
        # then its greeting as the answer to every hunt turn (gnoc code window, 2026-12-14). /hunt is still the
        # endless loop. A typed order does not turn /auto on ("on auto" does): reads, GETs and passive recon run
        # unattended, and a write to the target still asks.
        agent.mission(prog, line if len(line) < 400 else line[:400], deep=True)
        if not agent.s.get("persist"):
            say(dim("  /mission resume continues where it stopped; /persist on hunts round after round until you "
                    "stop it"))
    else:
        agent.s["_typed"] = line
        agent.turn(line)
    return True


def fire_baseline_shot(agent, program, seed):
    """Fire ONE GET at the endpoint through http_request, before any model turn.

    A red team that has just been pointed at a target expects a shot, not a turn spent deciding to
    fetch the page. This is the same request the model would send: the program gate (exact host, no
    subdomains), the policy/rate path, the identification header and a raw capture on disk - so the
    RECON turn fingerprints from evidence rather than guessing, and `http_request` GET needs no
    approval. Never raises: a target that is down is reported and the hunt carries on.
    """
    (
        dim, red, say, t_http_request,
    ) = bind(
        "dim", "red", "say", "t_http_request",
    )
    if not seed:
        return ""
    try:
        out = str(t_http_request(agent.ctx, seed, program=program, method="GET") or "")
    except Exception as e:  # noqa: BLE001 - the hunt must not die because the target did
        say(red("  baseline shot failed: ") + dim(f"{type(e).__name__}: {e}"))
        return ""
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    first = " | ".join(lines[:2])[:220] if lines else "no answer"
    if out.lstrip().lower().startswith(("refused", "out_of_scope", "bad arguments")):
        say(red("  baseline shot: ") + dim(first))
    else:
        say(dim(f"  baseline shot: {first}"))
    return out


def set_repo(agent, spec):
    """Point the agent at a repo (a folder, or a public remote cloned once) or back at the hunt workspace.

    A new repo starts a new conversation. The clone happens here, in the user-typed path only: a remote is
    shallow, cached under ~/.gnoc/repos, and reused only when its origin is the same repo.
    """
    (
        PLAIN, REPO_ALIASES, WS, _ACTIVE_ROOT, _rel_home, _repo_instructions, _system_root, attach_collab, dim,
        gnoc_goal, green, os, red, repo_is_live, root, say, white, yellow,
    ) = bind(
        "PLAIN", "REPO_ALIASES", "WS", "_ACTIVE_ROOT", "_rel_home", "_repo_instructions", "_system_root",
        "attach_collab", "dim", "gnoc_goal", "green", "os", "red", "repo_is_live", "root", "say", "white",
        "yellow",
    )
    spec = str(spec or "").strip()
    if not spec:
        say(red("  usage: /repo <path|url|owner/repo|off>"))
        return False
    alias = REPO_ALIASES.get(spec.lower(), spec)

    def _local_path(value):
        """A folder, resolved the way a person means it in a chat.

        An absolute/~ path is itself. A relative one is tried against the shell's cwd first (normal CLI
        semantics), then against the repo that is already open: `/repo src` in a chat launched from home must
        find the active repo's src/, not ~/src.
        """
        p = os.path.realpath(os.path.expanduser(value))
        if os.path.isdir(p) or os.path.isabs(os.path.expanduser(value)):
            return p
        alt = os.path.realpath(os.path.join(root(), value))
        return alt if os.path.isdir(alt) else p

    remote = None
    local = _local_path(alias)
    if gnoc_repo.looks_remote(alias):
        try:
            remote = gnoc_repo.parse_remote(alias)
        except gnoc_repo.RepoError as e:
            say(red(f"  {e}"))
            return False
        if remote is not None and os.path.isdir(local) and not re.match(r"^(?:[a-z][a-z0-9+.-]*://|git@)", alias, re.I):
            # a real folder literally named owner/repo (the active repo's src/pkg, say) is a FOLDER: the
            # relative-path widening above must not turn it into a GitHub clone.
            remote = None
    if spec.lower() == "off":
        path = WS
    elif remote is None:
        path = local
    else:
        if STATE.offline[0] and remote.network:
            say(red("  offline mode: cloning a public repo needs the internet. "
                    "/offline off (or gnoc chat without --offline) lets it clone."))
            return False
        what = f"{remote.owner}/{remote.name}" + (f" branch {remote.branch}" if remote.branch else "")
        say(dim(f"  cloning {what} from {remote.host} (shallow, into {_rel_home(gnoc_repo.cache_root())}) ..."))
        try:
            path, note = gnoc_repo.obtain(alias)
        except gnoc_repo.RepoError as e:
            say(red(f"  {e}"))
            return False
        if note:
            say(dim(f"  {note}"))
    if not os.path.isdir(path):
        say(red(f"  no such directory: {spec}"))
        return False
    if _system_root(path):
        say(red("  pick a project directory, not / or a system dir"))
        return False
    changed = path != root()
    _ACTIVE_ROOT[0] = path
    agent.s["repo"] = path
    gnoc_goal.scope_to(path)  # a different repo has its own goal, not the one from the repo we were just in
    if changed:
        agent.s["history"] = []
    if not PLAIN[0]:
        old_collab = agent.s.get("collab") or {}
        agent.s.pop("collab", None)
        if old_collab and agent.ctx.program == old_collab.get("program"):
            agent.s.pop("program", None)
            agent.s.pop("program_src", None)
        if attach_collab(agent, path):
            agent.save()
    agent.save()
    ifile, _ = _repo_instructions(path) if path != WS else ("SPINE.md / CLAUDE.md", "")
    say(green("● ") + white("repo ") + _rel_home(path)
        + dim(f"  ·  {gnoc_repo.summary(path)}  ·  instructions: {ifile}"
              + ("  ·  new conversation" if changed else "")))
    if repo_is_live(path):
        say(yellow("  ⎿  this checkout is served live by pm2: every edit and shell change asks you first"))
    return True


def launch_dir(cwd=None):
    """Where a bare `gnoc chat` should open: the directory it was LAUNCHED in, like any CLI coding agent.
    Returns (root, program, why). Inside the hunt workspace the root stays the workspace (that IS the project
    there), and launching inside targets/<program>/ also selects that program. Anywhere else, INCLUDING ~, opens
    right there (the user 2026-11-06: "just like a normal cli coding agent ... without it wanting to change the
    dir to the workspace"); the secret guards, not the root, keep credential stores out. A system root (/, /etc,
    /usr, ...) is never a working dir, so it opens in ~ instead. Only a vanished cwd returns None."""
    (
        WS, _system_root, gnoc_collab, os, resolve_program,
    ) = bind(
        "WS", "_system_root", "gnoc_collab", "os", "resolve_program",
    )
    try:
        cwd = os.path.realpath(cwd or os.getcwd())
    except OSError:  # the launch dir was deleted under the shell
        return None, None, ""
    if cwd == WS or cwd.startswith(WS + os.sep):
        prog = resolve_program(cwd)
        if prog:
            return WS, prog, f"launched in targets/{prog}"
        if cwd != WS and not cwd.startswith(os.path.join(WS, "targets") + os.sep):
            handoff = gnoc_collab.find_handoff(cwd)
            if handoff:
                return cwd, None, f"collaborator handoff {os.path.basename(handoff)}"
        return WS, prog, "launched in the hunt workspace"
    if not os.path.isdir(cwd):
        return None, None, ""
    home = os.path.realpath(os.path.expanduser("~"))
    if _system_root(cwd):
        return home, None, f"launched in {cwd}, a system dir: opened in ~"
    handoff = gnoc_collab.find_handoff(cwd)
    if handoff:
        return cwd, None, f"collaborator handoff {os.path.basename(handoff)}"
    return cwd, None, "launched here"


# macOS: /etc is a link to /private/etc and the path is resolved first, so it is named too. /private/var is left
# out on purpose: every macOS temp folder lives under it (/var/folders), as /tmp does on Linux.
_SYSTEM_ROOTS = ("/etc", "/usr", "/var", "/opt", "/proc", "/sys", "/dev", "/root", "/boot", "/bin", "/sbin", "/lib",
                 "/private/etc", "/System", "/Library")


def _system_root(d):
    """/, /home and the OS trees: never a working dir (read/write/bash are contained to it)."""
    (
        _SYSTEM_ROOTS, os,
    ) = bind(
        "_SYSTEM_ROOTS", "os",
    )
    rd = os.path.realpath(d)
    return rd in ("/", "/home", "/Users") or any(rd == r or rd.startswith(r + os.sep) for r in _SYSTEM_ROOTS)


def resolve_launch_root(here, here_prog, resume, saved_repo):
    """Where a chat with NO explicit --repo should open. Returns (root, repo_to_save, program_or_None).

    The launch directory ALWAYS wins (`cd ~/code/thing && gnoc chat` works, and launching in the hunt
    workspace drops any stale pin). A saved repo is reopened ONLY when continuing a prior conversation (-c):
    a fresh launch must never resurrect whatever repo the last chat left pinned (that showed a stale scratch
    dir when the user opened a new chat from their home, 2026-10-23). A fresh launch from a non-project dir
    (home, /) used to fall back to the workspace; it now opens in ~ like any CLI coding agent. Continuing (-c)
    from ~ still reopens the repo that conversation was in. Only a vanished launch dir falls back to the workspace."""
    (
        WS, os,
    ) = bind(
        "WS", "os",
    )
    home = os.path.realpath(os.path.expanduser("~"))
    if here and not (here == home and resume and saved_repo and os.path.isdir(saved_repo)):
        return here, (None if here == WS else here), here_prog
    if resume and saved_repo and os.path.isdir(saved_repo):
        return saved_repo, saved_repo, None
    return WS, None, None


def copy_cmd(agent, arg):
    """/copy [n|all|answer]: put the last answer's code (or the whole answer) on the clipboard, byte-exact."""
    (
        T, dim, green, last_answer, red, white, yellow,
    ) = bind(
        "T", "dim", "green", "last_answer", "red", "white", "yellow",
    )
    ans = last_answer(agent)
    if not ans:
        return red("  nothing to copy yet")
    blocks = T.code_blocks(ans)
    if arg in ("answer", "a", "text"):
        text, what = ans, "the whole answer (raw Markdown)"
    elif not blocks:
        return yellow("  the last answer has no code block; /copy answer copies the whole answer")
    elif arg == "all":
        text, what = "\n\n".join(c for _, c in blocks), f"all {len(blocks)} code blocks"
    elif arg.isdigit():
        n = int(arg)
        if not 1 <= n <= len(blocks):
            return red(f"  the last answer has {len(blocks)} code block(s): /copy 1..{len(blocks)}")
        text, what = blocks[n - 1][1], f"code block {n} ({blocks[n - 1][0] or 'code'})"
    elif not arg:
        text, what = blocks[-1][1], f"the last code block ({blocks[-1][0] or 'code'})"
    else:
        return red("  usage: /copy [n|all|answer]")
    how = T.copy_to_clipboard(text)
    return green("● ") + white("copied ") + what + dim(f"  ·  {len(text.splitlines())} lines via {how}")


def nth_answer(agent, n=1):
    """The nth most recent assistant answer (1 = the last), from the conversation history itself."""
    for m in reversed(agent.s.get("history") or []):
        if m.get("role") == "assistant" and (m.get("content") or "").strip():
            n -= 1
            if n == 0:
                return m["content"]
    return ""


def page_answer(agent, arg, end=False):
    """/top [n] and /bottom [n] (PgUp / PgDn at the prompt): a long answer streams past, so open it in
    `less -R` at its top or its end. Not a terminal, or no less: print it (the bottom prints its tail).
    Returns the text to print, or None when the pager showed it."""
    (
        T, contextlib, dim, nth_answer, red, shutil, subprocess, sys,
    ) = bind(
        "T", "contextlib", "dim", "nth_answer", "red", "shutil", "subprocess", "sys",
    )
    arg = (arg or "").strip()
    if arg and (not arg.isdigit() or int(arg) < 1):
        return red(f"  usage: /{'bottom' if end else 'top'} [n]   (n = how many answers back, 1 = the last)")
    n = int(arg or 1)
    ans = nth_answer(agent, n)
    if not ans:
        return dim("  no answer yet in this conversation" if n == 1 else f"  there is no answer {n} back")
    text = T.render_markdown(ans)
    less = shutil.which("less")
    if less and sys.stdin.isatty() and sys.stdout.isatty():
        with contextlib.suppress(OSError):
            subprocess.run([less, "-R"] + (["+G"] if end else []), input=text, text=True)
            return None
    which = "the last answer" if n == 1 else f"answer {n} back"
    if end:
        return dim(f"── bottom of {which} ──") + "\n" + "\n".join(text.splitlines()[-25:])
    return dim(f"── top of {which} ──") + "\n" + text


def note_program_source(agent, how):
    """Record where the active program came from. It persists across launches, and a prompt showing [globex]
    gave no hint whether that was this folder, an old session or an explicit /program."""
    agent.s["program_src"] = {"program": agent.ctx.program, "how": how, "sid": agent.s.get("sid")}


def _ask_collab(preview):
    """The yes/no before a handoff document becomes an engagement: which file, and exactly which hosts it would
    put in scope. Default no."""
    (
        T, dim, say, sys, yellow,
    ) = bind(
        "T", "dim", "say", "sys", "yellow",
    )
    from gnoc_core.asking import ask, can_ask
    if not can_ask():
        return None
    hosts = preview.get("hosts") or []
    say(yellow("  a partner handoff document is here: ") + T.byellow(preview["handoff"]))
    say(dim("  importing it makes it an authorized engagement: these hosts would be IN SCOPE for probes"))
    for h in hosts[:20]:
        say("    " + h)
    if len(hosts) > 20:
        say(dim(f"    ... {len(hosts) - 20} more"))
    if not hosts:
        say(dim("    (none parsed: nothing would pass the scope gate until the document has a scope section)"))
    if preview.get("out"):
        say(dim("  out of scope: " + ", ".join(preview["out"][:10])))
    try:
        ans = ask(yellow("  Is this a real engagement you are authorized to test? [y/N] > ")).strip().lower()
    except (EOFError, OSError):
        return False
    return ans in ("y", "yes")


def attach_collab(agent, project=None, handoff_path=None, explicit=False):
    """Make a project's partner handoff the active engagement, if it has one.

    `handoff_path` imports a specific document the partner sent (its parent becomes the project).
    Never enters the hunt stance: opening the folder is not an order to hunt. A handoff that was
    found but could not be imported is said out loud (usually a scanned PDF with no text layer).
    """
    (
        WS, _graph_import_scope, dim, gnoc_collab, os, root, say, sys, yellow,
    ) = bind(
        "WS", "_graph_import_scope", "dim", "gnoc_collab", "os", "root", "say", "sys", "yellow",
    )
    if handoff_path:
        project = os.path.dirname(os.path.realpath(os.path.expanduser(str(handoff_path))))
    else:
        project = os.path.realpath(project or root())
    if project == WS or project.startswith(os.path.join(WS, "targets") + os.sep):
        return None
    try:
        ask = None if explicit else (lambda pv: bool(_ask_collab(pv)))
        if not explicit and not (sys.stdin.isatty() and sys.stdout.isatty()):
            ask = None   # no human to ask: attach() imports nothing and says it is pending
        got = gnoc_collab.attach(agent.ctx, project, handoff_path=handoff_path, approve=ask, explicit=explicit)
    except Exception as e:  # noqa: BLE001 - a broken handoff must never block the chat from opening
        say(yellow("  collaborator handoff could not be imported: ") + dim(f"{type(e).__name__}: {e}"))
        return None
    if not got:
        return None
    if not got.get("ok"):
        say(yellow("  collaborator handoff " + ("scope revoked: " if got.get("revoked") else "not imported: "))
            + dim(str(got.get("reason"))[:200]))
        return None
    _graph_import_scope(agent.ctx.program)
    return got


def program_origin(agent):
    """'launched in targets/gatewayco', 'set with /program', 'saved from an earlier session (...)', ..."""
    prog = agent.ctx.program
    if not prog:
        return ""
    src = agent.s.get("program_src") or {}
    if src.get("program") != prog:
        return "set by the agent this session (a tool, /hunt or a folder change)"
    if src.get("sid") != agent.s.get("sid"):
        return f"saved from an earlier session: {src.get('how') or 'origin not recorded'}; /program clear drops it"
    return src.get("how") or "origin not recorded"


DEFENDER_USAGE = ("usage: /defender [status|sweep|respond|setup] · network · devices [scan|list|show <ip>|"
                  "harden [ip|type]] · identity [status|email <addr>|username <handle>|brokers|password] · "
                  "gateway [add|rm <ip>|ssh <dst>|"
                  "platform <name>|iface <name>|api <url>|test] · subnet [add|rm <cidr>] · baseline accept [network|host] · vulnwatch [run|on|off] · wlan · "
                  "endpoint [list|add|rm|test|sweep <user@host>] · enforce block-ip|block-mac|deauth <ip|mac> | "
                  "isolate <dst> | pause|kill <dst> <pid> · alerts [ack|resolve|suppress <id>] · "
                  "triage [<IR-id>|contain|close|note] · auto on|off [secs] · watch on|off [secs] · "
                  "target local|<user@host> · allow|deny block|contain|sysctl|quarantine|scan|auto · "
                  "level critical|high|medium|low|info · notify on|off · "
                  "schedule every 30m|hourly|daily 03:00|show|off (a headless sweep from cron, no model) · "
                  "summary [days] (what it did and found, default 7) · "
                  "admin <ip/cidr> · undo [last|all|d3] · journal · install")


def defender_cmd(agent, rest):
    """/defender: everything the user types to control the defender. Typed by them, so this is where the
    remote target, network scope and auto-defense permissions can be set without the model's say-so."""
    (
        defender_command, dim, hang, say,
    ) = bind(
        "defender_command", "dim", "hang", "say",
    )
    text = defender_command(agent, rest)
    if text:
        # each line wrapped to the terminal with a hanging indent: the usage line ran 400+ columns and the
        # terminal broke it at column 0, under the prompt's own margin (2026-11-18 QA/QC)
        if str(text).count("\n") > 2:
            say("\n".join(dim(hang("  " + line, indent=4)) for line in str(text).split("\n")))
        else:
            say(str(text))
    return text


_KEY_COMMAND = re.compile(r"(?i)^\s*/(cloud|hf|claude|anthropic|openai|gpt|chatgpt|gemini|google|xai|grok|meta|llama|"
                          r"mistral|deepseek|moonshot|kimi|qwen|alibaba)\b.*(\b(api|key|token|add)\b|"
                          # a key pasted with no "api" in front (/deepseek sk-..., quoted or not), even one too short
                          # to be saved, which redact() then does not know (QAQC 2026-12-14)
                          r"(?:^|[\s\"'])(?:sk|pk|rk|xai|gsk|pplx|or)[-_][A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z_\-]{10,})")


def _model_ready(one_shot, boot=None):
    """True when a configured model can answer. A fresh install has none: an interactive chat runs the guided
    setup (gnoc_setup) right here, a one-shot says what to do in one line. It used to be eight seconds of
    "Retrying" and then `URLError: Connection refused` (2026-11-19). GNOC_NO_SETUP=1 skips the check."""
    (
        dim, os, role_spec, say, set_role, sys, yellow,
    ) = bind(
        "dim", "os", "role_spec", "say", "set_role", "sys", "yellow",
    )
    if os.environ.get("GNOC_NO_SETUP") == "1":
        return True
    import gnoc_setup
    ok, why = gnoc_setup.usable(role_spec("lead"), role_spec("worker"))
    _MODEL_READY[0] = ok
    if ok:
        return True
    interactive = not one_shot and sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive:
        say(yellow("  gnoc has no working model yet: ") + dim(f"{why}.  Run  gnoc setup  to set one up."))
        return False
    if gnoc_setup.skipped_recently():
        say(yellow("  no model is set up yet, so messages cannot be answered") + dim("  ·  /setup when you are ready"))
        return True
    if boot is not None:
        boot.done()   # the "starting..." notice must not print into the middle of the walk-through
    _MODEL_READY[0] = gnoc_setup.first_run(set_role, reason=why)   # automatic first; a no opens the menu
    return True


_MODEL_READY = [True]   # False after a start that found no working model and set none up: the banner says so


def _repair_offer(when, failures=()):
    """gnoc_repair's offer, in this chat: at start for the roles' models on this computer, or for the models a turn
    just failed on because their files were deleted or damaged (2026-12-12). Its dependencies are read here, by
    import, so the offer adds no facade lookups."""
    import os
    import gnoc_agent
    import gnoc_engine
    import gnoc_privacy
    import gnoc_repair
    import gnoc_theme
    import llm_endpoints
    from gnoc_core.asking import ask, can_ask
    from gnoc_core.state import STATE
    return gnoc_repair.chat(when, engine=gnoc_engine, endpoints=llm_endpoints, role_spec=gnoc_agent.role_spec,
                            say=gnoc_agent.say, ask=lambda p: ask(gnoc_theme.yellow(p)), spin=gnoc_agent.SPIN,
                            privacy=gnoc_privacy, color=gnoc_theme,
                            state_path=os.path.join(gnoc_agent.AGENT_DIR, "model-repair.json"),
                            interactive=can_ask(), failures=failures,
                            on_repaired=lambda n, h: gnoc_repair.forget_broken(STATE.broken_model, STATE.broken_at,
                                                                               n, h))


def _scrub_history(readline):
    """Drop every history line that carries a credential: `/deepseek api <key>`, `/cloud add ... <key>`, or any line
    holding a known secret value. The history file is plain text the agent can read_file (QAQC r2)."""
    import gnoc_secrets
    try:
        n = readline.get_current_history_length()
        lines = [readline.get_history_item(i) or "" for i in range(1, n + 1)]
        whole = "\n".join(lines)
        if not any(_KEY_COMMAND.search(x) for x in lines) and gnoc_secrets.redact(whole) == whole:
            return   # the usual case: one pass over the whole history, not one redact() per line at every start
        for i in range(n, 0, -1):
            line = readline.get_history_item(i) or ""
            # redact(), not find(): find() leaves out the research identities (they may be SENT), but none of
            # them belongs in a plain-text history file either
            if _KEY_COMMAND.search(line) or gnoc_secrets.redact(line) != line:
                readline.remove_history_item(i - 1)
    except Exception:  # noqa: BLE001 - history is a convenience; never break the prompt over it
        pass


def _plugins_session(agent, phase):
    """Phase 8 plugins: at the start, register the enabled plugins' tools and fire session_start; at the end, fire
    session_end. Observe-only events: a broken plugin layer never stops the chat from opening or closing."""
    import gnoc_agent
    import gnoc_plugins
    sid = (getattr(agent, "s", None) or {}).get("sid")
    try:
        if phase == "start":
            gnoc_plugins.sync_tools(gnoc_agent.TOOLS, gnoc_agent.CODE_TOOLS, gnoc_agent.ACTING_TOOLS)
            gnoc_plugins.session_start(sid)
        else:
            gnoc_plugins.session_end(sid)
    except Exception:  # noqa: BLE001
        pass


def _adopt_hunt_pin(agent):
    """Make the chat's programme agree with a HUNT_TARGET pin.

    A worker process is already pinned: dispatch refuses a tool call for any other programme. But the chat
    context stayed empty (or resumed an older programme), so a one-shot launched with
    HUNT_TARGET=acme answered "no program named" or worked the wrong programme. The pin is the process
    contract and wins, exactly as provenance says; adopting it changes no gate. A missing SCOPE.txt is not
    adopted, so a typo cannot become a programme.
    """
    pin = str(os.environ.get("HUNT_TARGET") or "").strip()
    if not pin or ".." in pin or not re.fullmatch(r"[A-Za-z0-9._-]+", pin):
        return ""
    if getattr(getattr(agent, "ctx", None), "program", None) == pin:
        return ""
    if not os.path.isfile(os.path.join(STATE.ws, "targets", pin, "SCOPE.txt")):
        return ""
    agent.s["program"] = pin
    agent.s["stance"] = "hunt"
    try:
        agent.save()
    except Exception:  # noqa: BLE001 - a save failure must not stop the pinned turn
        pass
    return pin


def handle_line(agent, line, legacy=None):
    """One line the person entered at gnoc chat's prompt, run the way the prompt runs it. The terminal's input loop
    (repl) and gnoc code's window both call this, so a line typed into either does the same thing: a workspace move,
    a scope intake, a named endpoint, a slash command (typed-only ones included), a hunt order, plan mode, and
    otherwise a turn, with a live goal picking itself back up after it (the user 2026-12-14: gnoc code is gnoc
    chat's window, not a copy of its rules; a "hunt <host>" the window sent straight to the model made no scope).

    Only for a line a person typed: it is marked as theirs (agent._typed_line for the typed-only commands,
    s["_typed"] for the turn). Text a person did not type, a model's or a crew's, goes to agent.turn instead.
    Keyboard and screen habits (q, clear, Ctrl-O, a stray approval key) stay with the front door that reads keys.
    Returns "exit" when the line leaves the chat (/exit), else None. KeyboardInterrupt and errors reach the caller.
    """
    (
        INTERRUPT, NEXT_SUGGESTION, WS, _CHAT_SID, _goal_reenter, _last_answer, _plan_request, auto_hunt_request,
        expand_mentions, goal_after_turn, green, handle_slash, red, say, suggest_next_prompt,
    ) = bind(
        "INTERRUPT", "NEXT_SUGGESTION", "WS", "_CHAT_SID", "_goal_reenter", "_last_answer", "_plan_request",
        "auto_hunt_request", "expand_mentions", "goal_after_turn", "green", "handle_slash", "red", "say",
        "suggest_next_prompt",
    )
    import contextlib
    line = str(line or "").strip()
    if not line:
        return None
    # scope files handed over with "intake / hunt": spotted on the line as typed, before @-mentions append
    # the files' content to it
    ws_req = None if line.startswith("/") else __import__("gnoc_wspointer").request(line)
    intake_req = None if line.startswith("/") or ws_req else intake_request(line)
    # an endpoint HE names in an order ("hunt https://host/path", a pasted raw request): spotted on
    # the line as typed, before @-mentions append a file's content to it
    ep_req = None if line.startswith("/") or ws_req or intake_req else endpoint_hunt_request(line)
    # "mission <url|host> [goal]" typed at the prompt mints the endpoint scope and runs the bounded mission
    mission_req = (None if line.startswith("/") or ws_req or intake_req or ep_req
                   else mission_endpoint_request(line))
    # @-mentions attach file content to GreyNOC's own message; slash commands never get expanded.
    if not line.startswith("/"):
        line = expand_mentions(line)
    if line.startswith("/"):
        # A Ctrl-C at the prompt or in a picker sets INTERRUPT and only agent.turn cleared it, so every
        # later slash command's _parallel fetch returned nothing: /model's model_rows() came back empty
        # and "/model nonexistent-model-xyz" became the lead (drive 2026-12-10). The Ctrl-C is spent once
        # a new line is typed, exactly as a new turn treats it; per-work cancel events stay set (B-02).
        INTERRUPT.clear()
        agent._typed_line = line   # read from the keyboard: the typed-only marker /file checks (identity)
        try:
            slash_rv = handle_slash(agent, line, legacy)
        finally:
            agent._typed_line = None
        if slash_rv == "exit":
            return "exit"
        _CHAT_SID[0] = agent.s.get("sid")  # /resume or /reset may have switched the conversation
    elif ws_req:
        # "set up the hunt workspace in Hunting on drive B": nothing the model can do moves the workspace,
        # and the lead walked to B:\ five times instead (Windows drive, 2026-12-11)
        agent.s["_typed"] = line
        say_ws = __import__("gnoc_wspointer").save(ws_req, current=WS)
        say((green("● ") if say_ws[0] else red("  ")) + say_ws[1])
    elif intake_req:
        intake_then_hunt(agent, intake_req)
    elif ep_req:
        # CHAT-INPUT HUNTING: the endpoint he named becomes an exact-host scope, then the line
        # either starts the continuous hunt ("hunt <url>") or takes a normal turn with it.
        endpoint_then_hunt(agent, ep_req)
    elif mission_req:
        # "mission <url|host> [goal]": the same bounded run as /mission <url>, scope minted in code
        from .commands import mission_cmd
        mission_cmd(agent, mission_req)
    elif auto_hunt_request(line):
        prog, goal = auto_hunt_request(line)
        agent.hunt(prog or agent.ctx.program, goal)
    elif not line.startswith("/") and __import__("gnoc_core.intent", fromlist=["x"]).public_intake_request(line):
        public_program_then_hunt(agent, line)
    elif __import__("gnoc_core.intent", fromlist=["x"]).unknown_program_hunt(line):
        public_program_then_hunt(agent, line)
    elif agent.s.get("plan_mode"):
        _plan_request(agent, line)   # plan mode: propose first, GreyNOC decides, then implement
    else:
        agent.s["_typed"] = line      # HIS words this turn (the question gate tells them from gnoc's prompts)
        import gnoc_notify
        import time as _time
        gnoc_notify.TURN_START[0] = _t0 = _time.time()
        agent.turn(line)
        with contextlib.suppress(Exception):   # a long answer while he looked away (Hermes review)
            gnoc_notify.turn_done(_time.time() - _t0, _last_answer(agent))
        gnoc_notify.TURN_START[0] = None
        _goal_reenter(agent)   # F9: a goal turn killed by a transient lead error resumes instead of idling
        goal_after_turn(agent, line)   # a live goal does not wait at the prompt after his message
        with contextlib.suppress(Exception):
            NEXT_SUGGESTION[0] = suggest_next_prompt(agent, _last_answer(agent))
    _goal_reenter(agent)   # F9: a goal turn killed by a transient lead error resumes instead of idling
    _failed = __import__("gnoc_repair").pending()
    if _failed:   # the turn ended because a model's files are gone: offer them back before the prompt
        _repair_offer("failed", _failed)
    return None


def repl(legacy, one_shot=None, repo=None, skip_perms=False, offline_mode=False, resume=None, plain=False,
         fork=None, staged_prompt=None):
    (
        AGENT_DIR, Agent, BAR, EFFORT, EFFORTS, INTERRUPT, MON, NEXT_SUGGESTION, OFFLINE, PLAIN, SKIP_PERMS, SPIN,
        SPLIT_FLAG, STEPS_OVERRIDE, T, TYPED, WS, _ACTIVE_ROOT, _BootNotice, _CHAT_SID, _GOAL_SEEN, _file_marker,
        _goal_field, _goal_reenter, _graph_import_scope, _guard_tty, _last_answer, _owl_static, _plan_field,
        _plan_request, _read, _rel_home, _repo_instructions, _restore_tty, _set_title, _setup_completion,
        _short_model, _title_of, _title_text, _tool_tokens, attach_collab, auto_hunt_request, contextlib, dim,
        echo_prompt, effort, expand_mentions, gnoc_goal, gnoc_plan,
        gnoc_session, gnoc_ws, goal_after_turn,
        goal_before_stop, green, handle_slash, hang, launch_dir, note_program_source, offline, os, program_origin,
        prompt_ctx_pct, readline, red, resolve, resolve_launch_root, root, say, set_repo, shutil, split_up,
        suggest_next_prompt, sys, turn_tools, wait_reflection, white, yellow,
    ) = bind(
        "AGENT_DIR", "Agent", "BAR", "EFFORT", "EFFORTS", "INTERRUPT", "MON", "NEXT_SUGGESTION", "OFFLINE",
        "PLAIN", "SKIP_PERMS", "SPIN", "SPLIT_FLAG", "STEPS_OVERRIDE", "T", "TYPED", "WS", "_ACTIVE_ROOT",
        "_BootNotice", "_CHAT_SID", "_GOAL_SEEN", "_file_marker", "_goal_field", "_goal_reenter",
        "_graph_import_scope", "_guard_tty", "_last_answer", "_owl_static", "_plan_field", "_plan_request",
        "_read", "_rel_home", "_repo_instructions", "_restore_tty", "_set_title", "_setup_completion",
        "_short_model", "_title_of", "_title_text", "_tool_tokens", "attach_collab", "auto_hunt_request",
        "contextlib", "dim", "echo_prompt", "effort",
        "expand_mentions", "gnoc_goal", "gnoc_plan", "gnoc_session",
        "gnoc_ws", "goal_after_turn", "goal_before_stop", "green", "handle_slash", "hang", "launch_dir",
        "note_program_source", "offline", "os", "program_origin", "prompt_ctx_pct", "readline", "red", "resolve",
        "resolve_launch_root", "root", "say", "set_repo", "shutil", "split_up", "suggest_next_prompt", "sys",
        "turn_tools", "wait_reflection", "white", "yellow",
    )
    SKIP_PERMS[0] = bool(skip_perms)
    interactive = sys.stdin.isatty()
    import gnoc_bg   # headless browsers an earlier chat left running are closed; SIGHUP/SIGTERM exit cleanly
    gnoc_bg.chat_started(say=lambda m: say(dim(m)))
    MON.reset_session()   # /usage describes THIS launch, not every launch before it
    _boot = _BootNotice(interactive and not one_shot and not plain)
    agent = Agent(interactive=interactive, resume=resume)
    if resume and getattr(agent, "resume_failed", False):
        if resume not in ("last",):
            # an id or a number that matches nothing is a mistake to report, not a reason to start somewhere else
            if not getattr(agent, "resume_blocked", None):
                say(red(f"  no saved conversation matches {resume!r}")
                    + dim("  ·  /sessions lists them; gnoc chat -r alone shows the picker"))
            sys.exit(1)
        if not getattr(agent, "resume_blocked", None):
            say(dim("  no saved conversation to continue: this is a new one"))
        resume = None   # a new conversation opens where it was launched, never in the last chat's repo
    if fork:
        got = agent.fork(fork)
        if got:
            say(green("● ") + f"forked: {got['title']}" + dim(f"  ({got['n']} messages, new conversation)"))
        else:
            say(red("  no saved conversation to fork (/sessions lists them)"))
    _CHAT_SID[0] = agent.s.get("sid")  # the goal is owned by THIS conversation; a fresh chat shows none
    # HUNTING IS BOUND TO THIS CHAT (GreyNOC, 2026-11-02): registering here is what opens the gate for
    # the probe engines, and the teardown armed inside kills every lane this chat started when it exits.
    gnoc_session.open_session(sid=agent.s.get("sid"), program=agent.ctx.program)
    if agent.s.get("effort") in EFFORTS:
        EFFORT[0] = agent.s["effort"]
    if isinstance(agent.s.get("steps_override"), int):
        STEPS_OVERRIDE[0] = agent.s["steps_override"]
    if offline_mode or agent.s.get("offline"):
        OFFLINE[0] = True
        __import__("gnoc_privacy").SESSION_LOCAL[0] = True   # --offline / a resumed /offline chat: local-only
    if plain or agent.s.get("plain"):
        PLAIN[0] = True
    here, here_prog, why = launch_dir()
    was_prog = agent.ctx.program
    if was_prog and (agent.s.get("program_src") or {}).get("program") != was_prog:
        agent.s["program_src"] = {"program": was_prog, "how": "origin not recorded", "sid": None}
    if repo:
        if not set_repo(agent, repo):
            sys.exit(1)   # `gnoc chat --repo /no/such/dir` said "no such directory" and exited 0 (entry-point drive)
    else:
        new_root, new_repo, prog = resolve_launch_root(here, here_prog, resume, agent.s.get("repo"))
        _ACTIVE_ROOT[0] = new_root
        dirty = agent.s.get("repo") != new_repo
        agent.s["repo"] = new_repo
        if prog:
            # the folder wins over a program saved by an earlier session: launched in targets/gatewayco means gatewayco
            agent.s["program"] = prog
            agent.s["stance"] = "hunt"   # launching inside targets/<program>/ is itself the order to hunt it
            note_program_source(agent, f"launched in targets/{prog}"
                                + (f", replacing {was_prog} from an earlier session"
                                   if was_prog and was_prog != prog else ""))
            dirty = True
        if dirty:
            agent.save()
    if not PLAIN[0]:
        adopted = _adopt_hunt_pin(agent)
        if adopted:
            note_program_source(agent, f"HUNT_TARGET={adopted}")
        _graph_import_scope(agent.ctx.program)   # a target launched with/inside its folder gets its assets
        collab_now = attach_collab(agent)
        if collab_now:
            agent.save()   # program + collab scope are session settings: the next turn reads them
    gnoc_goal.scope_to(root())  # the goal is per-repo: a goal set in another project never leaks into this chat
    # FIRST OPEN in a repo: Claude-Code-strong workspace setup. An instruction file means the repo already
    # knows itself; none means gnoc chat offers to write GNOC.md (stack, commands, layout) + gchat.md once,
    # interactively, and only ever into the repo it just opened. One-shots stay silent.
    # Since 2026-11-06 this is a one-line hint, never a blocking [Y/n] question: a normal CLI coding agent opens
    # straight to the prompt, and ~ (now a valid launch dir) must never get a GNOC.md written into it by Enter.
    if root() != WS and root() != os.path.realpath(os.path.expanduser("~")) and gnoc_ws.first_open(root()) \
            and not one_shot and sys.stdin.isatty() and sys.stdout.isatty():
        say(dim(f"  first time in {_rel_home(root())}  ·  /init sets up the workspace (GNOC.md + gchat.md), "
                "/init project <name> scaffolds a new project"))
    if not one_shot or not one_shot.startswith("/"):
        if not _model_ready(one_shot, _boot):
            return
    _plugins_session(agent, "start")
    if one_shot:
        agent.s["_one_shot"] = True   # this process answers once and exits: what bg starts does not outlive it
        _guard_tty()  # a one-shot turn runs the typeahead too: Ctrl-C mid-turn must not leave the shell echo-off
        try:
            if one_shot.startswith("/"):
                # typed-only marker: this exact string object is what he typed on the command line. /file checks
                # the IDENTITY of its line against it, so no other path (model text, a tool, a goal) can pass it.
                agent._typed_line = one_shot
                try:
                    handle_slash(agent, one_shot, legacy)
                finally:
                    agent._typed_line = None
            elif intake_request(one_shot):
                intake_then_hunt(agent, intake_request(one_shot))
            elif endpoint_hunt_request(one_shot):
                # CHAT-INPUT HUNTING, one-shot: "gnoc chat -x \"hunt https://host/path\"" mints that
                # endpoint's scope and works it - no program intake required.
                endpoint_then_hunt(agent, endpoint_hunt_request(one_shot))
            elif mission_endpoint_request(one_shot):
                # one-shot "mission <url|host> [goal]": mint the endpoint scope and run the bounded mission
                from .commands import mission_cmd
                mission_cmd(agent, mission_endpoint_request(one_shot))
            elif auto_hunt_request(one_shot):
                prog, goal = auto_hunt_request(one_shot)
                agent.hunt(prog or agent.ctx.program, goal)
            else:
                typed = expand_mentions(one_shot)
                agent.s["_typed"] = typed     # HIS words this turn (the question gate tells them from gnoc's prompts)
                agent.turn(typed)
        except KeyboardInterrupt:
            SPIN.stop()
            say(yellow("\n  interrupted"))
        finally:
            _restore_tty()
            _plugins_session(agent, "end")
        wait_reflection()
        return
    hist = os.path.join(AGENT_DIR, "readline-history")
    with contextlib.suppress(OSError):
        readline.read_history_file(hist)
    _scrub_history(readline)   # an old file may still hold a key typed at /deepseek api (QAQC r2)
    with contextlib.suppress(Exception):  # GNU readline only; libedit just lacks the shortcut
        # PgUp / PgDn at the prompt: jump to the top / bottom of the last answer. Up/Down stay history (and
        # sub-agent focus mid-turn, where the typeahead swallows PgUp/PgDn); Home/End stay cursor moves.
        # \C-a\C-k first: the line is cut (Ctrl-Y brings it back) instead of being submitted with "/top" glued
        # on, which sent a half-typed message to the model as a turn (QAQC 2026-11-19)
        readline.parse_and_bind(r'"\e[5~": "\C-a\C-k/top\n"')
        readline.parse_and_bind(r'"\e[6~": "\C-a\C-k/bottom\n"')
    with contextlib.suppress(Exception):
        # The input line is pinned to the last two rows, OUTSIDE the scroll region. A typed line longer than
        # the window wrapped onto a third row that does not exist: the text folded back over the prompt's own
        # rows and Ctrl-U left the debris behind (2026-10-24, 120 columns). Horizontal scrolling keeps the edit
        # line on one row and slides it under the caret instead, like a shell with the same setting.
        readline.parse_and_bind("set horizontal-scroll-mode on")
    lead, lh = resolve("lead")
    worker, wh = resolve("worker")
    from . import warm
    gnoc_session.ON_CLOSE.append(warm.closed)   # a closed terminal window (SIGHUP) or a kill frees the model too
    warm.opened(ready=_MODEL_READY[0])   # the lead loads now, while he reads the banner and types
    _boot.done()   # the probe is over: the real banner takes it from here
    roles = (f"lead and worker {_short_model(lead)}@{lh}" if (lead, lh) == (worker, wh)
             else f"lead {_short_model(lead)}@{lh}  ·  worker {_short_model(worker)}@{wh}")
    if not _MODEL_READY[0]:
        roles = "no model ready yet  ·  /setup"
    say(hang(_owl_static(1.0) + " " + T.byellow("gnoc") + dim("  local agent on your GPUs  ·  ") + T.blue(roles),
             indent=2))
    if os.path.exists(SPLIT_FLAG) and not split_up():
        # the flag says "run everything on the split model"; the server is not answering, so these roles are
        # NOT what was asked for. Saying nothing here is how a session silently runs on the small model.
        want = (_read(SPLIT_FLAG).split(maxsplit=1) + ["?"])[1].strip()
        say(hang(T.bred("  ⚠ split requested but NOT serving: ") + red(f"you are not on {_short_model(want)[:60]}")
                 + dim(f"  (running {_short_model(lead)}@{lh}; gnoc split status says why, gnoc split down clears "
                       "the flag)"), indent=4))
    elif lh == "split":
        # Split trades latency for model size, and a tool-driven turn is the worst case for it: the system prompt
        # plus the tool schemas are ~14k tokens, and processing that across the RPC link took over 10 minutes per
        # call (measured 2026-10-22). Thinking on top of that returns an EMPTY answer when the budget runs out.
        # Say so up front: a silent 10-minute turn is indistinguishable from a hang.
        say(hang(T.byellow("  ⚠ on the split model: ") + yellow("one tool-driven turn costs minutes, not seconds")
                 + dim(f"  (~{_tool_tokens(turn_tools(False, False)) // 1000}k tokens of tool schemas go over the "
                       "RPC link every call)"), indent=4))
        if effort()["qwen_think"]:
            say(hang(dim("     thinking is ON at this effort, which can spend the whole budget and answer EMPTY: ")
                     + T.byellow("/effort medium") + dim(" turns it off, or ") + T.byellow("gnoc split down")
                     + dim(" goes back to the two separate GPUs"), indent=5))
    if not one_shot:
        with contextlib.suppress(Exception):
            _hint = __import__("gnoc_setup").engine_hint()
            if _hint:
                say(hang(T.byellow("  ◇ engine: ") + dim(_hint), indent=4))
    _priv = __import__("gnoc_privacy")
    if OFFLINE[0] or _priv.local_only():
        _how = ("/offline off" if OFFLINE[0] else "unset GNOC_OFFLINE" if os.environ.get("GNOC_OFFLINE") == "1"
                else "/privacy local-only off")
        say(hang(T.byellow("  ⦸ offline: ") + yellow("nothing leaves this computer: no web, downloads or cloud models")
                 + dim(f"  (gates run locally; {_how} to go online)"), indent=4))
    elif offline():
        # only the claude worker is missing (no claude CLI, or /privacy cloud off): the chat IS online. Calling this
        # "offline ... /offline off" sent people to a switch that was already off (GreyNOC 2026-12-02).
        say(hang(dim("  ◇ online, local models only: no cloud worker ("
                     + ("the claude CLI is not installed" if shutil.which("claude") is None
                        else "/privacy cloud is off") + "); web and /hf clone work"), indent=4))
    if SKIP_PERMS[0]:
        # -s-p covers all of /approvals off (approval._approval_required reads both). It is not copied into agent.s:
        # that is saved with the chat, and a later resume without -s-p would open with approvals still off.
        say(hang(T.bred("  ⚠ skip-permissions ON, approvals off: ")
                 + red("writes, shell, non-GET HTTP and live-repo edits run without asking")
                 + dim("  (scanners run on in-scope hosts, 10 a minute; other scans, commits, Claude workers and desktop "
                       "control still ask; scope gate and deny lists "
                       "still enforced)"), indent=4))
    if here and here != WS and not repo:
        ifile, _ = _repo_instructions(here)
        say(hang(dim("  ") + white("repo ") + _rel_home(here) + dim(f"  ·  instructions: {ifile}  ·  {why}"
                                                                     "  ·  /repo off for the hunt workspace"), indent=4))
    # every banner row goes through hang(): at 80 columns these two folded at column 0 (2026-10-24)
    say(hang(dim(f"  dir {_rel_home(root())}  ·  "
                 + (f"program {agent.ctx.program}  ·  " if agent.ctx.program else "") + f"effort {EFFORT[0]}  ·  "
                 # "off" alone read as "every step asks"; say what actually asks (a customer, 2026-12-16)
                 f"auto-approve {'ON (writes/shell/non-GET run)' if agent.ctx.auto else 'off (reads run; writes/shell/non-GET ask)'}"
                 "  ·  /help  ·  q to leave"), indent=4))
    if agent.ctx.program:
        say(hang(dim(f"  program {agent.ctx.program}: {program_origin(agent)}"), indent=4))
    collab_now = agent.s.get("collab") or {}
    if collab_now:
        n_hosts = len(collab_now.get("hosts") or [])
        scope_row = (f"  collab handoff {collab_now.get('handoff_rel') or collab_now.get('handoff')}"
                     f"  ·  {n_hosts} in scope")
        say(hang((dim(scope_row) if n_hosts else yellow(scope_row + " - NONE PARSED, probes will refuse"))
                 + dim("   /collab for detail"), indent=4))
    goal_now = gnoc_goal.one_line(shutil.get_terminal_size((100, 24)).columns - 12, owner=agent.s.get("sid"))
    if goal_now:  # it steers every turn from inside the system prompt: show it where he can see it
        say(hang(T.blue("  ◎ goal  ") + T.white(goal_now) + dim("   /goal for detail, /goal clear to drop it"), indent=4))
        _GOAL_SEEN[0] = gnoc_goal.fingerprint(owner=agent.s.get("sid"))
    plan_now = gnoc_plan.load(agent.s.get("sid"))
    if plan_now:  # the plan shows in the banner AND rides the prompt bar; /plan reprints the panel
        d, n = gnoc_plan.progress(plan_now)
        say(hang(T.blue("  ▣ plan  ") + T.white(f"{d}/{n} · " + " ".join(str(plan_now.get('goal') or '').split())[:70])
                 + dim("   /plan for the full plan, /plan go implements it"), indent=4))
    if agent.s.get("plan_mode"):
        say(hang(T.bblue("  💡 plan mode ") + dim("every message proposes a plan first; /plan off to unpin"), indent=4))
    if agent.s["history"]:
        say(hang(dim(f"  resumed: {_title_of(agent.s['history'])}  ({len(agent.s['history'])} messages)"), indent=4))
    else:
        say(hang(dim("  new conversation  ·  /resume brings back the last one, /sessions lists them"), indent=4))
    if _MODEL_READY[0]:
        # a role whose model files were deleted or damaged is named here, with an offer to download it again,
        # instead of the first message ending on "model error" (2026-12-12)
        _repair_offer("start")
    _guard_tty()
    _setup_completion()
    _set_title(_title_text(agent))

    def prompt_for():
        pct = prompt_ctx_pct(agent)
        ctx = f"ctx {pct}%⚠" if pct >= 88 else f"ctx {pct}%"
        # no bug bounty program active: the field is simply not there. "no program" on every prompt of a coding
        # or everyday chat read as something missing (GreyNOC 2026-11-21).
        return T.prompt(agent.ctx.program or None, _rel_home(root()),
                        "skip-perms" if SKIP_PERMS[0] else None, _goal_field(), _plan_field(), ctx)
    if os.environ.get("GNOC_BOTTOM_BAR", "1") != "0":
        BAR.prompt_fn = prompt_for
        BAR.enable()   # GNOC_BOTTOM_BAR=0 keeps the old scrolling prompt
    if staged_prompt:
        # gnoc chat -p <prompt>: staged for the first turn, the REPL stays open. raw=True: a prompt that
        # begins with /btw, /gpu1 or ! is still a prompt, not a typeahead side note.
        TYPED.push(staged_prompt, raw=True)
    while True:
        try:
            say("")
            staged = TYPED.pop()
            if staged is not None:
                # A STAGED LINE IS ECHOED THE SAME WAY A TYPED ONE IS. read_line() strips readline's
                # \001..\002 width markers and echoes only the prompt's LAST row; this path did neither,
                # so every typeahead line (and gnoc chat -p) printed 22 pairs of control bytes and
                # repeated the whole two-row ┌─[gnoc] box - the chrome-doubling already fixed for the
                # typed echo on 2026-10-24. Measured in a pty 2026-11-03: staged carried 22 \001 + 22
                # \002 over 2 rows, typed 0 over 1. .strip() too: without it a staged " q" missed the
                # leave check and a staged " /goal ..." was sent to the model as prose.
                line = staged.strip()
                if re.fullmatch(r"[aA]{1,4}", line):
                    # an approval key pressed while no approval was waiting: "a" (always) typed ahead during a
                    # turn came back as its own message, the model answered "a" and "aa" as chat and lost the hunt
                    # (Windows drive, 2026-12-11). It is not a message.
                    say(dim(f"  ({line!r} was typed while no approval was waiting; it is not sent)"))
                    continue
                say(echo_prompt(prompt_for(), line))
            else:
                line = BAR.read_line(prompt_for()).strip()
        except (EOFError, KeyboardInterrupt):
            say("")
            with contextlib.suppress(Exception):
                closing = goal_before_stop("leaving the chat")
                if closing:
                    say(closing)
            break
        if line in ("q", "quit", "exit"):
            with contextlib.suppress(Exception):
                closing = goal_before_stop("leaving the chat")
                if closing:
                    say(closing)
            break
        if not line:
            continue
        if line.strip().lower() in ("clear", "cls"):
            # a shell habit, not a message: "clear" went to the model, which cleared its plan (GreyNOC's desktop,
            # 2026-11-23). Clear the screen; /new starts a new conversation.
            sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
            sys.stdout.flush()
            continue
        # Ctrl-O: the message typed so far stays, a file picker asks what to attach, and the pick becomes
        # an @path mention that the expansion below turns into the file's content.
        rest_before_file = _file_marker(line)
        if rest_before_file is not None:
            NEXT_SUGGESTION[0] = "@"
            pick = ""   # Ctrl-D at the first attach left `pick` unbound; Ctrl-C here killed the chat (QAQC 2026-11-19)
            with contextlib.suppress(EOFError, KeyboardInterrupt):
                pick = BAR.read_line(T.prompt("attach file")).strip()
            if not pick or pick == "@":
                say(dim("  nothing attached"))
                continue
            line = (rest_before_file + " " if rest_before_file else "") \
                + (pick if pick.startswith("@") else "@" + pick)
        # Nothing a command does may kill the chat: a Ctrl-C that lands outside turn()'s own handler (the
        # ultra planner's first model call, /review, /report, /hf ...) comes back to the prompt, and any
        # other error is printed. Only q / Ctrl-D / Ctrl-C at the prompt itself end the session.
        try:
            if handle_line(agent, line, legacy) == "exit":  # /exit: the same leave as q
                with contextlib.suppress(Exception):
                    closing = goal_before_stop("leaving the chat")
                    if closing:
                        say(closing)
                break
        except KeyboardInterrupt:
            INTERRUPT.set()
            SPIN.stop()
            agent.interrupted = True
            from gnoc_core.agent import _stop_claude_workers
            _n_claude = _stop_claude_workers()   # phase 4: a Ctrl-C between turns stops them too
            say(yellow("\n  interrupted") + (f"  (stopped {_n_claude} claude worker(s))" if _n_claude else ""))
        except Exception as e:  # noqa: BLE001 - the REPL survives; the error is the message
            SPIN.stop()
            say(red(f"  error: {type(e).__name__}: {e}"))
            say(dim("  (the chat is still here; gnoc qaqc checks the harness if this keeps happening)"))
        finally:
            # turn() restores the tty only on its NORMAL exit. After a Ctrl-C the typeahead was left
            # running: echo off, and its thread still reading stdin, eating the next prompt's keys.
            with contextlib.suppress(Exception):
                TYPED.stop()
            with contextlib.suppress(Exception):
                BAR.paint(TYPED.buf)   # the input line is back the moment the turn ends, never blank
            with contextlib.suppress(Exception):
                agent.save()
            _set_title(_title_text(agent))   # /cd or /program moves the tab title with the work
    _restore_tty()
    _plugins_session(agent, "end")
    _scrub_history(readline)
    with contextlib.suppress(OSError):
        readline.write_history_file(hist)
    wait_reflection()
    with contextlib.suppress(Exception):
        warm.closed()   # free the RAM: release_local_models() unless another gnoc is open
