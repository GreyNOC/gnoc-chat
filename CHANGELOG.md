# Changelog

What changed in each release, newest first. Dates are UTC. The version in `VERSION` is stamped by the release
builder when a release is cut, so "Unreleased" collects the work in between.

## Unreleased

- **Research reads the paper, not only its abstract.** The `research` tool adds Europe PMC beside OpenAlex and arXiv,
  looks up a pasted DOI, arXiv id, PMID or PMCID directly, and opens the open-access full text of the best papers
  (arXiv PDFs, PMC articles) for the passages that bear on the question. Retractions and PMID/PMCID are carried
  through. When a local reranker or embedding model is stored, candidate passages are ranked on this computer.
- **Vulnerability research on demand: the `vuln` tool, `/vuln` and `gnoc vuln`.** One CVE id returns NVD CVSS, CWE,
  affected ranges and references, OSV aliases and fixed versions, the FIRST EPSS 30-day exploit probability, and
  whether CISA's KEV catalogue lists it as actively exploited (with due date, required action and ransomware use). A
  package and version (for example `pypi:requests@2.31.0`) returns OSV's exact affected-package records with fixed
  versions; words run an NVD keyword search plus matching CISA KEV entries. The KEV catalogue is cached for a day.
- **gnoc engine 1.9.0: reranker models.** Any GGUF whose header pools by rank (or carries `rerank` in its name with no
  chat template) is listed with capability `rerank`, started with `--reranking` (rank pooling on older llama.cpp), and
  served at `/v1/rerank` (aliases `/rerank`, `/reranking`, `/v1/reranking`, `/api/rerank`) with Jina/Cohere and TEI
  request shapes. A reranker is refused as a chat or embedding model, and neither it nor an embedding model clutters
  the chat model picker. gnoc chat's research tool uses a stored reranker (or embedding model) through the local
  engine automatically, falling back to its lexical order when none is available.
- **Another program can no longer push your lead model out of memory.** The engine keeps one model loaded, so a single
  request for a different model (an older gnoc chat still open, a script) unloaded the lead, and your next message waited
  while it loaded again. A lead that is kept loaded now stays, and the other model loads beside it when it fits.
- **`engine.log` says why.** Every load and unload is logged with its reason. If llama-server stops by itself, its exit code is
  logged and its log kept. `gnoc engine ps` says "kept loaded" instead of a time of day.

- **The lead model is no longer pushed out of memory after every answer.** With a big lead and a small worker model on
  the same computer, the lesson-learning after each answer ran on the worker. gnoc's engine keeps one model loaded, so it
  unloaded the lead for it, and your next message loaded the lead again and read the conversation from the start. Worker
  jobs now run on the lead there. `GNOC_ENGINE_MAX_LOADED=2` keeps both models, where both fit.
- **"thank you" reads a few words, not the whole conversation.** Small talk and general questions went out without the
  tool list, and the rules for each kind of work came and went in the system prompt. Both stand before the conversation,
  so the model read all of it again. They now stay the same for the whole chat; what changes goes with the message.
- **A lead set without its tag is recognised.** The engine lists `big-model:latest` for a lead set as `big-model`, and gnoc
  compared the two as text. It then did not know the model was loaded on this computer, and the rule that keeps the tool
  list the same, from the last release, did nothing.
  Measured on a 35B with 8 GB of GPU memory, time to the first word, before and after: "which ports are open on this
  computer?" 38.2 s and 2.4 s; "thank you" 30.5 s and 0.7 s; "is my firewall on?" 25.2 s and 2.0 s; a "thanks!" typed while
  the lessons of the last answer are still being learned 40.8 s and 6.1 s.
- **`/perf` shows where the time went**: for each model call on this computer, the loading, the prompt, the part of it that
  was already read, the first word and the total. Numbers only; they are kept in `turn-times.jsonl`.
- **"defend this machine" goes straight to the sweep.** A model typed `defend sweep` into the shell, was told there is no
  such command, and searched for it for 22 steps. The message now names the tool, and that shell spelling reaches it. In a
  code folder the code tools are in the list from that message on, so the next question does not start the reading over.
- **On Windows, "actively defend this computer" does it.** It used to read the same security report over and over.
  `defend` can now watch (every two minutes while the chat is open, with an alert when protection is switched off, a
  program starts listening on the network or a new start-up entry appears), start Microsoft Defender's quick scan and
  update its definitions. The last two ask first. `/defender` works there too.
- **The model no longer reads the whole conversation again on every message.** It looked like the model being loaded
  after each turn. A model server keeps what it has read only while the start of the request stays the same, and gnoc
  changed it: the lessons that fit each message, the plan, the tool list and the calculator's hint all sat in front of
  the conversation. They now stay as the chat started, and what is new goes with the message. In a 16-message test
  chat with a young lesson book, the text read again fell from 51% to 7% of everything sent on a Qwen3, and from 19%
  to 7% on a Qwen4, whose prompt puts the tools first. A question of another kind can still cost one read.
- **A long chat is shortened once, not on every step.** Once the window was full, each step cut just enough to fit,
  and each cut made the model read the conversation again. It is now cut to about two thirds.
- **gnoc's engine 1.8.1: a model that came up partly on the CPU is loaded again for the GPU once.** Where the
  graphics driver and llama.cpp count free memory differently, it was loaded again before every message.
- **The engine refuses a chat request whose `messages` is not a list of messages.** It used to answer it as an empty
  prompt.
- **A question that needs many files no longer ends in the same files being read over and over.** On a small window
  the older reads of a turn were cut to their first lines, so the model read them again, which cut the next ones.
  A shortened read now keeps the file's outline with line numbers. A turn whose steps show nothing new is told to
  move on after three such steps, and answers from what it has after six, also with `/effort steps 0`.
- **A page you name is opened.** "analyze chat.example.com/docs" keeps `web_fetch` on a small window and says to open
  the page first, and "the signup process" no longer runs a check of this computer's processes.
- **Several agents share one loaded model at once.** The engine starts llama-server with 4 parallel slots on a
  unified KV cache (`-np 4 -kvu`, `gnoc engine parallel [auto | N]`, `GNOC_ENGINE_PARALLEL`): the slots share the
  model's window, so one request still gets all of it, and concurrent requests (delegate, swarm) decode together
  instead of queueing. Measured on an 8 GB RX 7700S: four concurrent requests on an 8B went from 25 to 51
  tokens/s in all (a single request unchanged); on a 35B from 18 to 25. `gnoc engine parallel 1` turns it off.
- **A long turn no longer has its reply cut off at the output limit.** The reasoning budget is clamped to the
  room the prompt leaves (the code toolset is ~14k tokens of a 32k window), compaction holds a share of the
  window back for the reply, and after a cut the turn folds its own older steps so the retry has room. A cut is
  no longer counted as a refusal, so `edit_file` and `write_file` are not switched off; and a test run or a
  `code_review` after an edit is no longer refused as a repeated call.
- **Windows fixes.** A running chat was taken for a closed one, so hunts were refused. Hosts in scope were refused
  too, because the scope check could not find the workspace. A save that met another chat reading the file was lost,
  and the model list could be emptied. A hook that blocks `migrations/*` did not match on Windows. A line from a
  program with no keyboard counted as typed. Finding where a function is defined works, and so does running `npm`,
  `npx` or `tsc` as a check. `file://C:\...` repositories can be cloned, PDFs are read with Git's own `pdftotext`, and
  an MCP server that never answers no longer holds the chat after its timeout.
- **"hello" is answered sooner.** The engine starts loading your lead model as soon as it starts, an update's restart
  included. It remembers how a model bigger than the graphics card was split, which cut about 5 seconds from each load
  on an 8 GB card. The greeting prompt is read ahead, and a greeting shows from its first word, not its first line.
- **The lead model stays in memory between chats.** `/bot off` frees it now. `GNOC_KEEP_ALIVE=10m` or
  `GNOC_CLOSE_LINGER=0` brings back the old behaviour. Other models are still freed 10 minutes after the last chat.
- **"Loading the model" says how far it is:** the stage, the percentage and the time left, from the last load.
- **A chat opened soon after the last one closed starts at once.** The model stays loaded for 10 minutes after the last
  chat closes, then it is freed. `GNOC_CLOSE_LINGER=0` frees it when the chat closes, as before.
- **`/bot off` frees the model's memory now**, and `/bot on` loads it again. With no chat open: `gnoc chat "/bot off"`.
- **"defend this machine" starts its check sooner on a local model** (Linux, macOS and WSL). The turn carries the tools a check needs instead of
  all of them, so the model reads about half as much first (36 s to 19 s before the check, on a 35B and an 8 GB card).
- **`gnoc chat -s-p` says on its start screen that approvals are off.** They already were, for that launch only.
- **Asking a scanner for its version or help no longer needs an approval** (`nmap --version`). 
- **`gnoc chat -s-p` runs scanners without asking** when every target is written in the command and is in the active
  hunt's scope, and the program's rules allow scanning. Anything else still asks, and so do password guessers.
- **At most 10 scanner runs start per minute** in one chat, approved or not. The next one waits its turn.
- **`/hunt` finds the target's hosts itself, then tests them one at a time.** Recon and the check for live hosts run
  before the model's first turn. The hunt starts on the host you named and moves to the next live one when a host has no
  open ideas left. It says which host it is on, why it moved, and when a host was left without a single test. The place
  is kept between chats. Name one host in the goal to stay on it. "Exact host only" still keeps every other host out.

### Hunts no longer stop at "out of scope" when the host is allowed

- **A hunt adds the hosts it may test by itself.** When `/hunt`, `/redteam` or `/mission` finds the app's API on a
  neighbouring name, gnoc looks both hosts up in HackerOne's public program list. If one program lists both as in
  scope, and excludes neither, the host is added and the hunt goes on. The program's name and rules page are shown.
- **`/noscope <url>` is new**, for a customer who gave a wider go-ahead by voice. It warns, asks if you are authorized,
  then hunts without the scope limit for 24 hours. Every host is logged in `SCOPE.txt`; `/noscope off` ends it.
  Excluded hosts, internal addresses and shared platforms are still refused, and the model cannot turn it on.
- A host that stays out now says why, and what to type if you are allowed to test it.
- **The app's scripts are read wherever they are hosted.** `js_mine` skipped a script when a CDN or another name served
  it. A script that an in-scope page loads is now read: the file only, without a login. Its host does not join the
  scope, and trackers and excluded hosts are skipped.
- **An anonymous probe is no longer refused because its hypothesis mentions a session or a cookie.**
- **Evidence named from the target's own folder is found.** It was reported as "does not exist", and the finding was
  not recorded.

### Fixes after a full check of the games, research and model loading

**Games**

- **A game that is still broken is no longer handed over as working.** If the last test found a fault and it was not
  fixed, the answer says which. A game changed with a patch is now tested too.
- **A game that freezes is reported as frozen**, and its test browser is closed. It used to keep running at full load.
- **A player that vanishes is caught**: a position that turns into "not a number" passed as "the key works".
- Working games no longer get false faults for: turn-based play, a camera of their own, a score that counts down, the
  pause and sound keys, `WASD` or `arrows` given as keys, or files kept beside the page's folder.
- In the kit: Ctrl, Alt, M and P can be game controls, a rising platform carries the player instead of throwing them
  off, and an error after a restart is shown again.
- `game action=bundle` keeps deferred scripts, print-only styles and picture paths working, and names every file it
  could not put inside.
- "Make a car racing game", "a memory card game" or "a snake clone" now start a game project; "let's start a game" and
  "scrape Steam game prices" do not. "Works on desktop and mobile" no longer moves the project to your Desktop folder,
  and a hero "named Bob" no longer names the project.

**Reading the web and research**

- **Research works in Russian, Chinese, Japanese, Korean, Thai and other scripts.** It found nothing on such pages.
- **A failed lookup is reported as failed**, not as "nothing found".
- A retraction known to only one of the paper indexes now counts.
- A page built to be slow to read, a huge page or one that trickles can no longer hang gnoc.
- **Safer fetching**: gnoc connects to exactly the address it checked, so a site cannot switch to an address on your own
  network in between.
- Sites that set a cookie before showing the page can be read. Closing gnoc no longer waits for a slow page.
- The check for invented links accepts the same link written another way, and no longer takes gnoc's own earlier text
  as proof that a link exists.

**Opening and closing**

- Two chats closed at the same moment free the model; before, each could leave it loaded for the other. A crashed
  chat no longer keeps it loaded.

**Maths**

- Limits such as `x*ln(x)` and `x^x` at 0 are worked out, and `loan(amount, rate, years)` was added.

**Windows**

- **Files under `.ssh`, `.aws` and the other credential folders are now kept from the model on Windows too.** The check
  compared the paths in a form that never matched there. Shell commands that read them, or that print every
  environment variable, are refused as well.
- **Your `/perms` rules for editing files work on Windows.** Rules such as `edit(src/*)` never matched there, so a rule
  that forbids an edit did not stop it.
- One conversation open in two windows names the process that holds it, `hunt_search` starts, and `/goal` accepts a
  Windows path.

### The model is ready when gnoc opens

- **Opening gnoc loads the model.** The terminal chat and the desktop window start loading the lead model at once, in
  the background, so the first message no longer waits for it. `GNOC_PRELOAD=0` goes back to loading on the first
  message.
- **Closing gnoc frees it, however it is closed.** Closing the terminal window or the desktop window left the model in
  memory until it had been idle for 10 minutes; only leaving the chat with `q` freed it at once. A model still being
  loaded when gnoc closes is freed too (engine 1.7.1).
- **Closing one chat no longer unloads the model under another** on Windows and Mac, where gnoc could not see that a
  second one was open.

### Games that are played before you get them

- **"Make me a game" starts from something that works.** The new `game` tool writes a small kit and a playable starter:
  steady speed on every screen, keyboard, gamepad, mouse and touch buttons, sound, a title screen, pause, game over,
  restart and a best score. The game is written on top of that. A new game gets its own repo and a name, like a website.
- **gnoc plays the game itself.** It opens it in a browser that can reach nothing but your machine, presses the keys, and
  lists what is broken: errors with their file and line, keys that do nothing, missing files, a run that cannot be
  restarted, a phone screen it does not fit. What it finds is fixed before the answer. A game that could not be played
  is reported as not played. It uses the Chrome, Edge or Chromium you already have. It cannot tell whether a game is
  fun, and does not judge the sound.
- **A game mode** that settles what the player does, risks and gains before any code is written.
- **`game action=bundle`** makes one HTML file of a game, to send to someone.
- The same in the terminal chat and the desktop window.

### More maths, worked out and not guessed

- The `calc` tool now does **statistics** (spread, correlation, regression, t, chi-square, F, binomial and Poisson, with
  the p-values), **algebra** (expand, factor, simplify), **calculus** (derivatives, integrals, limits, series, simple
  differential equations, minimum and maximum), **matrices**, **number theory** on whole numbers of any size, and
  **loans, NPV and IRR**. What it cannot work out it refuses, with the reason.

### Research that reads the sources

- The new `research` tool looks a question up in several places at once, opens the pages, and brings back the passages
  that bear on it with their links. For studies it asks OpenAlex, arXiv and Crossref, and shows the year, the journal,
  how often a paper was cited and **whether it was retracted**.
- It says which pages it could not read, so a search snippet is not passed off as a source.
- **A link in an answer that nothing in the chat showed is pointed out**: models invent addresses that look right.
- PDFs are read (with `pdftotext` or `pypdf` installed), and every step of a redirect is checked, not just the first
  address.

### "Make me a website" gets a repo and a name

- **gnoc checks where it is before it builds a new website.** In a git repo it builds the site there. Anywhere else it
  makes a repo for it: an empty folder or an existing project folder becomes the repo, and from the home folder,
  Desktop or the hunt workspace the site gets a new folder of its own. Say "in a new repo" or name a folder to choose.
- **No name given? It makes one up** from what the site is about ("a website for my bakery" is `bakery-site`), or two
  plain words. A name you give is always used, and an existing folder is never written over.
- The new `new_project` tool does this and asks for approval like any other write. The first commit is left to you.

### "yes" can start the work again

- **Answering "yes", "ok" or "sure" to an offer no longer ends in "its last call was cut off at the output limit".**
  Those words were read as small talk, whose replies are held to a few sentences, so the model ran out of room while
  writing its plan and tried again and again. The limit now applies only to a reply that has no tools to call, such
  as the answer to "hello", and a "yes" that carries work on thinks as usual.

### You can see what gnoc is doing

- **The status line names the work.** It said "Thinking" while the model was being loaded, while it read a long
  conversation and while it wrote a file, and then turned red ("stalled") on a model that was working. It now says
  "Loading the model", "Waiting for the model" (busy with another request), "Reading the conversation 43%, about 11 s
  left" and "Writing calc.py 1.2k characters so far". The percentages need gnoc's engine 1.7.0.
- **The whole turn has a clock**, next to the step's own: "8s (turn 12m 05s)". A tool that has run for 20 seconds
  says when it stops by itself.
- **Red means the model has sent nothing at all for a while.** The line says for how long, when gnoc ends the call
  itself, and that ctrl-c stops it and keeps your work.
- The desktop window shows the same words, and a chat app gets an update every 20 seconds during a long turn.

### Effort and reasoning

- **The effort level now sets how long the model may think at each step:** about 1k, 3k, 6k and 12k tokens for low,
  medium, high and max (ultra is the same as max), and never more than a quarter of the context window. Every level
  had the same limit. gnoc's engine ends the thinking there and the model goes on to its answer or its next tool, where
  the step used to be cut off and asked again.
- **It works for every local model that thinks.** Effort, the reasoning switch and the settings that keep Qwen3 out of
  loops looked for "qwen3" or "gpt-oss" in the model's name, so a model saved under another name got none of them.
  gnoc now asks the model server what the model can do.

### Tool calls

- **Stop pressed right after Send works in the desktop window.** It was lost when it came before the turn had started,
  and the turn ran on.
- **DeepSeek's tool calls run when they arrive as text.** Some servers hand DeepSeek's own call markup
  (`<｜DSML｜invoke name="bash">`, or the older `<｜tool▁calls▁begin｜>`) on as the answer. Nothing ran, and a hunt could go
  round four times that way with every turn reported as fine. gnoc now makes the call, for the tools the model was
  offered, with the same approvals and refusals as any other, and the markup stays off the screen.
- **A hunt in which no tool runs says so and stops:** a nudge after two such turns, back to you after four. The lesson
  book no longer spends a model call on a turn that ran nothing.
- **A refused command says why.** One sentence covered a credential file, a dump of the environment and gnoc code's
  own API. The refusal now names which it is and what to use instead. What is refused has not changed.
- **A tool call whose arguments do not parse is repaired, or the model is told so.** With some model servers it ran
  with no arguments at all, and the model kept sending the same call.
- **A turn that fails after its last step keeps its work.** The chat was saved as it stood before the turn.

### The engine holds far more context than a stock llama-server (engine 1.7.0)

gnoc's engine runs llama.cpp, so it is compared with llama.cpp's own server at its default settings: same build (b13521),
same model file, one RX 7700S with 8 GB on Linux. Speeds are tokens a second; a range is what repeated runs gave.

| Model | | stock | engine 1.6.1 settings | engine 1.7.0 settings |
|---|---|---|---|---|
| Qwen3 8B Q4_K_M | context window | 13,056 | 32,768 | 33,792 |
| | writing | 34-36 | 22 | 34-36 |
| | repeating code it was shown | 43-46 | 124 | 183-192 |
| Qwen3 30B-A3B Q2_K_XL | context window | 4,096 | 32,768 | 32,768 |
| | reading a prompt | 344-345 | 316 | 585-620 |
| | writing | 18-23 | 23 | 20-24 |
| | repeating code it was shown | 35 | 56 | 55-58 |

Writing new text is as fast as stock, not faster. Other cards and models will give other numbers.

- **A model that nearly fits the GPU now fits.** The engine left 1 GB of GPU memory free even when that pushed layers of
  the model into RAM. Such a model now leaves 320 MB (512 MB on Windows, NVIDIA and Mac, where it is not measured yet),
  and if a load runs out of memory it is tried again with 1 GB.
- **About twice the context from the same memory.** When a full-precision cache would hold fewer than 64k tokens, the
  engine uses an 8-bit one. In a test against full precision it chose the same next word 98.7% of the time. Deep in a
  long chat it writes slower (32 against 38 tokens a second, 12,000 tokens in). `GNOC_ENGINE_KV=f16` turns it off.
- **A mixture-of-experts model bigger than the GPU reads prompts in bigger batches.**
- **A chat you come back to starts at once (Linux and Mac).** An idle model is unloaded, and the next message then read
  the whole conversation again. What the model has read is now kept on disk: a 9,800-token chat with Qwen3 8B was picked
  up in 2.3 seconds, not 17. It needs a llama.cpp with `--cache-disk` (December 2026 or later; `gnoc engine update`).
  **These files hold the text of your chats, including chats from computers paired with this one.** They stay on this
  computer in a folder only your user can open, for 7 days, in at most 8 GB or a tenth of the free disk.
  `GNOC_ENGINE_DISK_CACHE=0` turns it off and deletes them at the next model load.
- llama.cpp's new expert cache was tried and is not used: on this card it wrote 20% slower.

### Auto-approve stays on for the whole hunt

- **`gnoc chat -s-p` and `/skipperms on` no longer go back to asking.** Once a hunt had read target data (a container
  image's config or layers, a response), every shell command, write and non-GET request asked again, though the
  setting was on. Container hunts hit this at the first step after the image was read. The check that asks before a
  command copied out of target text is off under `-s-p` too, as it already was under `/approvals off`.
- **"hunt X on auto", `/mission <target>` and answering `a` (auto) at a prompt** said auto-approve was on and had the
  same gap. They are now the same switch as `/auto on` and `/approvals off`.
- **The flag counts wherever it is typed.** `gnoc mission <target> -s-p` sent it to the model as part of the goal,
  `gnoc redteam -s-p <target>` stopped with a usage line, and `gnoc code` ignored it. `gnoc code -s-p` now turns on
  OpenCode's own `--auto`, which approves everything OpenCode's settings do not deny, commits included.
- **Delegated helpers follow the switch.** A helper still asked for every write and command under `/approvals off`.
- What still asks every time: commits and pull requests, active scans, desktop control, Claude workers, plugin tools
  and gnoc's own hunt controls. The scope gate, the deny lists and the secret guard are unchanged. Messenger,
  scheduled and batch runs never use the switch.
- With prompts off, text inside a target can steer what the model runs with nobody asked. `/sandbox` keeps its
  commands off the rest of the computer.

### The Windows checksum list is right, and a release is checked before it goes public

- **`SHA256SUMS-windows.txt` lists only the installer and the portable program.** It also carried a line for
  `gnoc-chat-<version>-windows.zip` with the checksum of a different build, so checking a good download of that zip
  against it failed. The zip's checksum is in `SHA256SUMS.txt`, which was always right. The list is now checked
  against the files before it is uploaded.
- **A release goes public only after every file has been downloaded back and checked**: signatures, the exact list
  of files, both checksum lists, CI and the Windows build.
- A test of the reasoning budget that failed at random now measures what gnoc read.

### Simple sums are answered

- **"what is the square root of 40275" gets an answer.** It was treated as something to look up, with web tools
  only: the chat made 25 calls, looked up a domain nobody named, and ended with no answer. gnoc now works out a
  message that is only a sum itself, exactly, and the model just says it.
- **A `calc` tool for maths and physics**, offline. It keeps track of units (5 kg * 9.81 m/s^2 is 49.05 N, and adding
  kilograms to metres is refused), converts between them, knows the physical constants, solves equations and linear
  systems, and does integrals, derivatives at a point, sums, statistics, vectors and matrices.
- A unit conversion, an equation, an integral or a derivative asked on its own is worked out by gnoc too.
- **Formulas.** `calc` gives derivatives and integrals as formulas, and rearranges an equation for any letter. It has
  116 named formulas (mechanics, electricity, heat, waves, chemistry, geometry, finance, computing): name one, give the
  values you have, and it works out the missing one and refuses a value in the wrong unit.
- **Sums in an answer are checked.** A sum the model writes out with the wrong result is worked out again and sent back
  to be corrected, a problem with quantities in it goes through `calc`, and "saved" is only said of a saved formula.
- **Your own formulas.** Ask the chat to save one and it is kept on this computer, after its units are checked.
- A general question is offered domain lookups only when a domain is part of it.
- When all that comes back is a tool call written as text and no tool can run any more, the chat asks once more
  for the answer in words instead of ending there.

- **Second-leg scope works on Windows.** A leg file was always refused there as "writable by group or other",
  because Windows has no such permission bits.
- **On Windows, a file on another drive opens.** `read_file` on a protected program, a code review and any long
  result failed with "path is on mount 'C:', start on mount 'D:'" when gnoc's workspace was on a different drive.
- **The reverse-engineering lab is tested on every change.** Its optional packages are installed in CI; without
  them those tests now skip instead of failing.
- Updated: curl_cffi 0.17.1, idna 3.22, urllib3 2.8.1, wcwidth 0.9.6.

### Qwen4 fine-tunes load, setup prefers gnoc's engine over an Ollama, and a failed load says why (engine 1.6.1)

- **Models that leave out their engram table load.** Qwen4-35B-A3B fine-tunes are published without an 11-22 GB
  table they all share, and llama.cpp exits without it. The engine now downloads the matching table with the model
  and passes it (`--ple`). A model already on disk is offered a repair that fetches only the table:
  `gnoc engine repair <model>`.
- **A failed load says why.** The message repeated "failed to load model" three times and cut off the line with the
  reason.
- **First-run setup uses gnoc's engine when an Ollama is running**, after one question, and brings Ollama's models
  over without a second copy. A no keeps Ollama, and so does an address set with `GNOC_LOCAL_OLLAMA`.

### A full QA/QC before release: scope and approval gates tightened

- **A help word is no longer a free pass.** `gnoc endpoint add <url> help`, `gnoc endpoint revoke <h> help` and
  `gnoc approvals approve <id> help` ran without asking, because a `help` or `-h` anywhere in a `gnoc` command made
  it count as read-only. Help is read-only now only where gnoc treats it as help: `gnoc help`, `gnoc -h`, or
  `gnoc <command> help` on its own.
- **A `..` in a bucket, repo or image URL cannot reach a different one.** With only `s3://acme-public` in scope,
  `.../acme-public/../other-bucket/...` passed the gate and fetched `other-bucket` (the HTTP client collapses the
  `..`). The same worked for GitHub repos and container images. A path with a dot segment (plain, encoded, or with
  an encoded slash) is no longer an asset, so the third-party floor refuses it.
- **NOSCOPE holds for `host:port` and `host?query`.** An excluded host written with a port or a query string
  passed the gate.
- **Every loopback spelling counts as loopback.** An IPv4 part with many leading zeros
  (`00000000000000000177.0.0.1`, which curl reaches as 127.0.0.1), this computer's own hostname, and hosts-file
  names such as `ip6-localhost` got past the internal-address floor and the guard on gnoc code's own API.
  Spellings only Python accepts (`1_0.0.0.1`, `+1.0.0.1`) are no longer taken as addresses.
- **`/approvals off` reaches delegated helpers too**, so a long run with prompts off is not held up by a
  helper's question. `/auto` stays with the lead.
- **The test suite no longer moves your workspace.** One test sent `/workspace zz!!bad` and saved it as the
  workspace for the next start, so running the tests pointed the installed gnoc at a junk folder.
- **The working indicator stays up for the whole turn** (2026.12.19.3): a step shown inside it (reviewing,
  planning, aiming a goal) handed it back instead of stopping it, mission passes run under it, and a background
  message no longer erases the prompt and what you typed.
- Release builder: a pinned version whose packaging failed can be retried under the same number, and a leftover
  `dist.old/` is never packed into a release. Two lint errors that turned CI red are fixed.

### The engine checked over: GPU memory on every computer, faster 8B models, and the gaps closed (engine 1.6.0)

- **GPU memory is read on Windows with an AMD or Intel card, and on Linux with Intel Arc**, from llama.cpp's own
  device list (a GPU built into the processor is left out: it shares the RAM). These read as 0 GB, so a model bigger
  than the RAM alone was called too big for the computer, and would have been made smaller and the download deleted,
  though the GPU and RAM together held it. A GPU whose memory still cannot be read is never "too big" and nothing is
  made smaller for it. The vision-part-on-the-CPU and smaller-cache fixes below now reach those computers too.
- **8B models on 8 GB cards run about half again as fast.** The KV cache is stored at 8 bits (q8_0) whenever the
  model and its full-precision cache at the smallest window do not both fit the card, not only when the model alone
  does not: qwen3 8B on an RX 7700S went from 25 to 33 of 37 layers on the GPU, 19 to 29 tokens a second.
- **A smaller copy that still does not fit is made again one step smaller from the original** after a download and
  in the background too (only `gnoc engine quantize <model>` did this before).
- **Embeddings take long inputs.** An input over 512 tokens failed ("too large to process"); the batch is now the
  longest input the model takes (up to 4096 tokens), and a longer one is cut to fit, as Ollama does, unless the call
  sends `truncate: false`.
- **A download from a plain link that is cut off is not kept as a model**: the length the server announced is
  checked, and a broken-off transfer is retried like any other.
- **A shared engine keeps asking for its key** if share.json goes away under it, connections that send nothing are
  closed after two minutes, a bad Content-Length is refused, a web page cannot send a plain-text request that changes
  anything, a forced update obeys "updates off", and the command line reaches an engine listening on every address
  (`share off` and `stop` did nothing on Windows).
- **An image to a model that cannot read images is a plain refusal** (it was llama-server's raw 500), and **an unload
  asked for while a model answers happens when the answer ends** (it was dropped, and the model held the GPU five
  minutes more).

### Every other gap the check found, closed (engine 1.6.0)

- **Downloads.** A Hugging Face file link is stored so `repair` can fetch it again, keeps the branch or tag it named
  (`/resolve/v1.2/`), and a repo with more than 1000 files is listed to its end. `owner/name:tag` that Hugging Face
  does not have comes from the Ollama registry (its community models). A split GGUF from a plain link fetches every
  part, and a local split set with a part missing is refused instead of failing to load. MXFP4 (gpt-oss) and the
  ternary TQ1_0/TQ2_0 files are recognised. A full disk stops the download at once with a clear message (the partial
  file stays, to resume), the space for every part of a split set and for a plain link is checked before the first
  byte, a busy server (429, 5xx) is asked again after the wait it names, and a resumed download no longer reads the
  whole partial file again before every retry. A second file with the same name (two links ending in model.gguf)
  gets a name of its own instead of replacing the first.
- **Making models smaller.** One copy at a time per model (a second request is told to wait, the copy after a
  download is listed in `ps` like the others), copies wait their turn in order, one that failed is tried again later,
  `gnoc engine quantize <model> --cancel` stops one, the engine stopping stops its llama-quantize, and the half-made
  file a killed engine left is cleaned up when it starts.
- **llama.cpp builds.** A new build is started once before it replaces the one in use (one that cannot run on this
  computer is refused and the old one stays), and the build before is kept, so `gnoc engine install --tag <old>`
  goes back with no download. Older NVIDIA cards and drivers on Windows get CUDA 12.4 or Vulkan (CUDA 13 needs an
  RTX 20 or newer and driver 580), NVIDIA on ARM Linux gets the CUDA ARM build, an Intel Mac is told to use
  Homebrew's llama.cpp, and `--variant cpu` and `rocm` name real builds.
- **The API answers as Ollama does.** `/api/generate` takes `raw`, `suffix` (fill in the middle) and `context`, and
  returns `context`. `logprobs`, `typical_p`, `mirostat`, `num_keep`, `num_gpu` and `num_thread` work. A model's own
  thinking is sent back to it (gpt-oss needs it beside a tool call). `load_duration` is the load this request waited
  for, not the first one's. `/api/show` has the chat template and Ollama's parameter lines and leaves out vision when
  it loads text only. `/api/version` is a plain version number. `/v1` answers name the model, not its file, and end
  cleanly if llama-server stops mid-answer. A request body sent in chunks is read, cut-off tool arguments are closed
  in the right order, and a caller that hangs up on an answer it did not stream stops the model.
- **Running several engines and models.** Two engines on different ports sharing one folder no longer end each
  other's loaded models as "left behind" (each port has its own runners folder and pid file), a model unloading no
  longer holds up every other request while it exits, requests waiting to load a model are served in order, a
  model's vision part is set aside for good only when llama.cpp cannot read its type, chat models stay loaded for a
  picture when the GPU's free memory cannot be read, a runner whose port was taken meanwhile starts on another, and a
  chat model asked for vectors gets the smaller cache too. A model file with a part missing or cut short is said to
  be damaged, with `gnoc engine repair`, instead of fetching a newer llama.cpp that could not help.
- **A shared engine.** Only this computer's own names and addresses are answered (a web page that pointed its own
  domain at the engine is refused) unless the key is sent, one other computer cannot hold more than 32 connections,
  a pull asked from another computer cannot fetch from this computer or its private network, and on Windows no other
  program can take the engine's port. `gnoc engine stop` says when the engine did not stop, and a command that cannot
  reach the engine ends with a message instead of a traceback.

### Any GGUF download loads, GPU first, and one too big is made smaller (engine 1.6.0)

- **A model whose vision projector is newer than llama.cpp still loads.** Muse-Glimmer 1.5 30B from Hugging Face
  failed every message ("the model engine could not load ...") because llama.cpp knew the model but not its
  projector type (`unknown projector type: muse-glimmer-1.5`), and llama-server exits when the projector fails.
  The engine now loads such a model text only (it says so in `gnoc engine ps`, and refuses an image plainly), and
  remembers it for that llama.cpp build so the next load does not fail first.
- **A model too new for this llama.cpp fetches the newest build and loads again**, once per build (an unknown
  architecture, tokenizer, tensor type or projector type). `GNOC_ENGINE_AUTO_UPDATE=0` turns it off.
- **The GPU holds the model before the projector.** When the model and its projector do not both fit the GPU's free
  memory, the projector runs on the CPU (`--no-mmproj-offload`) and its room on the card goes to the model's layers:
  llama.cpp's fit reserved a 3.6 GB F16 projector on the GPU first, and Muse-Glimmer 1.5 30B had 11 of its 53
  layers on an 8 GB card; with the projector on the CPU it has 43.
- **A model too big for this computer is quantised to fit with llama-quantize** (it ships in every llama.cpp build
  the engine installs, Windows included). After a download that is bigger than the GPU and RAM together, the engine
  makes the best quantisation that fits (the best that runs mostly on the GPU, down to Q3_K_M; else what runs at
  all), with progress, and removes the original. A too-big model already in the store is made smaller in the
  background the first time it is asked for, and answers once it is done. A copy that comes out bigger than its
  estimate is made again one step smaller from the original, never from the copy. By hand:
  `gnoc engine quantize <model> [Q8_0|Q6_K|Q5_K_M|Q4_K_M|Q3_K_M|Q2_K]`. `GNOC_ENGINE_AUTO_QUANT=0` turns it off.
- **A failed load says why, in full.** The engine's reason is the log's error lines without llama.cpp's timestamp
  prefixes and blob paths, and the chat's "model error" line keeps 500 characters (it was 160, which cut the reason
  off after a long model name).

### `/approvals off` covers the new features and the taint / copy walls

- **`/approvals off` (and `/auto on`, `/redteam`) now really switches approval prompts off for the session.**
  After the turn has read target text (the taint wall) or an action would act on a verbatim run of a target
  response (the untrusted-copy wall), the agent no longer re-asks for writes, shell or non-GET HTTP while the
  session switch is on. `-s-p` / `/skipperms` alone still leaves those two guards standing, and the always-ask
  rules are unchanged: commits/pushes, cloud spend, scans, desktop control, gnoc hunt controls,
  `gnoc approvals approve|deny`, live-repo edits, plugin tools and the scope gate.
- **The new commands are classified with the read-only and action rules.** `gnoc asset brief`,
  `gnoc asset bucket check|list|get|head`, `gnoc asset container inspect|ping|tags|manifest|config|layers`,
  `gnoc approvals list|show` and `gnoc endpoint status|list` (through the `gnoc` tool or bash) no longer ask in
  a tainted turn; `gnoc asset bucket put` and `gnoc endpoint add|revoke` ask as writes, and
  `gnoc approvals approve|deny` always asks (control). `gnoc approvals` is in command completion.
- README: `/approvals` row in the chat command table; `/auto` wording updated.

### `gnoc code` asset hunts and the `gnoc asset` command

- **`gnoc code --endpoint <asset>` (alias `--asset <asset>`)** mints one non-host asset the same way the chat
  does: `s3://bucket[?region=r]`, `gs://bucket`, `az://account/container`, `ghcr.io/org/app:tag` (or
  `@sha256:...`), `https://github.com/org/repo`, `app:<id>`, `ip:<public>`, `cidr:<range>` or `asset:<name>`.
  For an asset the OpenCode task brief now carries gnoc chat's per-kind ASSET HUNT guidance and the exact
  scope rows, not the host-only endpoint brief.
- **`gnoc asset` runs the same `bucket_probe` / `container_probe` tools from a shell**, so a `gnoc code`
  session can use them: `gnoc asset bucket check|list|get|head`,
  `gnoc asset container inspect|ping|tags|manifest|config|layers`, and `gnoc asset brief` for the current
  asset. The program comes from `--program`, `$HUNT_TARGET` (pinned by `gnoc code --endpoint`), or the
  workspace's one asset profile; the exact asset scope is enforced through the same Python gate as the chat
  tools. `bucket put` stays a write: refused without a terminal, and it asks you to type `put` to confirm.
- `gnoc help` now spells out the full `gnoc code` asset syntax and the `gnoc asset` commands.

### Asset hunts: buckets, container images, repos, apps, IPs/CIDRs

- **`/endpoint`, `/hunt`, `/redteam`, `/mission`, `gnoc endpoint add`, `gnoc chat --endpoint` and a typed
  `hunt <target>` accept non-host assets.** Buckets (`s3://bucket`, a bucket URL, `gs://bucket`,
  `az://account/container`), container images (`ghcr.io/org/app:tag`, `docker://...`, ECR/GCR/Quay/ACR/GitLab),
  source repos (`https://github.com/org/repo`, `repo:<host>/<path>`), app packages (`app:<id>`, `android:`,
  `ios:`), public IPs/CIDRs (`ip:`, `cidr:`) and named assets (`asset:<name>`) mint a scope the same way an
  endpoint does: one asset, a typed `SCOPE.txt` row, a stable `endpoint-<asset>` handle, no subdomain adoption.
  Two spellings of one bucket (s3://b and https://b.s3.us-east-1.amazonaws.com) refresh one engagement; two
  repos on ghcr.io get two handles.
- **The third-party floor no longer blocks an explicitly scoped asset.** `lib_scope.parse_scope_assets()` /
  `asset_in_scope()` / `url_in_scope()` read the typed rows (and platform `SOURCE_CODE` / `APP*` / bucket URL
  rows), so a `BUCKET s3://bucket` row allows that bucket's virtual-host, regional and path-style endpoints on
  amazonaws.com - and nothing else: another bucket, `s3.amazonaws.com` alone or a wildcard `*.s3.amazonaws.com`
  row still refuse as third-party. `bh.req` and `lib_egress`/`burp_ext` now gate the full URL, not just the host.
  NOSCOPE rows of any kind (typed or host) refuse first; internal/private IPs and ranges are never parsed as scope.
- **Two new tools, with their own gates and captures.** `bucket_probe` (action=check read-only exposure sweep:
  list/location/ACL/policy/website/CORS/lifecycle/encryption/versioning/logging/tagging/object-lock/ownership/
  accelerate; list; get; head; put - a write that asks first) and `container_probe` (action=inspect: anonymous
  Bearer token from the registry challenge, tags, manifest incl. index resolution, image config with env VALUES
  hidden unless show_values=true and secret-looking keys flagged, history; action=layers downloads capped layers
  and scans them in memory for secret-like strings and interesting paths; an off-host blob redirect is reported,
  never followed). Every request runs through `_program_gate` + `_send` (rate, identification header, raw
  capture, receipts); binary blobs use a bounded fetch after the same gate with a sealed metadata capture. Both
  are in the hunt, worker and phase tool sets; read actions need no approval after taint or a hold phrase.
- **The prompt tells the model how to hunt the asset.** `_endpoint_block` now renders an ASSET HUNT block with
  the label, the typed scope rows, the seed and the per-kind playbook (bucket_probe / container_probe / clone
  and review / store research + /re / address-only probes / research-only), and the summary and PROGRAM.md
  name the kind and the tool.
- Tests: `scripts/test_gnoc_assets_20261218.py` (32 cases: parsing, floors, exact-asset matching, scope gate
  and NOSCOPE/wildcard negatives, minting/refreshing/promoting, chat orders, tool mocks incl. token retry, env
  redaction, layer scan and off-host redirect, approval/hold behaviour).

### The gnoc engine QA/QC

- **Engine defects fixed.** The `/v1/embeddings/` and `/v1/chat/completions/` routes accept a
  trailing slash (and pass the request's `keep_alive`/`options.num_ctx`); a `stream:false` repair or image
  response keeps its `result`/`image`; a direct-URL pull that served a non-GGUF page is fetched again on retry;
  the Android/Termux llama.cpp build keeps its `android-arm64` variant; `gnoc engine image --size WxH` works;
  `gnoc engine unload` and `pull` errors print cleanly; `gnoc engine update` never downgrades a newer `--tag`;
  the engine README's `GNOC_ENGINE_CTX` default says 32768.
- The engine, drive and image test files keep `unittest.main()` last, so direct script runs (the QA/QC battery)
  collect every test class.
- Tests: `scripts/test_gnoc_engine.py`, `scripts/test_gnoc_repair.py`, `scripts/test_gnoc_drive_20261120.py`,
  `scripts/test_gnoc_image.py`, `scripts/test_gnoc_phase9_termux.py`.

### `/approvals off` switches approval prompts off

- **`/approvals off` and `/approvals on` work.** `off` is the same session switch as `/auto on` (writes, shell
  and non-GET HTTP run without asking; the scope gate and deny lists still apply), and `on` asks again. Before,
  `/approvals off` was parsed as a queue state filter and failed with `approval state must be one of: ... (got
  'off')`; an unknown state now prints the valid states and the usage line instead.
- Tests: `scripts/test_gnoc_graph.py`.

### Subdomains stop reading as scope problems

- **A subdomain of an endpoint hunt is adopted on first probe.** `http_request`, `probe_matrix`, `sweep`, `race`,
  `host_sweep`, `js_mine` (including the `static.<host>` scripts its page loads), `burp_panels` and the browser's
  main-frame navigation now adopt a subdomain of the engagement's named host into `SCOPE.txt` when it passes the
  same floor and DNS/same-site check recon uses (public addresses only, same site, not NOSCOPE, not another
  party's alias; a short 4 s DNS window). The bash scope hook adopts the same way before it checks the command,
  so a `curl` to `www.<host>` reaches the "use http_request" refusal, not an out-of-scope host. A redirect to
  `www.<host>` or an `api.<host>` named in the page just works instead of coming back `OUT_OF_SCOPE`. A sibling,
  the parent domain, an exact-host engagement and an intaken program are never widened; a name the floor refuses
  is refused with the reason and the hosts that are in scope.
- **`/hunt <host|url>` mints the endpoint scope** instead of refusing "no program matches", and a typed
  `mission <host|url> [goal]` (without the slash) runs the same bounded mission as `/mission` and
  `gnoc mission <url>`, so a hunt or mission on a domain creates its own `SCOPE.txt`.
- The endpoint prompt, summary, `PROGRAM.md` and `SCOPE.txt` say subdomains are added by recon or a probe;
  the prompt tells the model not to report a subdomain as a "scope issue" and not to ask the user to edit
  `SCOPE.txt`.
- Tests: `scripts/test_gnoc_scope_smooth_20261216.py`.

### The approval question, endpoint payability, and a fresh hunt index

- **"Do I have to approve each step?" is answered.** Every system prompt now says what asks (writes and edits,
  non-read-only shell, non-GET HTTP, scans, desktop control, commits/pushes, gnoc control) and what does not
  (reads, searches, in-scope GET/HEAD/OPTIONS probes, recon without a crawl, js_mine, host_sweep, fingerprint),
  that `/auto` approves writes, shell and non-GET HTTP for the session and `/redteam` runs with approvals off,
  and not to end a routine plan with "say the word" as if each step needed a yes. The startup line says
  `auto-approve off (reads run; writes/shell/non-GET ask)`; an endpoint hunt's summary, a typed hunt order and
  `/hunt` print the same one-line answer.
- **An endpoint hunt no longer reports "0 bounty rows".** It has no bug bounty program behind it, so
  `hunt_brief` / `pay_check` now say payability and filing do not apply instead of counting scope rows and
  telling the model to verify a reward table; `pay_check` makes no platform lookup for one. The endpoint prompt
  also says not to call `pay_check` or `build_report`, and never to tell the person to edit `SCOPE.txt`
  (a new host gets its own order; recon adds the subdomains of this host itself).
- **A workspace with no hunt index no longer advertises `hunt_search`.** The prompt names `past hunts via
  hunt_search` only when `.hunt-index/hunts.db` exists; otherwise it says there is no index yet, and a fresh
  install's empty answer is normal (the tool already said so; the prompt did not).
- README: what approvals mean in a chat, and `/auto` in the command table.
- Tests: `scripts/test_gnoc_ux_20261216.py`.

### Security: the internal-IP floor and hostile samples

- **Obfuscated loopback spellings closed across every gate.** `ipaddress.ip_address` rejects the numeric
  forms libc still resolves to 127.0.0.1/0.0.0.0 (`127.1`, `0177.0.0.1`, `0x7f000001`, `0x7f.0.0.1`,
  `2130706433`, `127.000.000.001`, `0`). `lib_scope.program_allows()` classified them by SCOPE.txt
  instead of `internal-ip` (so an in-scope row - and a leg - could lift the safety floor),
  `gnoc_endpoint._host_floor()` accepted `127.1` as an endpoint host, the public bash fallback allowed
  them when a scope row named the spelling, and `gnoc_secrets.reaches_gnoc_code()` missed them, so
  `curl http://2130706433:<port>/` could reach gnoc code's local API on its live port. All four now
  normalise inet_aton numeric forms (`lib_scope.legacy_ipv4` / `internal_address_reason`,
  `_loopback_literal`); canonical loopback and other loopback ports stay open.
  Tests: `scripts/test_gnoc_obfuscated_ip_20261215.py`.
- **Zip bombs in `/re` are read bounded.** `gnoc_re_lab.apk()`/`office()` and `gnoc_re.java()`/`vba()`
  called `ZipFile.read()` on hostile entries before slicing, so a ~130 KB APK or macro document whose
  entry inflates to gigabytes could exhaust the chat process. Every entry read now goes through a
  bounded `ZipExtFile.read(cap)` (manifest 4 MB, dex 16 MB, embedded objects 4 MB, VBA 8 MB, ...);
  direct tests pin a 64 MB-per-entry bomb under 56 MB peak.
- **`apk()` duplicate-name scan is linear.** The old `names.count(n)` over 30k+ zip entries was
  O(entries^2) and could hang a turn; a single `Counter` pass replaces it.
- **PE emulation has a total memory budget.** A sample looping `VirtualAlloc(16 MB)` mapped 800 MB in
  the host process while the instruction/clock budget was unspent. `emulate_pe` now caps total emulated
  allocation at 128 MB (later calls return 0) and reports `alloc_limit`/`alloc_used`.
- `elf_deep` caps dynamic-symbol iteration at 20,000 entries against a hostile symbol table.

### Reverse engineering and malware analysis: deep static lab

- **`gnoc_re_lab.py`** (new): the static depth layer behind `/re` and the `malware` tool. Parsers read bytes
  only - no execution, import, shell or socket.
  - **PE:** rich header, section flags and W+X, entry-section sanity, imports with API categories, delay
    imports, exports/forwarders, TLS callbacks, resources (version info, manifest incl. uiAccess/autoElevate/
    requireAdministrator, embedded PE), debug directory + PDB path, load config/CFG/SafeSEH, CLR header,
    Authenticode certificate table, checksum, overlay, known-packer signatures and a packing heuristic.
  - **ELF:** segments/sections + entropy, NEEDED/RPATH/RUNPATH, imports/exports, hardening (PIE, NX, RELRO,
    canary, FORTIFY, stripped/static), build-id, Go/Rust/GCC markers, W+X indicators.
  - **Mach-O:** fat slices, segments/sections, dylibs, LC_MAIN entry, UUID, code signature, encryption info,
    symbol table (ObjC classes and suspicious imports).
  - **APK:** binary AndroidManifest parser (package/version/SDK, permissions, dangerous permissions,
    exported components + intent filters, accessibility/device-admin abuse, debuggable/allowBackup/cleartext),
    DEX string/class extraction, native libs, asset payloads, signer blobs and zip anomalies.
  - **Office:** OOXML external relationships, attached template, DDE/DDEAUTO field instructions, embedded
    objects, data connections, XLM sheets; OLE streams (Equation.3, Ole10Native, EncryptedPackage, embedded
    PE); RTF `\objdata` hex decoding.
  - **PDF:** object/stream census, bounded Flate/ASCIIHex/ASCII85 decoding, JavaScript snippets, `/OpenAction`,
    `/AA`, `/Launch`, `/EmbeddedFile`, `/URI`, `/XFA`, encryption and embedded payloads.
  - **Scripts:** language guess and obfuscation/behaviour features, analysed on decoded layers too.
  - **Carving:** embedded PE/ZIP/ELF/PDF, base64 literals, zlib/gzip streams, single-byte XOR key recovery.
  - **Analysis:** MITRE ATT&CK evidence map (import/indicator-backed; benign binaries stay quiet),
    deterministic 0-100 indicator risk score with reasons (explicitly "not a verdict"), builtin YARA rules
    (run when none given) with string offsets, and bounded recursive disassembly (blocks, calls, imported
    API calls, string references, syscall/anti-analysis instructions).
- **`gnoc_re_dyn.py`:** PE entry emulation with imports replaced by recorded API stubs (VirtualAlloc maps
  emulated memory, GetProcAddress returns another stub, IsDebuggerPresent returns 0); syscalls are
  intercepted and never issued.
- **`malware` tool / `/re`:** new actions `deep`, `macho`, `apk`, `office`, `pdf`, `script`, `carve`,
  `attack`, `iocs`, `emulate`, `rulegen`; `pe`/`elf`/`analyze` include deep evidence; `/re` accepts
  `--yara RULEFILE` and prints risk/ATT&CK/format summaries. Everything stays static (the sample is data).
- Tests: `scripts/test_gnoc_re_lab.py` (33 tests) builds PE/Mach-O/APK+AXML+DEX/PDF/OOXML/RTF/XOR fixtures
  in code and pins every parser, the PE emulator, ATT&CK/risk calibration and the never-execute invariants.

### What counts as verified

- **A code review is not a run.** Three edits followed only by a `code_review` closed a coding turn as verified; the
  done check now needs the changed code to have executed (tests, a runner, the page).
- **A check that could not run is "not run", never a confirmed bug.** An import error, a missing command or a syntax
  error is read first, even when the check exited 0 through `| tail` or printed "1 failed" beside it.
- **Windows:** a check written as a bare Python line runs with the interpreter the machine has (`python` or `py`),
  not a hardcoded `python3` that Windows does not have, and still counts as a run.
- `pytest -q; echo done`, `pytest -q | tail` and `npm test || true` count as having run the tests.
- Past coding failures are remembered per file path in the repo, so `public/index.html` and `src/index.html` no
  longer share one history. Older history is still read.
- A plain question asked from a folder that is no repo no longer carries the coding history into the prompt.

### QAQC of the swarm and the measured scoreboard

- One SWE or swarm ledger row of the wrong shape no longer breaks every turn's prompt.
- A DEAD outcome is no longer counted as a failed race attempt (the harness's own "no burst" note), and a technique
  the notes say a finding is NOT ("not ssrf") is not credited.
- A swarm task that hit its time, token or step limit, or was refused, retries and then fails; it is no longer marked
  done with its partial text on the blackboard. Builders get the builder's 15 minutes.
- A task left running by a Stop or a crash runs again on the next run; `/swarm cancel` from elsewhere is no longer
  saved over by the running swarm; a large swarm is no longer cut off by the tool timeout.
- The swarm's state and ledgers go through the secret scrubber, and only code writes them. A follow-up task made
  from a worker's open questions passes the same checks as the first tasks, and nothing is handed to a swarm while
  an action waits for approval.

### QAQC of the fresh-install release

- **The shell's secret guard is whole-line again.** 2026.12.14.7 judged each command of a chain on its own, and
  `cd ~ && grep -r PRIVATE .`, `cd && tar cf - .` and `tar --directory=~/.config ...` read credential stores. Every
  folder a line moves to is now checked, and only the fresh-install fixes stay: a `2>/dev/null` or a `;` chain of name
  listings keeps its pass, and the hunt's signing key counts only when it exists.
- **Public intake:** a handle from the data is checked like a typed one; the list is cached in `~/.cache/gnoc`, out
  of reach of the file tools (it becomes a SCOPE.txt); an excluded host with a port or a trailing dot is excluded.
- **"hunt harder", "hunt xss", "hunt status", "hunt shopify?", "import json", "set up python"** no longer fetch the
  public list or start a hunt; `intake <name>` or `set up <name> from HackerOne` does.
- **file_op move** checks its source too: gnoc's own files and protected paths (submitted reports, hooks) are not
  moved away. Only a link to the running app counts as gnoc's own files.
- **Persistent hunting** stops on NEEDS:, and two rounds with no model turn end it.
- **RATE.json** is written by /rate only, not by the model. A key pasted as `/deepseek sk-...` (quoted, or rejected)
  never stays in the terminal's history.

### Paste a key to use a cloud model

- **`/deepseek <key>`** (and `/gpt <key>`, `/claude <key>`, any provider): saves the key, checks it against the live
  API and, when it answers, makes that provider the model, in one line. A second word picks the model
  (`/deepseek <key> deepseek-reasoner`). A key that does not answer is kept but not switched to. A model name is never
  taken for a key. Works the same in gnoc code's window, which hides the key.

### A fresh install hunts; a hunt goes to the end; persistent hunting and a rate you set

- **A fresh install hunts.** "red team <host>", "look for bugs on <host>", "find vulnerabilities in <host>", "start
  hunting <host>" and "I want to hunt <host> (...)" now start the hunt for that host like "hunt <host>". Before, they
  became a general turn: on a new install the model went looking for docs that only exist on a populated workspace,
  tried a HackerOne intake with no token, and sent nothing. "hunt <program>" for a program that is not set up is
  answered in code with the two ways in (name a host, or put a HackerOne token in secrets.env and intake it). The
  prompt names only the workspace docs that exist, and an empty hunt index says "no past hunts yet", not
  "Parse error: unable to open database file".
- **No HackerOne token needed to hunt a program.** "hunt <program>" (or "intake <program>") for a public HackerOne
  program that is not set up yet takes its scope from HackerOne's public program list (in scope, out of scope and
  exclusions, cached for a day), makes it the active program and hunts it. The program's exclusions stay refused under
  its wildcards. A private program still needs the token, or name a host: "hunt <host>".
- **gnoc's own files are readable on an install, and searching the workspace is not a secret read.** On an install
  `scripts/` and `docs/` link to the app, and read_file, list_dir and grep refused them as "outside the repo"; they
  are readable now and stay read-only. `find`, `grep -r` and `ls -R` over the workspace were refused as credential
  reads because the hunt's signing key has its folder there, even on installs with no key; now only a walk that
  could reach a key that exists is refused, and `2>/dev/null` or a `;` chain no longer costs a name listing its pass.
- **The hunt sees the site's real routes.** js_mine follows the scripts a page or a bundle names (an inline loader's
  `/admin-x.js`, a chunk list), not only `<script src>` tags, and lists routes before script names; the mission's
  inventory reads js_mine's rows (it read none of them, so its attack pass never fired). On one site: 2 bundles and 0
  usable routes before, 33 bundles and 124 routes after. The route list goes to the first turn of every round.
- **One empty answer no longer ends a mission**; three in a row end the round.
- **Persistent hunting** (`/persist on`, or gnoc code's Persistent hunt switch): a hunt goes round after round, writing
  HUNT-REPORT.md each round and firing the next untested routes, until Stop, three rounds that capture nothing new,
  or GNOC_PERSIST_MAX_TURNS (400) turns. Switching it off mid-hunt ends the hunt after the current round.
- **`/rate [n|off] [program]`**: the request rate, kept in targets/<program>/RATE.json and read on every request
  (http_request, probe_matrix, sweep, host_sweep, js_mine's bundle fetches, race, recon's httpx). On your own site
  (an endpoint engagement) the number is the rate, up to 50/s; on a bug bounty program it can only slow the hunt
  below the program's own rate. Set before a hunt, it applies to the next one. js_mine now keeps the rate too.

### An out-of-scope refusal names the hosts that are in scope

- `OUT_OF_SCOPE ... not-in-scope` now ends with the program's in-scope hosts and says not to call the refused host
  again. A local lead that invented `api.<host>` sent 137 refused calls to it, never told where it could go.

### "hunt <host>" runs the hunt through and stops with a report

- A typed order to hunt a site ("please hunt chat.example.com") now runs the bounded mission: recon, the inventory
  and the first requests in code, then the model's turns on a phase budget (COMPREHEND, HYPOTHESIZE, PROBE,
  VERDICT), then `targets/<program>/HUNT-REPORT.md`. Before, it started the endless loop, which a small local model
  could spend repeating one call. `/mission resume` continues a mission; `/hunt` still hunts with no end.
- Qwen3-family models are sampled the way their makers say (thinking: temperature 0.6, top_p 0.95, top_k 20, with a
  presence penalty of 1.5): at gnoc's old temperature 0.3 a quantized Qwen3 repeated itself, called `fingerprint`
  six times and answered every hunt turn with its greeting to "hello". `GNOC_STOCK_SAMPLING=1` turns this off and
  `GNOC_PRESENCE_PENALTY` sets the penalty (at most 2). A Qwen3 thinking loop is cut short and asked again once
  before thinking is turned down.
- A hunt step answered with a copy of an earlier answer from the chat is sent back to the step instead of shown.
- Each hunt phase offers its own tools (about 20, not 52): a RECON turn no longer sees draft checkers.
- `recon` on the engagement's own host no longer waits for approval (a crawl, or any other domain, still asks), and
  the engagement handle given as the domain is read as its host.
- After the turn has read someone else's text (a vendor's docs with `web_fetch`), in-scope reads of the active
  program (GET/HEAD/OPTIONS requests, `js_mine`, `fingerprint`, `host_sweep`, recon without a crawl) keep their own
  rules instead of all asking; every write, shell, file and desktop action still asks, /auto and skip-perms included.
- A call queued for approval counts like a refusal: the "carry out the plan" nudge no longer sends the model straight
  back to it. The queue message says to go on with the steps that need no approval.
- The RECON step asks for one `http_request` per route instead of sending `sweep` a path list, and `sweep`'s error
  says how to call it.

### A tool call the model writes as text is not shown

- A model that writes a tool call as text instead of making it no longer puts that markup on the screen or in the
  saved answer: "hello" was answered with "Hello! How can I help you?" followed by a raw `<tool_call>` for
  `probe_matrix` and a gnoc note about it. The `<tool_call>` and `<function=...>` blocks, and fenced JSON that reads
  as a call, are taken out; a fence that explains the syntax is kept.
- On a chat turn, where nobody asked for work, its own words stand alone. A work turn, an answer that announces an
  action, and an answer that was nothing but the call still get one line saying the call did NOT run.

### A refused-call loop ends instead of talking to switched-off tools

- After a loop breaker switched the turn's tools off, the "it planned but did not act", "it ended on an action it
  never took" and "same answer as last turn" nudges still told the model to make a tool call. A small lead answered by
  writing the same `<tool_call>` as text for the rest of the turn (2026-12-14 hunt). Those nudges, and the plan,
  verification, review and "make the next call" pushes, now require at least one live tool; when every tool is off the
  answer stands with the refusal already recorded.
- Three exact-repeat refusals switch off the tools that looped, not every tool in the turn: the full "futile turn"
  shutdown waits for eight refused calls in all or for no live tool to remain. A hunt that wasted one probe on a
  missing identity keeps `recon`, `hunt_brief` and the other tools available.

### A fresh endpoint hunt works with no accounts and a natural order

- "hello, please hunt chat.example.com", "hi, can you hunt chat.example.com?" and the same line with a greeting
  before `probe`/`test` are now endpoint orders: the line starts the hunt for a bare host instead of reaching the
  model as ordinary chat, where it called the local site tools. A question or mention with no request verb still
  mints nothing, and a line ending in "?" is an order only with a testing verb (hunt, probe, scan, fuzz, attack,
  pentest, recon): "can you check whether <host> is down?" stays a question and makes no scope.
- `probe_matrix` with `identities=["A", "B"]` on a program that has no saved identities now runs its unauth arms and
  says A/B were ignored, instead of refusing the same call until the loop breaker takes the tool away. A missing name
  among identities that do exist is still refused. The endpoint prompt and hunt directive also say not to pass
  `identities`/`as_identity` before an account is saved.
- A unique abbreviated handle (`program="endpoint"` for `endpoint-chat.example.com`) resolves to the existing
  handle before a tool uses it for its ledger, identity and scope paths; an ambiguous prefix is not guessed and the
  gate names the real handles.
- An endpoint engagement with no engine recon output gets its RECON phase even when an earlier chat left a model or
  hypotheses behind, and a model-written `recon/INVENTORY.md` no longer counts as recon having run. That is what
  adopts the subdomains recon finds.
- `provision action=pair` reported both accounts as `NoneType` when the form probe returned nothing: the probe is
  guarded, mail.tm's null payloads yield an empty list, and a landing/app page with no signup form returns
  `status=no-form` with the next step instead of submitting nothing and waiting for a verification email. Accounts
  also land under the configured `GNOC_WORKSPACE` when the installed scripts live elsewhere.

### gnoc code's window is gnoc chat's prompt

- What the prompt does with a typed line (a workspace move, a scope intake, a named endpoint, a slash command, a
  hunt order, plan mode, else a turn with a live goal following it) is now one function, `handle_line`, in
  `gnoc_core/cli.py`. The terminal's input loop calls it, and so does gnoc code's window (0.11.0 on), so a line
  typed into either does the same thing. Before, gnoc code kept its own copy and missed parts of it.
- gnoc chat's questions to the person (/send's "type yes", /save's folder, the collab handoff check, the filing
  confirmation, a plan's "enter = implement") go through `gnoc_core/asking.py`. At the terminal they are read from
  the keyboard as before; gnoc code's window shows them and sends back the answer, where before they failed as if
  nobody answered.
- The typed-only commands that also want a keyboard on stdin (/schedule add, /defender schedule) accept gnoc code's
  window, which says so in its own process. The typed-line identity check still applies, so nothing a model writes
  or runs can pass it.

### No tool can reach gnoc code's own API

- gnoc code keeps its launch token in `server.json` in its data folder, and that token signs in to its local API,
  which can switch a session to auto-accept and answer pending approvals. The file was not a secret path and loopback
  HTTP was open to the model's tools, so a model could read the token and approve its own actions. The file is now a
  secret path (read, grep and shell reads refuse it, and its token is redacted from tool output), and a shell
  command or HTTP call aimed at gnoc code's port or carrying its `X-Gnoc-Code` header is refused. Other loopback
  ports, a dev server for one, stay open.

### An endpoint hunt takes in the subdomains recon finds

- "hunt chat.example.com", `/redteam <url>` and a `/mission` one-shot used to cover the one host they named and
  nothing else: recon found `api.chat.example.com` in the certificate logs, the scope gate dropped it, and the hunt
  stopped at the first host. Now recon on an endpoint engagement adds each subdomain of the named host that it
  finds, as its own exact row in the engagement's `SCOPE.txt` (recorded in `ENDPOINT.json`), and probes it in the
  same recon. The hunt's recon phase asks for that recon, and a mission runs it before its inventory sweep.
- Each name must be below the host that was named (never a sibling or the parent domain: name `example.com` to
  cover its subdomains), pass the same floor the host did, not be listed in `NOSCOPE.txt`, and resolve to public
  addresses only, with any alias inside the same site: a subdomain that is an alias of a SaaS, CDN or hosting
  platform's host is left out, and recon's answer lists what was left out and why. Up to 300 per engagement.
- An intaken program's scope never changes. A line that says "exact host", "only this host" or "no subdomains"
  keeps the engagement to the one host, and saying so later takes the added subdomains back out.

### A trimmed test run still says what failed

- To keep a long turn inside the model's window, older tool output is cut to its first lines. For a test run that
  kept the first traceback and dropped the rest, so after one edit the model could no longer see why the other
  tests failed and went round the same fixes. The cut now keeps a short list of what failed in the part removed:
  each failing test, the error it raised, and the totals (unittest and pytest).

### A turn cut off by a restart keeps its work

- The conversation was saved only when a turn ended, so a restart, a crash or a power cut in the middle of a long
  job lost the request and every step done so far: "continue" then reached a chat that had never seen the job.
  The turn is now saved as it starts and after each step's tools have run, so a new process picks it up where it
  stopped. Calls still waiting on a result are saved as interrupted, the same as at the end of a cut-off turn.

### "Let me know when you're ready" no longer ends the work

- Asked to finish the job, a model listed the fixes it would make and ended "Let me know when you're ready to
  address these!". gnoc read that as a question waiting on you, so the turn ended with nothing changed. Offering
  to start (or proceed with, implement, apply, fix) the work you asked for is not a question now: gnoc sends it back
  to carry out its plan. Real questions ("which option do you prefer?") still wait on you.

### No "fix it" after its tools were taken away

- Once a turn has switched its editing tools off (after three refused calls, or a run-only request), gnoc no
  longer sends it back to fix failing tests, verify its change, or run tests it claimed: it could only describe
  what it would do. The answer stands, and the "unverified" line says what is unchecked.

### An edit that defines a function a second time is refused

- edit_file refuses an edit to Python code that would define a function, method or class a second time in the same
  scope, and changes nothing: Python keeps only the last one, so the first silently stops existing. In a long build
  qwen3:8b replaced one method after another with "itself plus transfer()", and the file ended with seven copies of
  transfer. Property setters and deleters, @overload and @register are still fine, and so is a name in another
  class. Test files keep the note they had.

### Test results nobody ran are not passed on

- An answer that reports test results ("All 14 tests passed successfully") when nothing has run since the code
  last changed is sent back once to run them. If it says so again, the answer ends with a note that no run produced
  those results. In a long build, qwen3:8b was told to verify its work and answered with a test run it never made;
  10 of its 14 tests were failing.

### Reasoning that runs on is cut short

- A model step that reasons past about 3,000 tokens without saying anything or calling a tool is now cut, asked
  again at once, and the rest of the turn thinks less, the same as reasoning stuck on one sentence. In a long build
  qwen3:8b reasoned about 12,000 tokens three times, 5 to 7 minutes each, until its context was full. Set
  `GNOC_THINK_BUDGET` (characters) to change the limit.

### A build request no longer reads as a question

- A long request that ended "Do not stop until all 8 parts are done and the tests pass." was read as a question
  ("Do ..." opens one), so gnoc refused every file change and command and answered with snippets instead. A
  closing "Do not ..." or "Don't ..." is an instruction now, and a sentence that opens "Build a ...", "Create
  the ...", "Set up a ..." always asks for a change.

### Hunt loop watchers in one place

- The checks the hunt runs after each turn (thin turn, stuck NEXT line, no progress, READY without a draft, no
  answer) moved out of the hunt loop into `scripts/gnoc_hunt_watch.py`. They behave as before, with three fixes:
- When two checks fired in the same turn, the second one's note to the model replaced the first. Both now reach the
  next turn's instructions.
- The checks' counts were saved as settings, so a new chat started where the last hunt left off. A stale count
  could pause a fresh `/hunt` after two turns. Every `/hunt` now starts from zero, and old saved counts are dropped
  on the next start.
- The "re-concluding 'still a lead'" line reported one turn more than had happened.

### A hunt that kept writing the same NEXT line

- A hunt now pauses and hands control back when the model ends six turns in a row on the same NEXT line without
  doing it. The goal stays open, and `/hunt` resumes. Before, a small lead wrote "NEXT: Call hypothesize" for 25
  turns, about 50 tokens each, and the nudge fired every turn without effect.
- A NEXT line counts as repeated only when the turn did not call the tool it names. When it names a tool, the nudge
  says to make that tool call. It used to tell the model to fire an http_request even when the NEXT line was
  "Call hunt_brief".
- When a `hypothesize` tournament keeps nothing, its result says what to do instead: add one hypothesis by hand on
  a route that exists (with an example that passes the gates), or mine routes first. After two such tournaments
  with no new routes since, the HYPOTHESIZE phase stops telling the model to call `hypothesize`. With live
  hypotheses the hunt goes on to PROBE; without any, it asks for `js_mine` on an unmined host or one hand-written
  hypothesis. A newly learned route makes a tournament worth running again.
- A turn that ends with "(gnoc: the model repeated itself twice and gave no answer ...)" counts as a turn with no
  answer, so three in a row pause the hunt.

### A model too big for the computer, and a false "partly on the CPU" note

- gnoc's engine (1.5.1) compares a model with the computer's GPU memory and RAM together. A model bigger than both
  can never load, whatever is closed, and the engine says so first: "X is too big for this computer: it needs about
  106 GB, and this computer has 14 GB of GPU memory and 17 GB of RAM in all." Before, it gave the refusal meant for
  a full computer ("close other programs"), and the chat retried it on every message without moving on.
- gnoc chat treats that as a model that cannot start. The next message answers from the worker model and says why,
  and the mark does not expire after ten minutes as other marks do. The `/model` picker shows WON'T FIT on such a
  model and refuses to make it the lead or worker, giving both sizes.
- The picker's fit word ("fits GPU", "partly offloaded") now comes from the engine's reading of the real card. It
  had guessed an 8 GB card, and called a 14 GB model "too big" on a 16 GB card that ran it.
- Fix: a model with every layer on the GPU was called "partly on the CPU (slow)" after each answer. llama.cpp
  keeps the token-embedding table in RAM, about 0.5 GB for Qwen3.5's 248k-word vocabulary, which put a 4B model
  under the chat's 90% line. With gnoc's engine, the chat now repeats only the engine's own note, which reads
  llama.cpp's log.

### Deleted or damaged model files

- gnoc's engine (1.5.0) checks each stored model against what its manifest recorded: a missing file, a missing
  part of a split model, a size that differs from the download, a file that is no longer a GGUF. `/api/tags`
  marks such a model (`details.broken`), and a load refuses it with "model files are missing or damaged" (HTTP
  410) before the memory check. Before, deleted weights were refused for memory at their old size, or failed in
  llama-server.
- `gnoc engine check [--deep]` and `gnoc engine repair <model>|--all [--deep]`, with `GET /api/gnoc/check` and
  `POST /api/gnoc/repair` behind them. A repair erases only the store's own bad files (never outside its blobs
  folder, and a link is removed, never what it points to). It downloads the recorded source again under the
  same name and parameters, and points aliases of the same files at it. An Ollama-adopted model is linked back
  from Ollama's store when Ollama still has it. A manifest now keeps each file's size.
- gnoc chat names a lead or worker whose files are broken (or that was never downloaded, when its name says
  where from) at start, after `/model` picks one, and after a turn fails on one, and asks "Erase what is left
  and download it again? [Y/n]". A "no" at start holds for a day. Local-only mode never downloads; it names the
  command. `/model repair [name|lead|worker|all]` is typed-only. The picker shows FILES MISSING / DAMAGED, and a
  repaired model is used again on the next turn instead of the fallback.

### Folders, files, and this computer's screen

- New `make_dir` tool: make an empty folder, with any missing parents, inside the working repo, the workspace
  or Downloads. Outside those roots it names the `change_dir` step instead of widening the file-tool fence. It
  is approval-gated like `write_file`, offered in code-repo turns, and covered by the existing `edit(...)`
  permission rules.
- `desktop` is now offered in code-repo chats and on Windows/WSL, where the PowerShell and X11/Wayland input
  backends already existed. A request about this computer's screen, mouse or keyboard pins the tool through the
  context budget. macOS keeps it off until a mouse/keyboard backend exists.
- Desktop input is look-before-act: a fresh screenshot is required, every action clears it, and a password,
  login, payment or admin prompt refuses input. Action logs are owner-only, redacted, and record the screenshot
  the action was based on; a malformed session id cannot climb out of the computer-state folder.
- Desktop QA: the local probe now has a 15-second timeout and explains an empty or malformed answer, and a
  truncated PNG is a clean `ValueError` instead of a `struct.error`.

### Copy, move, and open

- New `file_op` tool: copy or move one file/folder inside the working repo, the workspace or Downloads. An
  existing destination needs `overwrite=true` and must be a file; folder copies are bounded and refuse to
  duplicate credential stores, captures or harness-owned files. It uses an atomic file copy, refuses a
  destination inside its source, and is covered by the same `edit(...)` permission rules.
- `desktop action=open` opens an existing file/folder or launches a program by name on this machine. It runs
  under the existing desktop grant, uses argv only (never a shell), refuses secret paths and command-line app
  strings, and clears the look because the screen changes.
- `click_text` and `click_target` now re-OCR their fresh screenshot and refuse to click if a password, login,
  payment or admin prompt appeared after the look.

### Choose where the hunt workspace lives

- "Set up the hunt workspace in Hunting on drive B", or `/workspace B:\Hunting`, makes that folder the hunt
  workspace (where `targets`, `reports` and the hunt state live) from the next start of gnoc. Before, nothing in
  the chat could move it off `%USERPROFILE%\.gnoc`, and the model changed directory to `B:\` again and again
  instead. `/workspace` on its own shows the current one. The model can do the same with the new `workspace` tool.
- The launchers read that choice when `GNOC_WORKSPACE` is not set. `GNOC_WORKSPACE` still wins, and gnoc says so
  when it does. A folder that has since gone falls back to `~/.gnoc`.

### "Set up the targets folder and move the scope there" works without naming the files

- Asking gnoc to set up, move or intake the scope, without naming any files, now takes the newest program's
  HackerOne exports downloaded in the last 7 days from the working folder, Downloads or Desktop. It says which
  files it used, then intakes them and starts the hunt. The `intake` tool can also be called with no files.
- A polling call whose answer never changes is now a loop like any other. The model asked `jobs` for the job list
  55 times in one turn, every answer "no jobs yet", until Ctrl-C. `jobs` and `bot` are still free to poll while
  the answer changes; the same answer three times running is refused, and the tool is switched off for the rest
  of the turn if the model asks again.

### Hand gnoc a program's scope files and it hunts, on Windows too

- Paste or drag in HackerOne's scope exports (the `scopes_for_<handle>_at_<date>.csv` and the Burp project
  `<handle>-<date>.json`) with "intake and begin hunting", and gnoc writes `targets/<handle>/SCOPE.txt`, makes the
  program active and starts the hunt loop. Before, intake needed bash and the platform's API, so on Windows the
  model wrote a notes file into Downloads instead, and every hunt tool then refused because no program was set.
- The new `intake` tool does the same from inside a turn. It keeps HackerOne's rules: only WILDCARD rows cover
  subdomains, a path-limited asset stays path-limited, app ids, contracts and prose stay out of scope, an
  existing `SCOPE.txt` is never overwritten (the new one is written as `SCOPE.txt.new`), and hosts the programme
  excludes go into `NOSCOPE.txt`, so the gate refuses them even under a wildcard.
- A new program's hunt starts with recon and an inventory of live hosts, then models the target, then forms and
  tests hypotheses: recon on each wildcard domain (certificate logs, and subfinder when it is installed), then
  a liveness sweep of what it found, written to `recon/INVENTORY.md`.
- "hunt acme.com" and a `/goal` that names acme.com now find the program intaken as `acme`.
- On Windows a long web page with an arrow or another character outside the code page no longer fails
  `web_fetch` with a `UnicodeEncodeError`: gnoc now runs in Python's UTF-8 mode there and writes long tool
  output as UTF-8.
- An approval key typed while no approval was waiting (`a`, `aa`) is no longer sent to the model as a message.
- Packages no longer include the `.mypy_cache` and `.ruff_cache` folders that a lint run leaves in the release
  repo.

### A short follow-up in the middle of a task keeps its tools

- A reply like "ok put it on the b drive", "sure, B drive" or a bare "sure" after gnoc offered to do something read
  as small talk, so the turn had no tools: the model wrote its tool calls as text, nothing ran, and the answer
  ended "your message read as chat". A message now keeps its tools when the previous turn ran tools, wrote a call
  as text, promised an action or asked a question. "thanks", "how are you" and "without using any tools" still
  get a plain answer.

### 2026.12.11.3 is whole again

- 2026.12.11.3 was built without OSINT (`/osint`, `gnoc osint`, the OSINT report), compute nodes and the mesh,
  scope legs and several fixes from 2026-12-10, along with their tests. This release puts all of it back.
- Compute nodes fetch gnoc from the same download address as the updater, not a placeholder host.

### Windows: commands that worked no longer look like failures

- On Windows every command's answer ended in a block of PowerShell progress XML (`#< CLIXML`), and a command that
  prints nothing came back as a bare `exit 0`. The model read both as failures and ran the same command again and
  again (making one folder, eleven times). Each command now starts with progress output off and UTF-8 output on,
  an error block reads as its plain messages, and on Windows a silent success says that it worked. The Windows
  instructions now say that "the D drive" means `D:\`, that each command is a fresh PowerShell, and that `exit 0`
  means the command worked.
- `GET /api/version` on gnoc's engine now names the folder it keeps models in (`models`), so gnoc code can restart
  an engine that is downloading into a folder other than the one chosen in its Settings.

### Your own exposure: passwords, email and handles

- `/defender identity` (and `defend(action=identity)`) audits your own exposure: a password check against Pwned
  Passwords (`/defender identity password`: a hidden prompt, and only the first five characters of the password's
  SHA-1 hash leave the machine), a Have I Been Pwned email check when `HIBP_API_KEY` is set, whether one handle
  has a public profile on 12 sites, and an opt-out checklist for people-search and data-broker sites. A password
  is never accepted in a chat or a tool call, the email and handle checks ask first, and it does no people-search
  or deleted-post lookups. `/privacy web off` and local-only hold all three lookups.

### OSINT: domain lookups, reports, recon and threat intel

- **`osint`, `/osint <domain>` and `gnoc osint <domain>`** gather public facts about a domain: DNS records (over
  HTTPS), who registered it and when (RDAP), the names in certificate-transparency logs (crt.sh and Cert Spotter
  together; crt.sh falls back to current certificates and says so when its full history fails) and the web
  archive's first and last capture. Nothing is sent to the domain itself. IP addresses, `user@` and private names
  are refused before anything is asked. Every answer is fenced as outside text, and it never includes anyone's
  address, phone or email.
- **Reports.** `/osint report <domain>` (or asking for one) writes `report.md` and `report.json`, with every fact's
  source and time, secrets redacted, under `<reports>/osint/<domain>/<time>/`. `/files` and `/download` offer
  them. In hunt mode the report adds the program's newest host map, the hosts new since the previous map and the
  matching threat-intel cards. Reports go to `~/.local/share/gnoc-chat/reports` on an install, or to
  `GNOC_REPORTS_DIR`.
- **Hunt recon.** Passive subdomain discovery combines subfinder with both certificate logs, so one source failing
  no longer leaves the map empty. The re-map works in parallel under a 45-minute deadline, tries IPv6 when IPv4 is
  missing, and writes `new-hosts.txt`. The brain retries passive recon by the map's age, not a start stamp.
- **Threat intel.** Intake finds instructions hidden with invisible characters, and obeys `/privacy`: the web
  switch holds the feed fetch, and the cloud switch holds the cloud extract.
- `/privacy` says the web switch also covers osint lookups and the intel feed. The web and local-only switches
  hold osint like web search.
- The defender's "no phone alerts" answer no longer fires on errands that only say "find" and "phone" or "signal".

### Devices on the local network

- `defend(action=devices)` inventories the LAN: TVs, streaming boxes, cameras, printers, NAS, routers
  and IoT. It combines host discovery, SSDP/UPnP and mDNS advertisements, the OUI vendor, a bounded
  TCP probe and an unauthenticated banner read, then names each device, flags risky services
  (Telnet, RTSP, SMB, a TV remote-control API, UPnP IGD, an unexpected SSH) and prints a per-device
  securing checklist. `/defender devices [scan|list|show <ip>|harden [ip|type]]` is the typed form;
  the scan asks first, `list`/`show`/`harden` read the last stored inventory. `/defender network`
  now includes a passive device table (the neighbour table with vendor and guessed type) and sends
  no packet for it.

### Web search no longer loops

- The same web_search or web_fetch twice in one turn is answered from the first call instead of running again, and
  a third time switches that tool off for the rest of the turn. A local model had sent one search five times and
  one page fetch four times in a single turn.
- When every search source refuses the search or cannot be reached, or a reworded search also finds nothing,
  web_search is off for the rest of the turn and the model is told to answer and say once that the search could
  not be done. It used to keep searching, then repeat "I've hit the search rate limit" until its reply was cut.
- A page that answers 401, 403, 429, 451 or 503 says the site refused an automated reader.
- When DuckDuckGo refuses an automated search or finds nothing, the search falls back to Wikipedia's search API
  (`GNOC_SEARCH_WIKI_LANG`, default `en`; `off` turns it off). Set `GNOC_SEARXNG_URL` to your own SearXNG
  instance (JSON output on; https, or http on this computer) and it is asked first. Both follow `/privacy web`
  and local-only.

### Long tasks with /work, and a 32k local window

- The local model's context window defaults to 32k (was 16k), and one setting controls it:
  `gnoc engine context N` (or `GNOC_ENGINE_CTX`). gnoc chat asks the local engine for at least that window.
  `gnoc engine context 16k` restores the old size.
- `/work` asks for a plan before it starts. A plan step whose action is one word is completed from its reason,
  and a step too short to act on is refused with an example.
- A `/work` that stalls, has no plan, errors, is interrupted or runs out of budget holds its goal instead of
  resuming it on its own. The same holds for a hunt that hits its budget or loses its lead model.
- A bare `/work` in a chat that already has a task continues that task and its plan.
- Every later round of `/work` restates the user's task, and the task wins over the plan where they differ.
- When every plan step is done, one more round checks the work against the task before the goal closes.
- A round that runs tools but changes no file is told at once that re-reading only fills the window. Three
  rounds with no tool call at all still wait for the usual stall notice.
- Two plan updates in one reply both land. Before, the second could erase the first.
- A tool call cut off at the output limit is refused, with how to write the file in parts. Before, it could run
  with half-written arguments.
- A file whose earlier read was trimmed out of the window can be read again.
- A long `/work` chat keeps the task as its name after compaction.
- A slash command's output no longer leaves a prompt bar behind, and the session-notes summary shows a spinner
  instead of a silent pause.

### An answer that repeats one line

- When an answer is cut for repeating itself, the note saying so is shown on screen, not only saved.
- On a question for the web (a place, a business, a fact) where nothing was looked up yet, the looping answer is
  dropped and the model is asked once to make the search. A second loop ends the turn, as before.
- A reply whose stream was broken off before the engine sent its token counts is counted from its length,
  instead of showing "0 in / 0 out".

### Local-only covers the vulnerability watch

- With `/privacy local-only on` (or `/offline on`, `GNOC_OFFLINE=1`) the defender's vulnerability watch no
  longer downloads the CISA KEV and NVD feeds or sends lockfile package names to OSV. A pass still checks the
  installed packages and pending security updates against the announcements saved by the last pass, and says
  local-only is on. `/privacy` lists the watch.

### Files that are not models are refused, not downloaded

- `gnoc engine pull` (and every pull through the engine's API) refuses a LoRA adapter, a vision projector, a draft
  model or an importance matrix: by its file name before anything downloads, by a ranged read of its GGUF header
  before the download, and by the header again after it. The message names what the file is and the repo's real
  model quants. Before, a repo's `-LoRA.gguf` downloaded and then failed to load as a model.
- Those files are no longer listed as quants of a Hugging Face repo.
- An adapter or projector stored by an earlier pull is left out of `/api/tags`, so no model picker offers it, and
  asking for it says what it is and how to remove it (`gnoc engine rm`). `/api/tags?all=1` still lists it, with
  `details.kind`.

### Security checks of this computer, and fewer wasted tool calls

- Native Windows has a machine security check again: `defend` reads this computer's Windows Security, read-only.
  It covers Defender, the firewall profiles, ports listening on every interface, Remote Desktop, SMBv1, UAC, the
  Guest account, the age of the newest update and the start-up entries. Before, defend was removed on Windows, so
  "check the security of this machine" could only reach the website tools.
- A message about "this machine", "my PC" or "this computer" that does not name the site no longer gets
  site_status or site_redteam for that turn.
- A tool that always asks for approval runs one identical call per turn. A second identical call is refused
  before the user is asked again.
- A call written in the model's own `<tool_call><function=...>` syntax at the end of an answer, which the
  server's template parser missed, is now made as a real call. It still goes through approval and the argument
  checks, and it must name a tool the turn offers with arguments that tool declares. JSON written in prose is
  still sent back, never run.
- When every call written as text is to a tool a loop breaker switched off, gnoc no longer asks the model to
  make it again, and the answer says why nothing ran.

### A defend run on Windows that looped

- A command naming `$HOME` no longer fails with "bad escape \U" on Windows. The secret check put the home folder
  into a regular-expression replacement, where `C:\Users` is read as an escape.
- bg asked for a name that was never started now says nothing was started in the background in this chat,
  instead of only "no background process named ...".
- gnoc's own nudges inside a turn (the tools-off guard, the step limit, the retries) are marked as gnoc notices
  before they reach the model, so a model no longer answers one as if the user had written it. The tools-off
  guard is written in the third person.
- A reply that is cut because the model started repeating itself is no longer shown as the answer. The model is
  asked once more, with tools and thinking off, for the answer alone. If it loops again, the turn ends on a plain
  line saying so.

### Faster pictures

- Pictures draw with a speed-up LoRA by default: SDXL-Lightning (8 steps) on SDXL and LCM-LoRA (6 steps) on
  Stable Diffusion 1.5, one pass a step instead of 25 steps of two. The LoRA (394 MB for SDXL, 135 MB for SD 1.5)
  downloads with the first picture. `GNOC_IMAGE_QUALITY=full` (or `gnoc engine image --quality full`) draws the
  old way.
- On Windows with an NVIDIA card the engine runs stable-diffusion.cpp's CUDA build instead of Vulkan, and switches
  back to Vulkan by itself if the card or driver cannot run it. `GNOC_IMAGE_BUILD` picks one by hand.
- The chat model stays loaded while a picture is drawn when the card has room for both, so the next answer does not
  wait for it to load again. When the card is still short, the picture starts in low-memory mode at once instead
  of failing first.
- `gnoc engine image "a cat" --model sdxl` no longer draws "a cat sdxl".

### Big models: GPU first, then RAM, said plainly

- The engine now reports where a loaded model really is: `gnoc engine ps` and status show "9.0 GB on the GPU,
  12.7 GB in RAM (runs on the CPU)" from the buffers llama.cpp allocated. Before, a MoE model whose expert weights
  llama.cpp's fit had left in RAM showed as entirely on the GPU, because every layer counts as offloaded.
- A model too big for the free GPU memory plus the free RAM is refused before it loads, with both figures and what
  to do, instead of a load that pages the file from disk. `GNOC_ENGINE_ALLOW_OVERCOMMIT=1` tries anyway.
- The first picture's image-model download shows its percentage while it runs.
- A model larger than the GPU's free memory now gets a q8_0 KV cache (with flash attention), half the size of the
  default one, so llama.cpp's fit puts more of the model's weights on the GPU and less runs from RAM.
  `GNOC_ENGINE_KV` sets it (auto, f16, q8_0, q4_0); `GNOC_ENGINE_FIT_MARGIN` sets how much GPU memory is left free.

### Setup checks that the model runs

- `gnoc setup` now loads the lead model on this computer once before it says ready. A downloaded model the model
  server cannot run (for example a small drafter file saved under a big model's name) is reported with the server's
  own words, and setup exits 1 so you pick another with `gnoc setup --force`. `--no-check` skips the load.

### Drive fixes (600 driven turns, 2026-12-10)

Found by driving gnoc chat through 600 turns of slash commands, chat, SWE and a loopback lab hunt.

- Safety: a bare "plan (do not do) ..." / "don't run." / "don't implement." holds every acting tool for the
  turn, as "plan only" does. A model can no longer set or override who a commit is attributed to
  (`git config user.*`, `--author`, `GIT_AUTHOR_*`) unless the user's own message gives those values.
- Honesty notes: a declined call counts as "not checked"; a `<tool_call>` written as text (well-formed or
  malformed) says it did not run; an answer the engine cut at its output limit says so; test names the answer
  invents are named; a review finding its own check refuted is not sent back as work; a test defined twice in one
  file is named on the write; a test edited to pass a planted bug and a just-now edit claim with no edit are flagged.
- Done gate: the latest test run per runner decides, `pytest | tail` collection errors count as failures, and the
  gate reads paths and commands from the journal's start rows.
- Loop and context: the end-of-turn notes summary can no longer spin forever on a 306-character part (100% CPU
  after Ctrl-C); the closing call after the step limit is length-capped; context overflow repair counts
  per-message framing.
- Commands: `/help <cmd>` works on a colour terminal and finds `/todo`; `/todo done 1`, `/todo rm` and
  `/effort steps 1 2` behave; `/deep off`, `/plain` and `/compact` on a short chat say what they did; `/undo` tells
  the next turn what it reverted; `/sessions` shows local times and titles without gnoc's appended notes, slash
  commands or turn-loop nudges.
- Chat: the model is told its current `/effort`; "say ready" and other one-word replies run no tools; a "table of
  ..." is answered, not filed; a "todo app" is not unfinished work; a style checklist is not a picture question.
- Plumbing: loopback lab requests reach the receipt count; `gnoc_bg` and `gnoc_worktree` honour `GNOC_HOME`;
  `/init` recognises loose Python files; `/privacy` names the real update host; Ctrl-C at the `/model` picker no
  longer breaks the next `/model`; typing over a pre-filled suggestion replaces it.

### Scope legs (dev-IdP federation)

- New operator-owned `targets/<program>/LEG-ALLOW.tsv`: an exact host, method list, expiry and purpose
  row that only an explicit `leg=<id>` tool argument may use. The normal `program_allows` gate never
  reads it; NOSCOPE, internal-IP and third-party refusals are never overridden, and the file is
  write-denied and `_GATE_OWNED`, so a model cannot grant itself a host.
- `http_request`/`_send` stop redirects by default: an in-scope 303 is captured with its `Location`
  instead of being followed to an off-scope IdP. `browser` leg mode permits only the exact leg hosts
  and methods, blocks every other off-scope request, and refuses to forward a saved program identity.
- `HUNT_TARGET` now wins over a resumed programme in the chat context, the app's own scripts stay
  ahead of a legacy workspace's copy on `sys.path`, and prose punctuation around a leg id is cleaned
  before the exact-row lookup.
- The dev-IdP runbook is corrected to the collector login endpoints.

### Compute mesh

- New `gnoc nodes`: an explicit, timeout-bounded probe of this computer's private IPv4 subnet for gnoc engines
  and Ollama servers; a validated node registry; a one-paste, no-sudo bootstrap that installs the engine and the
  right llama.cpp build on another Linux/macOS/WSL machine; and role/fan-out routing to the enrolled hardware.
  Inference is offloaded; files, tools, approvals and scope checks stay on this computer.
- Enrolled nodes join `llm_endpoints.HOSTS`, so `model@node`, `gnoc models --on node`, `gnoc nodes offload` and
  the existing fallback behaviour work together. `fan_out`/`team` add one worker slot per answering node that
  has a chat model.
- Every active part (`discover`, `bootstrap`, `add`, `remove`, `test`, `offload`) asks for approval from the chat
  even under `/auto` or `-s-p`; `status` and `slots` stay read-only. Public addresses, oversized scans, loopback
  nodes and hand-edited records pointing at the internet are refused. Keys stay in the owner-only
  `host-keys.json`, never in `nodes.json`.

### Privacy

- `/privacy local-only` now also stops a running gateway (no replies, progress edits or approval prompts are
  sent, and an approval it cannot ask for is denied) and scheduled reports delivered to Telegram (the report file
  is still written).
- A standalone `gnoc-engine` download, which has no `gnoc_privacy.py`, now reads the same `privacy.json` before its
  daily self-update, so `/privacy updates off` and local-only stop it too. It used to treat the missing module as
  "updates on".
- `/privacy` and the first-run setup now say exactly what the update check sends: your IP address and the user
  agent `gnoc-chat-updater`, at most every 20 hours, with no identifier. They no longer call web search and picture
  lookups the only things that go online.
- The site health probe in `gnoc_site` sends its own user agent (`gnoc-chat-healthcheck/1`), so the site's
  analytics can tell it from a visitor.
- A gateway test that flaked when a random request id was all digits now pins the id.

### CPU mode

- gnoc chat now notices by itself when the model answers from the CPU (no usable graphics card, or the card is
  full) and stops treating a slow prompt read as a stall. It knows on the first turn of a chat, not only after
  the model has loaded. On the CPU the wait limit grows to fit the prompt and the computer's measured speed, the
  reasoning pass is off, the tool list is shorter and stays the same for the whole chat so later messages reuse
  what was already read, the model stays loaded for 30 minutes, and the status line says "reading the prompt"
  instead of "stalled". One line at the start of the chat says CPU mode is on. `GNOC_CPU_MODE=off` turns it off,
  `GNOC_CPU_MODE=on` forces it, `GNOC_THINK_ON_CPU=1` keeps reasoning.

### Fixed

- `/hf clone`, `/hf search` and `/hf files` were refused with "offline mode" on any computer without the `claude`
  command installed, and `/offline off` could not clear it. They now check only the real network switch, and the
  refusal names the one that is on (`/offline`, `GNOC_OFFLINE` or `/privacy local-only`).
- `/hf clone` now shows what it is doing the whole way: looking the model up, the download with percent, size,
  speed and time left, and loading it for its first answer. The download used to draw its progress where the
  chat's input bar hid it, so a clone looked like nothing was happening. On a computer with no graphics card the
  clone no longer says the model "fits GPU"; it says it will run on the CPU.
- The start-up line no longer says "offline" when the chat is online and only the cloud worker is missing; it says
  so in plain words. `/offline off` now tells you when a standing local-only setting still applies.

## 2026.12.01.1 (2026-12-01)

### Desktop window (`gnoc gui`)

- Answers stream into the window as the model writes them. The words go into a draft bubble that the turn's real
  answer replaces when the turn ends, so what stays on screen is exactly what the window showed before; a tool
  step's lead-in is dropped when the next model call starts. Approvals still interrupt mid-answer, and Stop keeps
  the partial text, marked as stopped. The agent gains one display hook for this (`ctx.stream_sink`); a fault in
  it can never fail a turn.
- Saved conversations: search across their names and what was said (tool output and gnoc's own nudges are not
  searched), rename, pin to the top, and delete. Names and pins live beside the sessions folder, so the saved
  conversation files are not changed. Delete asks in the page first, removes only that conversation's own files
  inside the sessions folder (its id is checked, links are refused), refuses a conversation another gnoc chat has
  open, and starts a new chat first when it is the open one.
- Status bar meter: tokens in and out, live while a turn runs, and how full the model's context is, from the same
  numbers `/usage` and the line under each terminal answer use. Click it for the per-model table. It shows no
  cost: gnoc keeps no price list.
- Model picker in Settings: the models installed on this computer with their size and GPU fit (`gnoc models`),
  the cloud providers with whether a key is set (the key itself is never sent to the page), and one-click "Use as
  lead" / "Use as helper", which run `/model` and `/worker`.
- Notifications when gnoc needs your OK or finishes a long answer while the window is in the background. Off
  until you tick the setting (the permission is asked from that click, never on load); a notification names at
  most the tool an approval is for, never the command, file or answer.

### Fixed

- Stop: the window showed the previous turn's answer as the answer of a stopped turn (the agent returns nothing
  after an interrupt and the window picked the last answer in the history). It now says "Stopped.", and an empty
  turn never repeats an earlier answer.
- A window in the background kept its plain title after an answer: "Answer ready" was written and then wiped by
  the next status update. It now stays until the window is looked at again.
- The window's tests no longer leave the agent pointed at the window's real conversations folder: later test files
  in the same run saved their conversations there, and they appeared in the sidebar.

New endpoints, all behind the same token, Host and Origin checks: `GET /api/sessions?q=`, `POST /api/conversation`,
`GET /api/usage`, `GET /api/models`. Tests: `scripts/test_gnoc_gui.py` (96, from 53).

## 2026.12.01 (2026-12-01)

### Fixed (2026-12-01 local-model drive)

Found by driving a hunt with a 9B local model as the lead and fixing what slipped:

- `/brief` and the start of every hunt no longer hang for about a minute on a programme with hundreds of scope
  apexes (one index pass instead of one `LIKE` per apex).
- A Burp error page ("Unknown host") is no longer recorded as a 200 from the target: the request is retried
  direct and a real DNS or connect error surfaces.
- The end-of-turn receipts now contradict an invented answer: results reported when nothing was sent, routes
  that are in no captured byte, and a status the capture does not carry.
- `js_mine` reads template-literal routes, client-call paths and the API base URL a bundle prepends.
- A tool named in the message is never trimmed from the fitted tool list; an approval you declined is not asked
  again in the same turn; `grep` returns byte windows for matches on very long lines; the hypothesis proposer's
  JSON retry runs with thinking off; reopening a hypothesis is judged on the new route its note names.
- Release builder: binary templates ship byte for byte, and files written on the public repository are not
  rewritten by the handle rules.

Regression pins: `scripts/test_gnoc_local_lead_drive_20261201.py` (15 tests).

### Native Windows (no WSL)

- `install-windows.cmd` now installs gnoc natively on Windows 10/11: it finds Python 3.10+ (or offers to install it
  with winget, per user), copies the release to `%LOCALAPPDATA%\gnoc-chat\app\<version>`, builds the private
  environment, adds the `gnoc` command and a Start menu folder (window, terminal, gnoc code). No administrator
  rights. `-Uninstall` removes it; `-Wsl` runs the previous WSL installer (now `install-windows-wsl.ps1`).
- `gnoc gui`: gnoc in a desktop window (Edge/Chrome app mode over a token-protected 127.0.0.1 server) with Chat
  and Code tabs. Code opens a project folder (native folder dialog, recent folders, or a GitHub owner/repo) and
  the agent edits and tests it there, with Changes / Review / Undo buttons; `gnoc gui --code [folder]` and the
  Start menu's "gnoc code" open it in Code mode. Allow/Deny approval buttons, Stop, New chat, and buttons that open
  the terminal chat or OpenCode. Works on Linux and macOS too.
- `gnoc-launcher.py`: the Windows launcher the updater already expected (venv, workspace junctions, update check).
- `gnoc_compat` now also stands in for `termios`/`tty` (console modes, VT input), `select` on the console and on
  pipes, and `readline`, so the terminal chat, type-ahead, Esc-to-interrupt and the pickers work in a Windows
  console. Bash-scripted features run under Git for Windows' bash, never WSL's `bash.exe`.
- `gnoc code` finds OpenCode's `.cmd` shim on Windows and says how to install it when it is missing; `/agents`
  prints its table where curses is missing.
- Windows release build (`scripts/tools/build_windows_release.ps1`, `.github/workflows/release-windows.yml`):
  `gnoc-chat-<version>-setup.exe` (Inno Setup, per user, no admin, Start menu, `gnoc` on PATH, uninstaller, opens
  gnoc at the end) and `gnoc-chat-<version>-portable.exe` (one file, unpacks itself once, installs nothing), both
  with their own Python and packages inside, launched by small native `gnoc.exe` / `gnoc-chat.exe` programs
  (`windows/`). Authenticode signing through Azure Trusted Signing or a .pfx (`scripts/tools/sign_windows.ps1`);
  signing switches on when a certificate is configured (unsigned until then), and the repository variable
  REQUIRE_SIGNED=true makes a tag build refuse to ship unsigned. A tag `v*` attaches the files to a draft GitHub release.
- First run in the window: a setup panel (free local model sized to the PC, or a cloud provider + API key checked
  with one live call), then straight into the chat. `/setup` in the window reopens it.
- Window fixes from an end-to-end QA pass: it no longer opens stuck on "starting gnoc" with Send hidden (and the
  page now follows the server's busy flag on every poll); Stop is safe at any moment and stops claude workers like
  Ctrl-C; `/help` and other long command output is shown whole (it was cut to its last 12,000 characters); New chat,
  `/resume` and `/fork` show the conversation they switch to; a cloud key that fails its check no longer replaces
  the key that worked; setup, folder and New chat clicks during a turn say why they wait instead of doing nothing;
  `--port` errors are a message, not a traceback.
- No terminal windows flashing up: the gnoc engine on Windows runs under python.exe with a hidden console (it used
  to run detached or under pythonw, so every nvidia-smi / llama-server it started opened a window of its own), the
  gnoc window starts its programs hidden too, and the engine's logon task runs without a window. Both uninstallers
  now run `windows/cleanup.ps1`, which stops the engine and the window and removes the `gnoc-engine` logon task;
  it leaves the desktop-link setups alone. An engine left running after an uninstall kept flashing a terminal.
- CI: a blocking Windows job installs the package from the zip, runs `gnoc help` and the window's server end to
  end, and keeps the zip as a build artifact; the full suite runs on Windows as advisory, like macOS.
  `scripts/tools/build_windows_zip.py` builds the package.

### Security (desktop window, 2026-12-01)

- An approval in the window shows exactly what will run. A carriage return, escape code, bidi override or
  zero-width character in a command used to be applied (`Remove-Item -Recurse $HOME<CR>Get-ChildItem` showed as
  `Get-ChildItem`); it is now shown as a visible `<CR>` / `<U+202E>` marker under a warning. A long command reached
  the window cut to 1500 characters with no marker; the window now gets up to 20,000 characters and the whole edit
  diff, and any cut question (window or messenger) says it was cut.
- The page runs only its own script (CSP nonce instead of `'unsafe-inline'`, `default-src 'none'`), and every
  response carries nosniff, no-referrer and same-origin resource/opener policies.
- The local server refuses another site's request even before the token (Origin and Sec-Fetch-Site), a negative
  or oversized Content-Length, a JSON body that is not an object, and a non-ASCII token without an exception.
- OpenCode / terminal buttons: the folder must be an existing directory (made absolute, so never an option);
  `;` is escaped for Windows Terminal and `"` / `\` for AppleScript on macOS.
- Portable .exe: `cmd.exe` is run from System32 by full path (one next to the .exe in Downloads ran instead), and
  DLLs load from System32 only. The launcher makes workspace junctions with `_winapi.CreateJunction`, not
  `cmd /c mklink`. See `docs/plans/gui-security.md`.

## 2026.11.30.1 (2026-11-30)

### Fixed (2026-11-30 idle memory)

- Closing the last chat now unloads every model the local engine reports, even when a finite
  `GNOC_KEEP_ALIVE` is set (a saved machine setting of `30m` was the reported case). Previously the
  model and its `llama-server` stayed resident for the whole window — 13.6 GB of VRAM in that case.
  `release_local_models()` now asks `/api/ps`, so a model loaded under a bare name is freed too;
  only an explicit negative/`forever` keep-alive means never unload, and another open chat still
  keeps it. Regression pins: `IdleMemory20261123` (6 tests) and the engine idle-reaper test.

### Fixed (2026-11-30 production pass)

- A failed write no longer empties the user's file when the disk is full at the moment the temporary
  file is created: only a read-only directory may take the in-place fallback, and that path restores
  the old text if it fails. `notebook_edit` now uses the same atomic write as every other file tool.
- A malformed tool call in the saved history (`function: null`, a non-dict entry, a nameless call) no
  longer kills every later request on an OpenAI-format provider; a tool result with no call becomes a
  plain user note instead of an orphan message.
- A session file with a numeric `updated` no longer takes out `/sessions` and `resume`.
- A malformed tool schema (a plugin or MCP cache entry) no longer crashes the turn before the model call.
- Two long or sanitised-alike MCP tool names no longer collapse into one silently-dropped tool.
- A short per-tool deadline in a parallel batch now frees its worker as soon as it expires, instead of
  waiting for an earlier slot to finish.

Regression pins: `scripts/test_gnoc_production_hardening_20261130.py` (21 tests). Details:
`reports/gnoc-chat-ship-audit-20261129.md` round 4.


## 2026.11.28.1 (v0.0.4)

Production hardening (2026-11-29). No feature was added or removed; one safety check became stricter (below).
Details, security impact and rollback: `docs/plans/production-hardening.md`.

### Fixed in the release build

- `registry-mine.py --program` read `targets/{prog}/SCOPE.txt` literally and crashed on `fos.path.join`: the
  release builder rewrote the workspace path inside an f-string and left the `f` behind. The builder now keeps the
  f-string intact, and the source reads `GNOC_WORKSPACE` itself.
- The CI suite now skips, with a reason, the tests that need tools a stock runner lacks (ffmpeg, Pillow and
  numpy, a second loopback address on macOS) instead of failing on them.
- The macOS test row is advisory (it runs and reports, it cannot block): the suite still assumes Linux in places
  and hung there on its first full run. Linux on Python 3.10, 3.12 and 3.13 is the gate.

### Security

- `requests` 2.32.3 → 2.33.1 and `Pygments` 2.18.0 → 2.20.0: both had published advisories (requests: a `.netrc`
  credential leak, CVE-2024-47081, and a predictable temp file, CVE-2026-25645; Pygments: a regular-expression
  denial of service, CVE-2026-4539). Still hash-pinned; `pip-audit` reports none left.
- API keys are written owner-only from the first byte. `/<provider> api` and `/cloud` used to create
  `secrets.env.tmp` / `cloud-providers.json.tmp` with the default mode (0644) and chmod it afterwards, so for a
  moment every local user could read the keys.
- Screenshots for computer use go to a private temp file created atomically (was `tempfile.mktemp`, which another
  local user can race to read what was on screen).
- `gnoc-defender-helper` (runs as root) now refuses a quarantine or isolation when it cannot read this host's own
  addresses, its default gateway or the live admin sessions. Before, a failed lookup read as "nothing to protect"
  and the firewall change went ahead, and a missing `ip`/`ss` crashed it with a traceback.
- `immunefi-scope.sh` refuses a program slug containing `/`, `..` or other path characters.

### Fixed

- Installing on Python 3.10 failed: three pinned packages (Markdown, pycparser, soupsieve) had dropped 3.10. Each
  now has a second, older pin chosen by an environment marker. On Python below 3.11.5, soupsieve stays at 2.10,
  which carries three denial-of-service advisories with no fix that supports those Pythons (see requirements.txt).
- `orch_brain.py` did not even import on Python 3.10 or 3.11 (an f-string only 3.12 accepts); gnoc supports 3.10+.
- `registry-mine.py --program` crashed on every run (`fos.path`, and a path missing its f-string prefix).
- `immunefi-scope.sh` never used the program data it fetched: the JSON was piped into a `python3 -` that reads its
  script from the same stdin, so SCOPE.txt and PROGRAM.md always fell back to the empty skeleton.
- `hq search` without the sqlite3 command-line tool now says what to install instead of a traceback, and the
  renderer has a timeout.

### Added (checks, not features)

- `gnoc doctor` names what is wrong in `cloud-providers.json` (bad JSON, a bad entry) instead of the provider
  silently vanishing, and warns if that file, which can hold keys, is readable by other users.
- CI on every push and pull request: tests on Python 3.10, 3.12 and 3.13 (Linux) and 3.12 (macOS), lint, type
  check, shellcheck, dependency audit and a secret scan (blocking; reviewed false positives are listed in `.gitleaksignore`). `ci/check.sh` runs the same steps locally.
- Dependabot proposals for the pinned packages and the CI actions.
- `SECURITY.md`, `CONTRIBUTING.md` and this changelog.

### Tests

- 18 tests that passed only on the author's machine now pass, or skip with the reason, anywhere: they needed
  Flask, yara, the sqlite3 CLI, `ip`, `ssh`, a Debian `/etc/debian_version` or a word list, or read the interpreter's
  path. Two of them ran a real `sudo sysctl -w` on any machine with passwordless sudo; they no longer can.

## 2026.11.28 (v0.0.3)

One edition, the full hunt harness, every frontier lab's API with Claude first.
