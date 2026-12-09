# Compute nodes: find local machines and use their GPUs and CPUs

`gnoc nodes` turns the computers on your private LAN into model servers this computer can use. It discovers
them, gives you a one-paste install for a machine that does not have gnoc's engine yet, enrolls the result, and
then uses that hardware for roles and for fan-out worker slots.

This is **inference offload only**. The model runs on the other machine; your files, tools, scope checks and
approval prompts stay on this computer. There is no remote shell in this mode. For mouse/keyboard/screen
control, use `gnoc link` (Linux) instead.

## Quick start

```bash
gnoc nodes                       # what this computer and every enrolled node has, and who answers
gnoc nodes discover              # explicit, bounded probe of this computer's private LAN
gnoc nodes bootstrap             # print the one-paste install for a machine without the engine
gnoc nodes add --line 'GNOC-NODE lab 192.168.1.20:11434 <key>'
gnoc nodes status
```

The bootstrap block is run **on the other machine** by its user. It:

1. checks for Python 3.10+ (a device without it refuses cleanly and cannot be a compute node);
2. downloads the engine package named by the release manifest and checks its SHA-256;
3. installs `gnoc-engine` in that user's home (**no sudo**);
4. runs `gnoc-engine install`, which picks the CUDA build on an NVIDIA card and Vulkan otherwise;
5. runs `gnoc-engine share on`, which makes a key, starts at boot and prints the pairing line;
6. prints one `GNOC-NODE <name> <address:port> <key>` line to copy back.

Then enroll it here with `gnoc nodes add --line '<that line>'`.

If the machine is already running `gnoc-engine share on`, use its line directly; `discover` will list it.
An Ollama listening on the network can be enrolled the same way, with no key.

## Use the hardware

```bash
# a model on that machine, then use it for a role
gnoc models pull Qwen/Qwen3-8B-GGUF:Q4_K_M --on lab
gnoc nodes offload worker lab                 # picks a chat model already on lab
gnoc nodes offload lead lab qwen3:8b          # or names one

# see the fan-out slots
gnoc nodes slots
```

Enrolled nodes join `llm_endpoints.HOSTS`, so the existing forms work unchanged:

- `model@lab` in a role, `/model`, `gnoc models use ...`;
- `gnoc models --on lab ...`;
- `gnoc models machines` lists local + every node;
- `delegate`, `fan_out` and `team` add one worker slot per answering node that has a chat model. The child's
  **model calls** run on the node; its tools still run here, under the same approvals.

The role falls back to this computer when the node is off, exactly like `@desktop` does.

## What discovery does

- It looks only at the default route's private IPv4 subnet, or a private `--cidr` you name, at most 1024
  addresses.
- It opens TCP connections to model-server ports 11434, 11439 and 11435, plus 22 only to inventory a machine.
  Every connect has a timeout. It sends no credentials unless you already paired that exact address.
- It never logs in over SSH, never changes anything, and never runs at startup. It is a command you type.
- A machine that answers only SSH is shown as `ssh`; run the bootstrap there. A device that cannot run Python
  (a coffee maker, a fridge) can appear on the network but cannot be enrolled as a node.

## Safety and limits

- Node names are lowercase letters/digits/dashes and cannot be `local`, `desktop`, `phone` or `split`.
- Addresses must be private IPv4 (RFC 1918, link-local is refused, 100.64/10 is allowed for Tailscale/CGNAT).
  A hand-edited `nodes.json` pointing at the internet is ignored.
- Share keys live in the owner-only `.claude/state/orch/host-keys.json`; `nodes.json` never stores them.
- Text a node returns (hostname, GPU name, model name) is stripped of control/bidi characters and cut before it
  is printed.
- From the chat, `gnoc nodes discover|bootstrap|add|remove|test|offload` asks for approval every time, `/auto`
  and `-s-p` included. `status` and `slots` are read-only.
- Supported bootstrap targets: Linux, macOS and WSL. Native Windows users install the `gnoc-engine` Windows zip
  and run `gnoc-engine install` then `gnoc-engine share on` themselves.
- A machine whose GPU driver is missing still hosts a CPU model, slowly; the engine reports the missing
  llama.cpp build or software Vulkan in `gnoc nodes`.
- Give the node a fixed address in the router, or re-run `gnoc nodes test` after its address changes.

## Rollback

```bash
gnoc nodes remove lab           # forget the node here (and its key)
# on that machine:
gnoc-engine share off           # stop serving the LAN and remove the boot entry
```

Nothing on this computer outside `.claude/state/orch/nodes.json` and `host-keys.json` is changed by enrollment.
