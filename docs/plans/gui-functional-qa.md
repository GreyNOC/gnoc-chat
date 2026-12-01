# GUI functional QA (window: Chat, Code, approvals, setup)

- Clear the busy state the first agent load leaves behind (every launch stuck on "starting gnoc"), and make the page
  follow the server's own busy flag on every poll so a lost status event can never freeze it again.
- Make Stop safe at any moment (an interrupt that lands after the turn's try block no longer kills the worker
  thread silently) and stop the claude workers the way Ctrl-C does in the terminal.
- Keep a command's whole output (/help was cut to its last 12,000 characters), and show the conversation that
  /new, /resume and /fork switch to instead of leaving the old one on screen.
- Setup: a failed cloud key no longer replaces the working key that was there; a refused setup or folder action says
  why instead of doing nothing; the setup check no longer swaps stdout under a running turn.
- Tests for each, with the negative cases; no change to approval gating, typed-only commands or the token/Host checks.
