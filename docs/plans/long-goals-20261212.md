# Long goals run to completion

2026-12-12. In gnoc code on a local model, a user set a goal and typed "continue with the goal". The model set the
same goal again, then gave the same answer six times while the goal ran: "I'm researching the most complex math
problem in the world. What's your take on it?" There was no tool call, no milestone and no progress.

## Plan

- A short continue/keep going/resume line, while this chat owns a live goal, runs the goal loop at once
  (`continue_goal`, used by the terminal and by gnoc code). It does not go to the model as a message. A paused
  goal is resumed only when the line says "goal".
- In the goal loop: an answer that repeats the previous one is named, and the third repeat hands back. A
  tool-less answer that ends on a question to the user is told to decide and act, and the second one in a row
  hands back as waiting on the user. Three turns with no tool call and no movement hand back; the limit was six.
- Tool calls with nothing recorded on the goal: a nudge every 8 turns to write notes and close milestones, and a
  hand-back at 16. Before, a non-WORK goal had no limit unless GNOC_GOAL_TURNS was set.
- A goal with no milestones is asked, once per run, to break itself into 3 to 7 open milestones before its
  first step. Setting the same goal again says "not set again" and tells the model to take the next step.
- Tests in `test_gnoc_longhorizon.py`; gnoc code shows the milestones in its Plan tab.

Security impact: none. No gate, approval or tool permission changes; the loop only stops sooner. Rollback: revert
the commit.
