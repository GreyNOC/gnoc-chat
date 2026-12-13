# A build request read as a question (2026-12-12)

- `gnoc_core/intent.is_question`: a last paragraph opening "Do not ...", "Don't ...", "Does not ..." and not
  ending in "?" is an instruction. "Do not stop until all 8 parts are done and the tests pass." closed an 8-part
  "Build a small Python package" request in a gnoc code long-horizon drive, and every write and command of the job
  was refused as an answer to a question for 22 minutes and three messages.
- `gnoc_core/dispatch._only_asked`: a sentence opening "build/create/scaffold/generate/set up/make" + an object
  ("a", "the", "new", ...) is a change request, wherever the question test lands. Mid-sentence uses ("how do I
  build a wheel?", "why does make the target fail?") stay questions.
- Tests in `test_gnoc_drive_20261120.py`, with the questions that must still change nothing.
- Security impact: none weakened. The question rail only keeps a turn from editing what it was not asked to;
  every edit still goes through the person's approval mode.
  Rollback: revert the two hunks.
