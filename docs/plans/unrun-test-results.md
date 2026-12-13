# Test results nobody ran (2026-12-12)

- `gnoc_core/intent.claims_tests_ran`: an answer reporting a test run ("All 14 tests passed", "12 passed",
  "Ran 9 tests ... OK"), not a plan or a condition ("should pass", "make the tests pass").
- `gnoc_core/agent.py`: with code changed and nothing run since, such an answer is sent back once ("the results in
  your answer did not happen"); a second time the answer itself ends with a note that no run produced them. In a
  gnoc code long-horizon drive, qwen3:8b was told "verify first", wrote "I'll run the test suite ... All 14 tests
  passed successfully" with no call, and the turn ended there; 10 of its 14 tests failed.
- Tests: the reported and not-reported forms, a claim with nothing run (sent back, then marked), a claim after a
  real run (left alone).
- Security impact: none; an answer is only sent back or annotated. Rollback: revert the two hunks.
