# Automated test run — 2026-12-08T02:32:31

- Commit: `8eadda5` (with uncommitted changes)
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | FAIL | 1 | 612.7 s | 1 failed, 1151 passed, 9 skipped, 150 deselected in 608.66s (0:10:08) |
| ruff-lint | FAIL | 1 | 2.4 s | Found 1 error. |
| pyright-typecheck | FAIL | 1 | 21.9 s | 3 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.2 s | # pass 23 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
