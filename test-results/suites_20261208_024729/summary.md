# Automated test run — 2026-12-08T02:47:29

- Commit: `2a0537e` (with uncommitted changes)
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 480.3 s | 1153 passed, 8 skipped, 150 deselected in 476.88s (0:07:56) |
| ruff-lint | PASS | 0 | 0.2 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 18.3 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.3 s | # pass 23 / # fail 0 |
| pytest-integration | PASS | 0 | 899.2 s | 146 passed, 4 skipped, 1161 deselected, 2077 warnings in 896.47s (0:14:56) |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
