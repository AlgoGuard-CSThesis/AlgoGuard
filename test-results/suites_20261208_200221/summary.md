# Automated test run — 2026-12-08T20:02:21

- Commit: `035f545` (with uncommitted changes)
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 386.5 s | 1233 passed, 8 skipped, 150 deselected, 96 warnings in 384.50s (0:06:24) |
| ruff-lint | PASS | 0 | 0.1 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 13.7 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.2 s | # pass 33 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
