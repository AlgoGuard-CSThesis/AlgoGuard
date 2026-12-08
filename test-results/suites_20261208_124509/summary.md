# Automated test run — 2026-12-08T12:45:12

- Commit: `95513d8` (with uncommitted changes)
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 938.8 s | 1161 passed, 150 deselected, 200 warnings in 934.90s (0:15:34) |
| ruff-lint | PASS | 0 | 0.4 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 49.3 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.2 s | # pass 23 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
