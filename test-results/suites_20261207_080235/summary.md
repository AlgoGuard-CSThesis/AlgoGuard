# Automated test run — 2026-12-07T08:02:35

- Commit: `548bb2e`
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | FAIL | 1 | 1263.3 s | 1 failed, 1099 passed, 143 deselected, 102 warnings in 1257.01s (0:20:57) |
| ruff-lint | PASS | 0 | 0.6 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 56.9 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.3 s | # pass 20 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
