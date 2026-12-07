# Automated test run — 2026-12-07T11:31:28

- Commit: `aa1961a` (with uncommitted changes)
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 916.3 s | 1100 passed, 143 deselected, 200 warnings in 911.32s (0:15:11) |
| ruff-lint | PASS | 0 | 0.4 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 47.4 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.2 s | # pass 20 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
