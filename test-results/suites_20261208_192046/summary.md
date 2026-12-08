# Automated test run — 2026-12-08T19:20:46

- Commit: `19e38c6`
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 1042.6 s | 1233 passed, 8 skipped, 150 deselected, 104 warnings in 1039.05s (0:17:19) |
| ruff-lint | PASS | 0 | 0.3 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 55.7 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.3 s | # pass 33 / # fail 0 |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
