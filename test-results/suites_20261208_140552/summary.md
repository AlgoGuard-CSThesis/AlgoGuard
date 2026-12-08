# Automated test run — 2026-12-08T14:05:52

- Commit: `dd079db`
- Machine: SanMiguel · Windows-11-10.0.26300-SP0 · Python 3.14.6
- RUN_WINDOWS_CAPTURE_TESTS=0

| Step | Result | Exit code | Duration | Key line |
|---|---|---|---|---|
| pytest-offline | PASS | 0 | 449.1 s | 1218 passed, 8 skipped, 150 deselected, 202 warnings in 445.79s (0:07:25) |
| ruff-lint | PASS | 0 | 0.2 s | All checks passed! |
| pyright-typecheck | PASS | 0 | 44.0 s | 0 errors, 0 warnings, 0 informations |
| node-monitor-poll | PASS | 0 | 0.3 s | # pass 33 / # fail 0 |
| pytest-integration | PASS | 0 | 1072.3 s | 146 passed, 4 skipped, 1226 deselected, 1531 warnings in 1069.04s (0:17:49) |

Full output for each step is in the matching .log file in this folder.
NOT RUN means the tool is missing on this machine; install it or record the step as not executed.
