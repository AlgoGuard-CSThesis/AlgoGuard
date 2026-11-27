# Python 3.14.10 for analysts (DEF-36): checks of 2026-11-27

**Why.** A respondent could not get a Python that AlgoGuard 0.6.1 accepts. 0.6.1 needed exactly
Python 3.14.6, and python.org's 3.14.6 page now says "Python 3.14.6 has been superseded by
Python 3.14.10". The 3.14.6 installer itself is still on python.org (checked the same day), but
a computer that already has 3.14.10 is refused, and the 3.14.6 installer most likely does not
install over a newer 3.14.

**The fix.** AlgoGuard accepts Python 3.14.6 or any later 3.14 release, 64-bit, with Tcl/Tk
(the window, `find_python.cmd`, `SETUP_ALGOGUARD.cmd` and the model check apply the same rule).
`ALGOGUARD.cmd` installs Python 3.14.10 when there is no Python 3.14; when only an older 3.14 is
there, it downloads and checks the same installer and opens it so the person can upgrade. Models
and manifests keep recording 3.14.6, so the published model stays valid unchanged.

**How.** Nothing on PC A's own Python changed. Python 3.14.10 came from python.org's NuGet
package, unpacked in a scratch folder (no registry entry, no PATH change), with a separate venv
holding AlgoGuard's exact packages. `py31410_prepare.ps1` made it. In these files `%SCRATCH%`
stands for that scratch folder, outside the repository; set it in the scripts to run them again.

| Check | Result | File |
|---|---|---|
| python.org's 3.14.10 installer | SHA-256 `92480239264744fe0386a1bd8275786fefa126e3129e56a68e22b52c73329965`, the value python.org lists and `ALGOGUARD.cmd` pins; 33,498,520 bytes; Windows signature valid, Python Software Foundation | `prepare.log` |
| AlgoGuard's packages on 3.14.10 | numpy 2.5.1, scikit-learn 1.9.0, pandas 3.0.3 (the locked versions) install; `pip check` finds no broken requirement | `prepare.log` |
| 0.6.1 on Python 3.14.10 (reproduction) | Model check: "Models need Python 3.14.6; this installation runs Python 3.14.10"; window: "AlgoGuard needs Python 3.14.6; this is 3.14.10" | `reproduction.txt` |
| The fix on Python 3.14.10 | Model check accepts; window: "3.14.10 found" | `reproduction.txt` |
| Model 72 (run 13) scores | Identical on 3.14.6 and 3.14.10: `algoguard_big.csv` 5,000 rows (3,522 Attack) and the training-set view 167,082 rows (82,040 Attack); largest difference 0.0 | `scores.txt`, `score_check_py314.py` |
| Lock identifier | Unchanged by the fix (`6357311b...79bf`, the same on main), and manifests still record 3.14.6 | this file |
| `find_python.cmd`, only a 3.14 it cannot use | No `PYTHON`; `OTHER_VERSION=3.14.10` for the NuGet copy, which has no Tcl/Tk | `find_python_other.txt` |
| `ALGOGUARD.cmd` dry runs | Real download and SHA-256 check, nothing installed. No Python 3.14: file checked, per-account install (`/passive InstallAllUsers=0 Include_launcher=0 PrependPath=0`), window opens to set up. Only 3.14.3: named, file checked, python.org's installer window opens. Wrong SHA-256: file deleted, nothing installed. The installer never stays in `%TEMP%` | `dryrun.txt`, `dryrun_algoguard_cmd.ps1` |
| Offline checks | ruff clean; pyright 0 errors; node 11 pass. Python 3.14.6: 813 passed, 1 skipped (the intermittent Tcl/Tk skip). Python 3.14.10: 784 passed, 37 skipped (15 window tests need Tcl/Tk, which the NuGet copy lacks; 22 maintainer tests, which then passed with requirements-maintainer.txt installed: 122 passed, 14 Tcl/Tk skips) | `suites.txt` |
| Setup from the new zip (0.6.1+e1d2e58, 78 files) | `SETUP_ALGOGUARD.cmd` on a freshly unpacked copy: new venv with PC A's Python 3.14.6, packages installed, settings checked (193 s); again on that venv (3 s); on a venv made from Python 3.14.10, accepted and set up (181 s) | `setup_smoke.txt` |

**Not covered here:** running `ALGOGUARD.cmd` for real on a Windows account without Python (the
installer itself, as TC-17.W2 in test cycle 2). It waits for the Lead Architect or the
respondent's own computer.
