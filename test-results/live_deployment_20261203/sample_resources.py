"""Live deployment test: record AlgoGuard's CPU and memory use every 30 s.

Usage: python sample_resources.py <output.csv> <minutes>
Measures only; changes nothing. Picks up AlgoGuard's Python processes by
their command line (any path containing "AlgoGuard", except VS Code's
helpers), so it also catches the app if it is started after this script.
Also writes <output>_processes.csv with each process on its own line.
The idle run (idle_resources*.csv) used the first version, which counted
VS Code's formatter too (about 33 MB, the whole "before Start" figure).
"""
import csv
import datetime as dt
import sys
import time

import psutil

INTERVAL_S = 30


def algoguard_processes():
    found = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = (proc.info["name"] or "").lower()
            cmd = " ".join(proc.info["cmdline"] or [])
            # VS Code's helpers also run on AlgoGuard's venv; they are not the app.
            if ("python" in name and "algoguard" in cmd.lower()
                    and "sample_resources" not in cmd and ".vscode" not in cmd.lower()):
                found.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def describe(proc):
    """Parent and a short command line, so the main app can be told apart later."""
    try:
        cmd = " ".join(proc.cmdline())
        return proc.ppid(), cmd[-120:]
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "", ""


def main():
    out_path, minutes = sys.argv[1], float(sys.argv[2])
    per_process_path = out_path.removesuffix(".csv") + "_processes.csv"
    end = time.monotonic() + minutes * 60
    tracked = {}
    psutil.cpu_percent(None)
    with open(out_path, "w", newline="", encoding="utf-8") as fh, \
            open(per_process_path, "w", newline="", encoding="utf-8") as ph:
        per_process = csv.writer(ph)
        per_process.writerow(["utc_time", "pid", "parent_pid", "cpu_percent", "memory_mb",
                              "command_line_end"])
        writer = csv.writer(fh)
        writer.writerow(["utc_time", "algoguard_pids", "algoguard_cpu_percent",
                         "algoguard_memory_mb", "system_cpu_percent", "system_memory_percent"])
        while time.monotonic() < end:
            for proc in algoguard_processes():
                if proc.pid not in tracked:
                    tracked[proc.pid] = proc
                    proc.cpu_percent(None)
            time.sleep(INTERVAL_S)
            now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            cpu = mem = 0.0
            for pid, proc in list(tracked.items()):
                try:
                    one_cpu = proc.cpu_percent(None)
                    one_mem = proc.memory_info().rss / (1024 * 1024)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    tracked.pop(pid)
                    continue
                cpu += one_cpu
                mem += one_mem
                parent, cmd = describe(proc)
                per_process.writerow([now, pid, parent, round(one_cpu / psutil.cpu_count(), 2),
                                      round(one_mem, 1), cmd])
            ph.flush()
            writer.writerow([
                now,
                " ".join(str(p) for p in tracked),
                round(cpu / psutil.cpu_count(), 2),
                round(mem, 1),
                psutil.cpu_percent(None),
                psutil.virtual_memory().percent,
            ])
            fh.flush()


if __name__ == "__main__":
    main()
