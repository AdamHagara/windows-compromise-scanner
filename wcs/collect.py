"""Exports the event logs of the local Windows machine with wevtutil (read-only, needs administrator rights).

Same log list as the PowerShell collector (collector/Invoke-WcsCollection.ps1). Logs are exported in
parallel; wevtutil writes a consistent copy even while the Event Log service keeps writing.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LOGS = [
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
]

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_windows() -> bool:
    return sys.platform == "win32"


def is_admin() -> bool:
    if not is_windows():
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(args) -> subprocess.CompletedProcess:
    return subprocess.run(["wevtutil.exe", *args], capture_output=True, text=True, errors="replace",
                          creationflags=_NO_WINDOW)


def existing_logs() -> set[str]:
    r = _run(["el"])
    return {line.strip().lower() for line in r.stdout.splitlines() if line.strip()}


def file_name(log: str) -> str:
    return re.sub(r'[\\/:*?"<>| ]', "_", log) + ".evtx"


def export(dest: Path, days: int = 0, logs=None, progress=None) -> list[dict]:
    """Export the logs into dest. Returns one status entry per log (LogName, File, Status, Error)."""
    dest.mkdir(parents=True, exist_ok=True)
    logs = list(dict.fromkeys(logs or LOGS))
    present = existing_logs()

    def one(name):
        entry = {"LogName": name, "File": None, "Status": None}
        if name.lower() not in present:
            entry["Status"] = "not_present"
            return entry
        out = dest / file_name(name)
        args = ["epl", name, str(out), "/ow:true"]
        if days > 0:
            args.append(f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {int(days) * 86400000}]]]")
        r = _run(args)
        if r.returncode == 0 and out.exists():
            entry.update(File=str(out), Status="exported")
        else:
            entry.update(Status="error", Error=(r.stderr or r.stdout).strip())
        return entry

    results = []
    with ThreadPoolExecutor(max_workers=min(8, len(logs))) as pool:
        for entry in pool.map(one, logs):
            results.append(entry)
            if progress:
                progress(entry)
    return results
