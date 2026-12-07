# Artifact collector for Windows Compromise Scanner

The `Invoke-WcsCollection.ps1` script gathers the traces the Python analyzer needs from a Windows computer and packs them into a single ZIP file. It only reads and changes nothing on the system (the only exception is the optional `-UseVss` switch, see below).

It works in Windows PowerShell 5.1, which comes preinstalled on Windows 10 and 11. Nothing else needs to be installed.

## Running it

1. Copy `Invoke-WcsCollection.ps1` to Windows (in VirtualBox, for example, via the shared folder).
2. Open PowerShell **as Administrator** (Start, type "PowerShell", right-click, "Run as administrator"). Without administrator rights the Security log, Prefetch and Amcache are missing.
3. Run:

```powershell
cd C:\path\to\script
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-WcsCollection.ps1 -OutputPath E:\
```

`-ExecutionPolicy Bypass` applies only to this one run; it doesn't change the system setting.

Collection usually takes 1 to 5 minutes. Computing SHA256 hashes and checking the signatures of executables takes the longest.

### Parameters

| Parameter | What it does |
|---|---|
| `-OutputPath <path>` | Where to save the result. Defaults to `WCS_Output` next to the script. |
| `-Days <N>` | Takes only the last N days from the event logs. Defaults to the full logs. |
| `-ExtraLogs '<log>', ...` | Additional event logs to export. |
| `-UseVss` | If Amcache.hve can't be read directly, copies it via `esentutl /vss`. |
| `-NoFileInfo` | Skips hashes and signature checks (faster). |
| `-NoZip` | Leaves only the folder, no ZIP. |

### Where to save the output

In a real investigation, save to a USB drive or a shared folder. Writing to the system disk of the examined PC can overwrite deleted files that could still be recovered. In a test virtual machine it doesn't matter.

### Amcache and the -UseVss switch

Windows keeps `Amcache.hve` open. The script first tries to read it directly. If that fails, a warning appears in `collection.log` and Amcache is missing from the package. In that case, run the script again with `-UseVss`. `esentutl` creates a temporary shadow copy of the disk (Volume Shadow Copy), copies the file from it and deletes the copy. This is a brief intervention in the system, so it stays off unless you explicitly ask for it.

## What's in the package

```
WCS_<COMPUTER>_<UTC time>/
├── manifest.json            version, collection time, status of each step, warnings, SHA256 of all files
├── collection.log           collection progress
├── system_info.json         OS, time zone, last boot, whether Sysmon is present
├── context/
│   ├── logging_config.json  whether the command line is logged in 4688, PowerShell ScriptBlock logging, Prefetch
│   ├── auditpol.csv         audit settings (CSV with GUIDs, independent of the Windows language)
│   ├── local_users.json     local accounts
│   └── local_admins.json    members of the Administrators group
├── eventlogs/
│   ├── index.json           which logs exist, record counts, whether they are enabled
│   └── *.evtx               Security, System, Application, PowerShell (both Operational and Windows PowerShell),
│                            Sysmon, TaskScheduler, WMI-Activity, Defender, RDP (TerminalServices), BITS
├── persistence/
│   ├── registry_autoruns.json   Run/RunOnce (HKLM and logged-on users), Winlogon, AppInit_DLLs,
│   │                            BootExecute, LSA packages, IFEO Debugger, SilentProcessExit
│   ├── startup_folders.json     files in Startup folders, targets of .lnk shortcuts
│   ├── scheduled_tasks.json     tasks with actions, triggers, account and last run time
│   ├── tasks_xml/               raw XML task definitions from System32\Tasks
│   ├── services.json            services including ServiceDll
│   ├── drivers.json             kernel drivers
│   └── wmi_subscriptions.json   __EventFilter, __EventConsumer, __FilterToConsumerBinding
└── execution/
    ├── prefetch/*.pf            copies of Prefetch files
    ├── prefetch_index.json      original timestamps of the .pf files (the copy has new timestamps)
    ├── amcache/Amcache.hve      + .LOG1/.LOG2, if present
    └── amcache_status.json      how Amcache was obtained
```

For services, drivers, tasks, Run keys and Startup files, every executed file gets its `SHA256`, digital signature status (`SignatureStatus`, `Signer`), vendor and timestamps attached. That way the analyzer can immediately flag an unsigned program in `AppData` launched by a scheduled task.

All times are in UTC in ISO 8601 format. JSON is UTF-8 without BOM.

## For the Python analyzer

- EVTX: the `evtx` library (fast, written in Rust) or `python-evtx`.
- Amcache: `regipy` has a ready-made `amcache` plugin.
- Prefetch: on Windows 10 and 11 the `.pf` files are compressed (MAM). On Linux they can be read with `libscca` (`pyscca`), or decompressed with `windowsprefetch`.
- Read `manifest.json` and `eventlogs/index.json` first. If a log is missing or disabled, missing events don't mean nothing happened.

## Known limitations

- Users' Run keys are read only from profiles that are currently loaded (logged-on users). Loading other users' `NTUSER.DAT` would mean writing to the registry.
- WMI subscriptions are read only from the `root/subscription` namespace, where they almost always are.
- RAM, ShimCache, SRUM, browser history and the MFT are not collected. They can be added in a later version.
- Tested on Windows 11 Enterprise Evaluation 26H2 (build 26300) with Sysmon 15.22, run as Administrator: all 11 steps finish without errors in about 20 to 45 seconds, package about 24 MB. Not yet tested without administrator rights, on Windows 10, or on a non-English Windows.
- For scheduled tasks, `%LOCALAPPDATA%`, `%APPDATA%` and `%USERPROFILE%` resolve to the profile of the task's account (`UserProfile` field). Tasks that run as a group (no `UserId`) are resolved against the collector's own environment.
- COM handler task actions (`MSFT_TaskComHandlerAction`) are recorded with their `ClassId`, but the CLSID is not resolved to a DLL yet.
