# Evaluation on EVTX-ATTACK-SAMPLES

Detected = at least one finding of severity medium or higher. Tactic match = at least one such finding has a MITRE technique from the tactic the dataset filed the sample under.

| Tactic | Files | Built-in rules | Sigma | Combined | Tactic match | Verdict COMPROMISED |
|---|---|---|---|---|---|---|
| AutomatedTestingTools | 8 | 100 % | 88 % | 100 % | 0 % | 88 % |
| Command and Control | 6 | 83 % | 67 % | 100 % | 67 % | 50 % |
| Credential Access | 39 | 82 % | 74 % | 90 % | 56 % | 67 % |
| Defense Evasion | 36 | 81 % | 69 % | 92 % | 67 % | 47 % |
| Discovery | 11 | 55 % | 36 % | 64 % | 27 % | 36 % |
| Execution | 34 | 82 % | 79 % | 94 % | 56 % | 53 % |
| Lateral Movement | 47 | 74 % | 62 % | 83 % | 40 % | 36 % |
| Other | 9 | 78 % | 11 % | 78 % | 0 % | 11 % |
| Persistence | 22 | 91 % | 77 % | 91 % | 77 % | 55 % |
| Privilege Escalation | 66 | 86 % | 88 % | 95 % | 74 % | 77 % |
| **Total** | **278** | **82 %** | **72 %** | **90 %** | **56 %** | **56 %** |

## Most frequent rules (number of files)

- 33x Known offensive tool: UAC bypass (WCS-046)
- 31x Process memory accessed from unbacked code (WCS-052)
- 27x Suspicious parent/child process pair (WCS-041)
- 24x Security Eventlog Cleared (SIGMA:d99b79d2-0a6f-4f46-ad8b-260b6e17f982)
- 24x Security log cleared (WCS-020)
- 22x Registry persistence key modified (WCS-062)
- 19x HackTool - UACMe Akagi Execution (SIGMA:d38d2fa4-98e6-4a24-aff1-410b0c9ad177)
- 16x UAC bypass through an auto-elevated program (WCS-048)
- 13x LSASS memory access (credential theft) (WCS-060)
- 11x Renamed system program (masquerading) (WCS-050)
- 11x Network connection from a system utility (WCS-066)
- 11x LOLBin abuse: rundll32.exe (WCS-044)
- 11x Whoami.EXE Execution From Privileged Process (SIGMA:79ce34ca-af29-4d0e-b832-fc1b377020db)
- 10x Remote thread created in another process (code injection) (WCS-061)
- 9x Potentially Suspicious Rundll32 Activity (SIGMA:e593cf51-88db-4ee1-b920-37e89012a3c9)
- 8x Unusual Parent Process For Cmd.EXE (SIGMA:4b991083-3d0e-44ce-8fc4-b254025d8d4b)
- 8x Abused Debug Privilege by Arbitrary Parent Processes (SIGMA:d522eca2-2973-4391-a3e0-ef0374321dae)
- 7x Uncommon Svchost Parent Process (SIGMA:01d2e2a1-5f09-44f7-9fc1-24faa7479b6d)
- 7x Remote access to admin interfaces over SMB (WCS-090)
- 6x CurrentVersion Autorun Keys Modification (SIGMA:20f0ee37-5942-4e45-b7d5-c5b5db9df5cd)
- 6x Suspicious command: Scheduled task created from the command line (WCS-047)
- 6x Known offensive tool: tunnelling / reverse shell (WCS-046)
- 6x Potential Credential Dumping Activity Via LSASS (SIGMA:5ef9853e-4d0e-4a70-846f-a9ca37d876da)
- 6x Script Interpreter Execution From Suspicious Folder (SIGMA:1228c958-e64e-4e71-92ad-7d429f4138ba)
- 5x Suspicious File Characteristics Due to Missing Fields (SIGMA:9637e8a5-7131-4f7f-bdc7-2b05d8670c43)

## Missed files (28)

- Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx (4 events)
- Credential Access/Sysmon13_MachineAccount_Password_Hash_Changed_via_LsarSetSecret.evtx (4 events)
- Credential Access/Sysmon_13_Local_Admin_Password_Changed.evtx (1 events)
- Credential Access/sysmon_13_keylogger_directx.evtx (6 events)
- Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx (6 events)
- Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx (11 events)
- Defense Evasion/Win_4985_T1186_Process_Doppelganging.evtx (2 events)
- Discovery/Discovery_Remote_System_NamedPipes_Sysmon_18.evtx (20 events)
- Discovery/discovery_enum_shares_target_sysmon_3_18.evtx (4 events)
- Discovery/discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.evtx (1 events)
- Discovery/discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx (9 events)
- Execution/Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.evtx (4 events)
- Execution/evasion_execution_imageload_wuauclt_lolbas.evtx (3 events)
- Lateral Movement/DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.evtx (21 events)
- Lateral Movement/LM_WMI_4624_4688_TargetHost.evtx (8 events)
- Lateral Movement/LM_dcom_shwnd_shbrwnd_mmc20_failed_traces_system_10016.evtx (4 events)
- Lateral Movement/LM_sysmon_3_DCOM_ShellBrowserWindow_ShellWindows.evtx (3 events)
- Lateral Movement/LM_sysmon_remote_task_src_powershell.evtx (3 events)
- Lateral Movement/dfir_rdpsharp_target_RdpCoreTs_168_68_131.evtx (40 events)
- Lateral Movement/sharprdp_sysmon_7_mstscax.dll.evtx (4 events)
- Lateral Movement/smb_bi_auth_conn_spoolsample.evtx (2 events)
- Other/rdpcorets_148_mst120_bluekeep_rpdscan_full.evtx (733 events)
- Persistence/persist_bitsadmin_Microsoft-Windows-Bits-Client-Operational.evtx (6 events)
- Persistence/persistence_pendingGPO_sysmon_13.evtx (4 events)
- Privilege Escalation/UACME_59_Sysmon.evtx (7 events)
- Privilege Escalation/privesc_registry_symlink_CVE-2020-1377.evtx (30 events)
- Privilege Escalation/privesc_spoolfool_mahdihtm_sysmon_1_11_7_13.evtx (4 events)
- UACME_59_Sysmon.evtx (7 events)
