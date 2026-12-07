# Windows Compromise Scanner report

**Verdict: COMPROMISED**  
13 critical, 42 high and 23 medium rules matched. Treat the host as compromised until each finding is explained.

| | |
|---|---|
| EVTX files | 39 |
| Events | 29,853 |
| Computers | 2016dc.hqcorp.local, DC1.insecurebank.local, MSEDGEWIN10, LAPTOP-JU4M3I0E, IEWIN7, 01566s-win16-ir.threebeesco.com, PC04.example.corp, alice.insecurebank.local, DESKTOP-PIU87N6 |
| Time range | 2017-06-09T19:21:26 to 2022-02-16T10:37:25 (UTC) |
| Sigma rules | 2251 |
| Findings | critical: 41, high: 97, medium: 73, low: 5, info: 0 |

## MITRE ATT&CK (medium and higher findings)

| Tactic | Techniques (number of findings) |
|---|---|
| Resource Development | T1588.002 Obtain Capabilities: Tool (1) |
| Initial Access | T1190 Exploit Public-Facing Application (1) |
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell (7)<br>T1047 Windows Management Instrumentation (3)<br>T1569.002 System Services: Service Execution (2)<br>T1574.001 Hijack Execution Flow: DLL (2)<br>T1204.002 User Execution: Malicious File (1) |
| Persistence | T1505.003 Server Software Component: Web Shell (4)<br>T1098 Account Manipulation (2)<br>T1112 Modify Registry (2)<br>T1136.002 Create Account: Domain Account (1) |
| Privilege Escalation | T1484.001 Domain or Tenant Policy Modification: Group Policy Modification (22)<br>T1055 Process Injection (16)<br>T1098 Account Manipulation (2)<br>T1134 Access Token Manipulation (1) |
| Stealth | T1055 Process Injection (16)<br>T1027 Obfuscated Files or Information (2)<br>T1574.001 Hijack Execution Flow: DLL (2)<br>T1036 Masquerading (1)<br>T1218.010 System Binary Proxy Execution: Regsvr32 (1)<br>T1070.003 Indicator Removal: Clear Command History (1)<br>T1134 Access Token Manipulation (1)<br>T1218.011 System Binary Proxy Execution: Rundll32 (1)<br>T1036.005 Masquerading: Match Legitimate Resource Name or Location (1) |
| Defense Impairment | T1484.001 Domain or Tenant Policy Modification: Group Policy Modification (22)<br>T1685.005 Disable or Modify Tools: Clear Windows Event Logs (14)<br>T1685.001 Disable or Modify Tools: Disable or Modify Windows Event Log (8)<br>T1685 Disable or Modify Tools (4)<br>T1112 Modify Registry (2) |
| Credential Access | T1003.001 OS Credential Dumping: LSASS Memory (72)<br>T1003 OS Credential Dumping (23)<br>T1003.006 OS Credential Dumping: DCSync (6)<br>T1003.003 OS Credential Dumping: NTDS (4)<br>T1555.005 Credentials from Password Stores: Password Managers (3)<br>T1558 Steal or Forge Kerberos Tickets (1)<br>T1110.003 Brute Force: Password Spraying (1)<br>T1187 Forced Authentication (1) |
| Discovery | T1018 Remote System Discovery (2)<br>T1033 System Owner/User Discovery (2)<br>T1087 Account Discovery (2) |
| Lateral Movement | T1021.002 Remote Services: SMB/Windows Admin Shares (8)<br>T1550.002 Use Alternate Authentication Material: Pass the Hash (3)<br>T1210 Exploitation of Remote Services (2) |
| Command and Control | T1132.001 Data Encoding: Standard Encoding (1) |

## Findings (76 rules, 216 hits)

### [CRITICAL] LSASS memory access (credential theft)
*WCS-060 · built-in rule · 20x · 2019-03-17T19:09:41 to 2021-12-07T17:33:01*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Sysmon 10, lsass.exe memory read. CallTrace contains dbghelp/dbgcore (MiniDump) or unbacked code.

- 2019-03-17T19:09:41 PC04.example.corp (record 4434): `SourceImage`: C:\Users\IEUser\Desktop\procdump.exe; `TargetImage`: C:\Windows\system32\lsass.exe; `GrantedAccess`: 0x1fffff; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\SYSTEM32\ntdll.dll+1d4da|C:\Windows\system32\kernel32.dll+3cc47|C:\Windows\system32\kernel32.dll+3ff99|C:\Windows\system32\dbghelp.dll+4c791|C:\Windows\system32\dbghelp.dll+4dcab|C:\Windows\system32\dbgh ...
- 2019-03-17T19:37:11 PC04.example.corp (record 4807): `SourceImage`: C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe; `TargetImage`: C:\Windows\system32\lsass.exe; `GrantedAccess`: 0x1010; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5c5a9|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5c86c|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\m ...
- 2019-04-18T16:58:14 IEWIN7 (record 22): `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `TargetImage`: C:\Windows\system32\lsass.exe; `GrantedAccess`: 0x1010; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185

### [CRITICAL] Suspicious parent/child process pair
*WCS-041 · built-in rule · 5x · 2019-05-27T01:28:42 to 2021-12-07T17:33:01*

MITRE: T1047 Windows Management Instrumentation; T1055 Process Injection; T1505.003 Server Software Component: Web Shell

w3wp.exe (web or database server) started powershell.exe. Web shell.

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `ParentCommandLine`: c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v2.0" -l "webengine4.dll" -a \\.\pipe\iisipm7486e07c-453c-4f8e-85c6-8c8e3be98cd5 -h "C:\inetpub\temp\apppools\DefaultAppPool\DefaultAppPool.config" -w "" -m 0 -t 20; `User`: IIS APPPOOL\DefaultAppPool; `IntegrityLevel`: High
- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `ParentCommandLine`: C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding; `User`: MSEDGEWIN10\IEUser; `IntegrityLevel`: High
- 2020-09-28T12:47:36 DESKTOP-PIU87N6 (record 5228): `Image`: C:\Windows\System32\lsass.exe; `CommandLine`: C:\WINDOWS\system32\lsass.exe; `ParentImage`: C:\Windows\System32\lsass.exe; `ParentCommandLine`: C:\WINDOWS\system32\lsass.exe; `User`: NT AUTHORITY\SYSTEM; `IntegrityLevel`: System

### [CRITICAL] DCSync: password replication from a domain controller
*WCS-010 · built-in rule · 3x · 2019-05-08T02:10:43 to 2019-05-08T02:10:43*

MITRE: T1003.006 OS Credential Dumping: DCSync

4662, replication rights (DS-Replication-Get-Changes) used by an account that is not a domain controller. DCSync (mimikatz lsadump::dcsync) reads all domain password hashes.

- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202791): `SubjectUserName`: Administrator; `SubjectDomainName`: insecurebank; `Properties`: %%7688  ⏎ 		{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}  ⏎ 	{19195a5b-6da0-11d0-afd3-00c04fd930c9}  ⏎ ; `AccessMask`: 0x100
- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202792): `SubjectUserName`: Administrator; `SubjectDomainName`: insecurebank; `Properties`: %%7688  ⏎ 		{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}  ⏎ 	{19195a5b-6da0-11d0-afd3-00c04fd930c9}  ⏎ ; `AccessMask`: 0x100
- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202793): `SubjectUserName`: Administrator; `SubjectDomainName`: insecurebank; `Properties`: %%7688  ⏎ 		{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}  ⏎ 	{19195a5b-6da0-11d0-afd3-00c04fd930c9}  ⏎ ; `AccessMask`: 0x100

### [CRITICAL] HackTool - Dumpert Process Dumper Default File
*SIGMA:93d94efc-d7ad-4161-ad7d-1638c4f908d8 · Sigma · 3x · 2019-06-21T07:35:37 to 2019-06-21T07:35:50*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects the creation of the default dump file used by Outflank Dumpert tool. A process dumper, which dumps the lsass process memory

- 2019-06-21T07:35:37 alice.insecurebank.local (record 238375): `Image`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `TargetFilename`: C:\Windows\Temp\dumpert.dmp
- 2019-06-21T07:35:50 alice.insecurebank.local (record 238380): `Image`: C:\Windows\system32\rundll32.exe; `TargetFilename`: C:\Windows\Temp\dumpert.dmp
- 2019-06-21T07:35:50 alice.insecurebank.local (record 238383): `Image`: C:\Windows\system32\rundll32.exe; `TargetFilename`: C:\Windows\Temp\dumpert.dmp

### [CRITICAL] Known offensive tool: credential dumping tool
*WCS-046 · built-in rule · 2x · 2019-06-21T07:35:37 to 2019-06-21T07:35:50*

MITRE: T1003 OS Credential Dumping

Matched 'dumpert' (credential dumping tool).

- 2019-06-21T07:35:37 alice.insecurebank.local (record 238373): `Image`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `CommandLine`: Outflank-Dumpert.exe; `ParentImage`: C:\Windows\System32\cmd.exe; `ParentCommandLine`: "C:\Windows\system32\cmd.exe" ; `User`: insecurebank\Administrator; `IntegrityLevel`: High; `match`: dumpert
- 2019-06-21T07:35:50 alice.insecurebank.local (record 238378): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32.exe  .\Outflank-Dumpert-DLL.dll, Dump; `ParentImage`: C:\Windows\System32\cmd.exe; `ParentCommandLine`: "C:\Windows\system32\cmd.exe" ; `User`: insecurebank\Administrator; `IntegrityLevel`: High; `match`: dumpert

### [CRITICAL] Potential Credential Dumping Via LSASS Process Clone
*SIGMA:c8da0dfd-4ed0-4b68-962d-13c9c884384e · Sigma · 2x · 2020-09-28T12:47:36 to 2021-12-07T17:33:01*

MITRE: T1003 OS Credential Dumping; T1003.001 OS Credential Dumping: LSASS Memory

Detects a suspicious LSASS process process clone that could be a sign of credential dumping activity

- 2020-09-28T12:47:36 DESKTOP-PIU87N6 (record 5228): `Image`: C:\Windows\System32\lsass.exe; `CommandLine`: C:\WINDOWS\system32\lsass.exe; `ParentImage`: C:\Windows\System32\lsass.exe; `User`: NT AUTHORITY\SYSTEM
- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329921): `Image`: C:\Windows\System32\lsass.exe; `ParentImage`: C:\Windows\System32\lsass.exe; `TargetUserName`: MSEDGEWIN10$; `SubjectUserName`: IEUser; `User`: IEUser

### [CRITICAL] SilentProcessExit abused to dump LSASS
*WCS-072 · built-in rule · 2x · 2021-06-09T04:58:49 to 2021-06-09T05:18:11*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Application 3001 (ProcessExitMonitor), dump written when lsass.exe exited. LsassSilentProcessExit technique.

- 2021-06-09T04:58:49 MSEDGEWIN10 (record 32887): `param1`: C:\Windows\System32\lsass.exe; `param2`: C:\Users\IEUser\Desktop\LsassSilentProcessExit.exe
- 2021-06-09T05:18:11 MSEDGEWIN10 (record 32934): `param1`: C:\Windows\System32\lsass.exe; `param2`: C:\Users\IEUser\Desktop\LsassSilentProcessExit.exe

### [CRITICAL] HackTool - Dumpert Process Dumper Execution
*SIGMA:2704ab9e-afe2-4854-a3b1-0c0706d03578 · Sigma · 1x · 2019-06-21T07:35:37 to 2019-06-21T07:35:37*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects the use of Dumpert process dumper, which dumps the lsass.exe process memory

- 2019-06-21T07:35:37 alice.insecurebank.local (record 238373): `Image`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `CommandLine`: Outflank-Dumpert.exe; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: insecurebank\Administrator

### [CRITICAL] LOLBin abuse: rundll32.exe
*WCS-044 · built-in rule · 1x · 2019-08-30T12:54:08 to 2019-08-30T12:54:08*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

rundll32 comsvcs.dll MiniDump: dumping LSASS memory to steal credentials.

- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `ParentCommandLine`: C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding; `User`: MSEDGEWIN10\IEUser; `IntegrityLevel`: High; `match`: comsvcs

### [CRITICAL] PowerShell script: Mimikatz / credential theft in PowerShell
*WCS-080 · built-in rule · 1x · 2020-06-30T14:24:08 to 2020-06-30T14:24:08*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

PowerShell 4104, found: Mimikatz / credential theft in PowerShell ('minidumpwritedump')

- 2020-06-30T14:24:08 MSEDGEWIN10 (record 971): `ScriptBlockText`: function Memory($path)  ⏎ {  ⏎ 			    ⏎ 			    ⏎ 		$Process = Get-Process lsass  ⏎ 		$DumpFilePath = $path  ⏎ 		  ⏎ 		$WER = [PSObject].Assembly.GetType('System.Management.Automation.WindowsErrorReporting')  ⏎ 		$WERNativeMethods = $WER.GetNestedType ...; `Path`: C:\Users\Public\lsass_wer_ps.ps1; `ScriptBlockId`: 27f08bda-c330-419f-b83b-eb5c0f699930; `match`: ['minidumpwritedump']

### [CRITICAL] HackTool - Mimikatz Kirbi File Creation
*SIGMA:9e099d99-44c2-42b6-a6d8-54c3545cab29 · Sigma · 1x · 2020-09-11T12:10:22 to 2020-09-11T12:10:22*

MITRE: T1558 Steal or Forge Kerberos Tickets

Detects the creation of files created by mimikatz such as ".kirbi", "mimilsa.log", etc.

- 2020-09-11T12:10:22 MSEDGEWIN10 (record 385052): `Image`: C:\Windows\system32\lsass.exe; `TargetFilename`: C:\Windows\System32\mimilsa.log

### [CRITICAL] Computer account changed by ANONYMOUS LOGON (Zerologon)
*WCS-012 · built-in rule · 1x · 2020-09-15T19:31:04 to 2020-09-15T19:31:04*

MITRE: T1210 Exploitation of Remote Services

4742 by ANONYMOUS LOGON. Zerologon (CVE-2020-1472) resets the domain controller machine account password.

- 2020-09-15T19:31:04 01566s-win16-ir.threebeesco.com (record 768623): `TargetUserName`: 01566S-WIN16-IR$; `SubjectUserName`: ANONYMOUS LOGON; `PasswordLastSet`: 9/15/2020 12:31:04 PM

### [CRITICAL] Hacktool Execution - Imphash
*SIGMA:24e3e58a-646b-4b50-adef-02ef935b9fc8 · Sigma · 1x · 2021-04-22T22:09:25 to 2021-04-22T22:09:25*

MITRE: T1003 OS Credential Dumping; T1588.002 Obtain Capabilities: Tool

Detects the execution of different Windows based hacktools via their import hash (imphash) even if the files have been renamed

- 2021-04-22T22:09:25 MSEDGEWIN10 (record 564589): `Image`: C:\Users\IEUser\Desktop\PPLdump.exe; `CommandLine`: PPLdump.exe  -v lsass lsass.dmp; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: MSEDGEWIN10\IEUser

### [HIGH] Microsoft IIS Service Account Password Dumped
*SIGMA:2d3cdeec-c0db-45b4-aa86-082f7eb75701 · Sigma · 18x · 2019-05-27T01:29:17 to 2019-05-27T01:29:20*

MITRE: T1003 OS Credential Dumping

Detects the Internet Information Services (IIS) command-line tool, AppCmd, being used to list passwords

- 2019-05-27T01:29:17 IEWIN7 (record 5886): `Image`: C:\Windows\System32\inetsrv\appcmd.exe; `CommandLine`: "C:\Windows\System32\inetsrv\appcmd.exe"  list apppool "ERROR ( message:Configuration error " /text:processmodel.password; `ParentImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `User`: IIS APPPOOL\DefaultAppPool
- 2019-05-27T01:29:17 IEWIN7 (record 5892): `Image`: C:\Windows\System32\inetsrv\appcmd.exe; `CommandLine`: "C:\Windows\System32\inetsrv\appcmd.exe"  list apppool /text:processmodel.password; `ParentImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `User`: IIS APPPOOL\DefaultAppPool
- 2019-05-27T01:29:17 IEWIN7 (record 5898): `Image`: C:\Windows\System32\inetsrv\appcmd.exe; `CommandLine`: "C:\Windows\System32\inetsrv\appcmd.exe"  list apppool "Filename: redirection.config" /text:processmodel.password; `ParentImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Process memory accessed from unbacked code
*WCS-052 · built-in rule · 7x · 2019-04-30T12:43:43 to 2020-07-24T17:20:29*

MITRE: T1055 Process Injection

Sysmon 10, CallTrace contains UNKNOWN (code not backed by a file). Seen with injected shellcode.

- 2019-04-30T12:43:43 IEWIN7 (record 9058): `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe; `TargetImage`: C:\Windows\System32\smss.exe; `GrantedAccess`: 0x1f1fff; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|UNKNOWN(01B51606)|UNKNOWN(01B51F41)|UNKNOWN(01B51515)|UNKNOWN(014A7486)|UNKNOWN(014A73A0)|UNKNOWN(014A78A3)|C:\Windows\system32\kernel32.dll+4ef8c|C:\Windows\SYSTEM32\ntdll.d ...
- 2019-04-30T12:43:43 IEWIN7 (record 9059): `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe; `TargetImage`: C:\Windows\system32\csrss.exe; `GrantedAccess`: 0x1f1fff; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|UNKNOWN(01B51606)|UNKNOWN(01B51F41)|UNKNOWN(01B51515)|UNKNOWN(014A7486)|UNKNOWN(014A73A0)|UNKNOWN(014A78A3)|C:\Windows\system32\kernel32.dll+4ef8c|C:\Windows\SYSTEM32\ntdll.d ...
- 2019-04-30T12:43:43 IEWIN7 (record 9061): `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe; `TargetImage`: C:\Windows\system32\csrss.exe; `GrantedAccess`: 0x1f1fff; `CallTrace`: C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|UNKNOWN(01B51606)|UNKNOWN(01B51F41)|UNKNOWN(01B51515)|UNKNOWN(014A7486)|UNKNOWN(014A73A0)|UNKNOWN(014A78A3)|C:\Windows\system32\kernel32.dll+4ef8c|C:\Windows\SYSTEM32\ntdll.d ...

### [HIGH] LSASS Memory Access by Tool With Dump Keyword In Name
*SIGMA:9bd012ee-0dff-44d7-84a0-aa698cfd87a3 · Sigma · 6x · 2019-03-17T19:09:41 to 2020-07-07T21:51:39*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects LSASS process access requests from a source process with the "dump" keyword in its image name.

- 2019-03-17T19:09:41 PC04.example.corp (record 4434): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\IEUser\Desktop\procdump.exe; `GrantedAccess`: 0x1fffff
- 2019-06-21T07:35:37 alice.insecurebank.local (record 238374): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `GrantedAccess`: 0x1fffff
- 2019-06-21T07:35:37 alice.insecurebank.local (record 238376): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `GrantedAccess`: 0x1fffff

### [HIGH] Security log cleared
*WCS-020 · built-in rule · 6x · 2019-03-25T09:09:14 to 2022-02-16T10:37:07*

MITRE: T1685.005 Disable or Modify Tools: Clear Windows Event Logs

1102, Security log cleared.

- 2019-03-25T09:09:14 DC1.insecurebank.local (record 198238040): `SubjectUserName`: bob; `SubjectDomainName`: insecurebank
- 2019-04-27T19:27:55 IEWIN7 (record 4987): `SubjectUserName`: IEUser; `SubjectDomainName`: IEWIN7
- 2020-07-22T20:29:27 01566s-win16-ir.threebeesco.com (record 887106): `SubjectUserName`: a-jbrown; `SubjectDomainName`: 3B

### [HIGH] Security Eventlog Cleared
*SIGMA:d99b79d2-0a6f-4f46-ad8b-260b6e17f982 · Sigma · 6x · 2019-03-25T09:09:14 to 2022-02-16T10:37:07*

MITRE: T1685.005 Disable or Modify Tools: Clear Windows Event Logs

One of the Windows Eventlogs has been cleared. e.g. caused by "wevtutil cl" command execution

- 2019-03-25T09:09:14 DC1.insecurebank.local (record 198238040): `SubjectUserName`: bob
- 2019-04-27T19:27:55 IEWIN7 (record 4987): `SubjectUserName`: IEUser
- 2020-07-22T20:29:27 01566s-win16-ir.threebeesco.com (record 887106): `SubjectUserName`: a-jbrown

### [HIGH] Remote thread created in another process (code injection)
*WCS-061 · built-in rule · 6x · 2019-04-27T18:47:00 to 2020-09-28T12:47:36*

MITRE: T1055 Process Injection

Sysmon 8, thread created in another process. Code injection (Meterpreter, Cobalt Strike, mimikatz).

- 2019-04-27T18:47:00 IEWIN7 (record 7023): `SourceImage`: C:\Users\Public\KeeFarce.exe; `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `StartAddress`: 0x5A801260; `StartModule`: C:\Users\Public\BootstrapDLL.dll; `StartFunction`: LoadManagedProject
- 2019-04-27T18:55:04 IEWIN7 (record 7070): `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `StartAddress`: 0x76FAEC4B; `StartModule`: C:\Windows\SYSTEM32\ntdll.dll; `StartFunction`: DbgUiRemoteBreakin
- 2019-04-27T18:55:04 IEWIN7 (record 7071): `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `StartAddress`: 0x06160000

### [HIGH] LSASS Process Memory Dump Files
*SIGMA:a5a2d357-1ab8-4675-a967-ef9990a59391 · Sigma · 4x · 2019-03-17T19:09:41 to 2021-04-22T22:09:26*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects creation of files with names used by different memory dumping tools to create a memory dump of the LSASS process memory, which contains user credentials.

- 2019-03-17T19:09:41 PC04.example.corp (record 4433): `Image`: C:\Users\IEUser\Desktop\procdump.exe; `TargetFilename`: C:\Users\IEUser\Desktop\lsass.exe_190317_120941.dmp
- 2019-03-17T19:10:03 PC04.example.corp (record 4441): `Image`: C:\Windows\system32\taskmgr.exe; `TargetFilename`: C:\Users\IEUser\AppData\Local\Temp\lsass (2).DMP
- 2019-06-21T07:36:51 alice.insecurebank.local (record 238387): `Image`: C:\Users\administrator\Desktop\AndrewSpecial.exe; `TargetFilename`: C:\Users\administrator\Desktop\Andrew.dmp

### [HIGH] Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs
*SIGMA:9f5c1d59-33be-4e60-bcab-85d2f566effd · Sigma · 3x · 2019-03-17T19:09:41 to 2019-06-21T07:36:51*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory; T1685 Disable or Modify Tools

Detects suspicious process access to LSASS.exe from processes located in uncommon locations with dbgcore.dll or dbghelp.dll in the call trace.These DLLs contain functions like MiniDumpWriteDump that can be abused for credential dumping purposes. While modern tools like Mimikatz have moved to using ntdll.dll,dbgcore.dll and dbghelp.dll are still used by basic credential dumping utilities and legacy tools for LSASS memory access and process suspension techniques.

- 2019-03-17T19:09:41 PC04.example.corp (record 4434): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\IEUser\Desktop\procdump.exe; `GrantedAccess`: 0x1fffff
- 2019-06-21T07:35:37 alice.insecurebank.local (record 238376): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe; `GrantedAccess`: 0x1fffff
- 2019-06-21T07:36:51 alice.insecurebank.local (record 238388): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\administrator\Desktop\AndrewSpecial.exe; `GrantedAccess`: 0x1fffff

### [HIGH] Remote Thread Created In KeePass.EXE
*SIGMA:77564cc2-7382-438b-a7f6-395c2ae53b9a · Sigma · 3x · 2019-04-27T18:47:00 to 2019-04-27T18:55:04*

MITRE: T1555.005 Credentials from Password Stores: Password Managers

Detects remote thread creation in "KeePass.exe" which could indicates potential password dumping activity

- 2019-04-27T18:47:00 IEWIN7 (record 7023): `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `SourceImage`: C:\Users\Public\KeeFarce.exe
- 2019-04-27T18:55:04 IEWIN7 (record 7070): `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
- 2019-04-27T18:55:04 IEWIN7 (record 7071): `TargetImage`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

### [HIGH] SMB Create Remote File Admin Share
*SIGMA:b210394c-ba12-4f89-9117-44a2464b9511 · Sigma · 3x · 2022-02-16T10:37:20 to 2022-02-16T10:37:20*

MITRE: T1021.002 Remote Services: SMB/Windows Admin Shares

Look for non-system accounts SMB accessing a file with write (0x2) access mask via administrative share (i.e C$).

- 2022-02-16T10:37:20 01566s-win16-ir.threebeesco.com (record 2988538): `SubjectUserName`: samir; `IpAddress`: 172.16.66.36; `ShareName`: \\*\C$; `RelativeTargetName`: Users\PSAM
- 2022-02-16T10:37:20 01566s-win16-ir.threebeesco.com (record 2988540): `SubjectUserName`: samir; `IpAddress`: 172.16.66.36; `ShareName`: \\*\C$; `RelativeTargetName`: Users\PSYSTEM
- 2022-02-16T10:37:20 01566s-win16-ir.threebeesco.com (record 2988542): `SubjectUserName`: samir; `IpAddress`: 172.16.66.36; `ShareName`: \\*\C$; `RelativeTargetName`: Users\PSECURITY

### [HIGH] Password Dumper Remote Thread in LSASS
*SIGMA:f239b326-2f41-4d6b-9dfa-c846a60ef505 · Sigma · 2x · 2019-04-30T12:43:43 to 2019-04-30T12:43:43*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects password dumper activity by monitoring remote thread creation EventID 8 in combination with the lsass.exe process as TargetImage.The process in field Process is the malicious program. A single execution can lead to hundreds of events.

- 2019-04-30T12:43:43 IEWIN7 (record 9060): `TargetImage`: C:\Windows\System32\lsass.exe; `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe
- 2019-04-30T12:43:43 IEWIN7 (record 9066): `TargetImage`: C:\Windows\System32\lsass.exe; `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe

### [HIGH] Suspicious named pipe
*WCS-065 · built-in rule · 2x · 2019-09-06T13:49:35 to 2019-09-06T13:49:39*

MITRE: T1021.002 Remote Services: SMB/Windows Admin Shares; T1569.002 System Services: Service Execution

Pipe used by PsExec/PAExec/RemCom-style tools: remote command execution.

- 2019-09-06T13:49:35 MSEDGEWIN10 (record 37109): `Image`: c:\Users\IEUser\Desktop\kekeo.exe; `PipeName`: \kekeo_tsssp_endpoint
- 2019-09-06T13:49:39 MSEDGEWIN10 (record 37110): `Image`: C:\Users\IEUser\Desktop\kekeo.exe; `PipeName`: \kekeo_tsssp_endpoint

### [HIGH] LSASS Dump Keyword In CommandLine
*SIGMA:ffa6861c-4461-4f59-8a41-578c39f3f23e · Sigma · 2x · 2021-04-22T22:09:25 to 2021-04-22T22:09:26*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects the presence of the keywords "lsass" and ".dmp" in the commandline, which could indicate a potential attempt to dump or create a dump of the lsass process.

- 2021-04-22T22:09:25 MSEDGEWIN10 (record 564589): `Image`: C:\Users\IEUser\Desktop\PPLdump.exe; `CommandLine`: PPLdump.exe  -v lsass lsass.dmp; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: MSEDGEWIN10\IEUser
- 2021-04-22T22:09:26 MSEDGEWIN10 (record 564593): `Image`: C:\Windows\System32\services.exe; `CommandLine`: C:\Windows\system32\services.exe 652 "lsass.dmp" a708b1d9-e27b-48bc-8ea7-c56d3a23f99 -v; `ParentImage`: C:\Users\IEUser\Desktop\PPLdump.exe; `User`: NT AUTHORITY\SYSTEM

### [HIGH] Remote access to admin interfaces over SMB
*WCS-090 · built-in rule · 2x · 2022-02-16T10:37:20 to 2022-02-16T10:37:20*

MITRE: T1021.002 Remote Services: SMB/Windows Admin Shares; T1112 Modify Registry

Remote client opened the 'winreg' pipe over IPC$. Remote service, task or registry management.

- 2022-02-16T10:37:20 01566s-win16-ir.threebeesco.com (record 2988531): `ShareName`: \\*\IPC$; `RelativeTargetName`: winreg; `SubjectUserName`: samir; `IpAddress`: 172.16.66.25; `AccessList`: %%1538  ⏎ 				%%1541  ⏎ 				%%4416  ⏎ 				%%4417  ⏎ 				%%4418  ⏎ 				%%4419  ⏎ 				%%4420  ⏎ 				%%4423  ⏎ 				%%4424  ⏎ 				
- 2022-02-16T10:37:20 01566s-win16-ir.threebeesco.com (record 2988532): `ShareName`: \\*\IPC$; `RelativeTargetName`: winreg; `SubjectUserName`: samir; `IpAddress`: 172.16.66.25; `AccessList`: %%1538  ⏎ 				%%1541  ⏎ 				%%4416  ⏎ 				%%4417  ⏎ 				%%4418  ⏎ 				%%4419  ⏎ 				%%4420  ⏎ 				%%4423  ⏎ 				%%4424  ⏎ 				

### [HIGH] DSRM password changed (domain controller backdoor admin)
*WCS-053 · built-in rule · 1x · 2017-06-09T19:21:26 to 2017-06-09T19:21:26*

MITRE: T1098 Account Manipulation

4794, Directory Services Restore Mode password changed. Known DC backdoor.

- 2017-06-09T19:21:26 2016dc.hqcorp.local (record 3139859): `SubjectUserName`: administrator; `Workstation`: 2016DC; `Status`: 0x0

### [HIGH] Password Change on Directory Service Restore Mode (DSRM) Account
*SIGMA:53ad8e36-f573-46bf-97e4-15ba5bf4bb51 · Sigma · 1x · 2017-06-09T19:21:26 to 2017-06-09T19:21:26*

MITRE: T1098 Account Manipulation

Detects potential attempts made to set the Directory Services Restore Mode administrator password.The Directory Service Restore Mode (DSRM) account is a local administrator account on Domain Controllers.Attackers may change the password in order to obtain persistence.

- 2017-06-09T19:21:26 2016dc.hqcorp.local (record 3139859): `SubjectUserName`: administrator

### [HIGH] LSASS Process Memory Dump Creation Via Taskmgr.EXE
*SIGMA:69ca12af-119d-44ed-b50f-a47af0ebc364 · Sigma · 1x · 2019-03-17T19:10:03 to 2019-03-17T19:10:03*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects the creation of an "lsass.dmp" file by the taskmgr process. This indicates a manual dumping of the LSASS.exe process memory using Windows Task Manager.

- 2019-03-17T19:10:03 PC04.example.corp (record 4441): `Image`: C:\Windows\system32\taskmgr.exe; `TargetFilename`: C:\Users\IEUser\AppData\Local\Temp\lsass (2).DMP

### [HIGH] HackTool - Generic Process Access
*SIGMA:d0d2f720-d14f-448d-8242-51ff396a334e · Sigma · 1x · 2019-03-17T19:37:11 to 2019-03-17T19:37:11*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects process access requests from hacktool processes based on their default image name

- 2019-03-17T19:37:11 PC04.example.corp (record 4807): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe; `GrantedAccess`: 0x1010

### [HIGH] PowerShell with an encoded command
*WCS-042 · built-in rule · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1027 Obfuscated Files or Information; T1059.001 Command and Scripting Interpreter: PowerShell

-EncodedCommand hides the real command in Base64. Legitimate software rarely uses it; malware and frameworks (Empire, Cobalt Strike) use it all the time.

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `ParentCommandLine`: c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v2.0" -l "webengine4.dll" -a \\.\pipe\iisipm7486e07c-453c-4f8e-85c6-8c8e3be98cd5 -h "C:\inetpub\temp\apppools\DefaultAppPool\DefaultAppPool.config" -w "" -m 0 -t 20; `User`: IIS APPPOOL\DefaultAppPool; `IntegrityLevel`: High

### [HIGH] Suspicious Encoded PowerShell Command Line
*SIGMA:ca2092a1-c273-4878-9b4b-0d60115bf5ea · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Detects suspicious powershell process starts with base64 encoded commands (e.g. Emotet)

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Suspicious PowerShell Encoded Command Patterns
*SIGMA:b9d9cc83-380b-4ba3-8d8f-60c0e7e2930c · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Detects PowerShell command line patterns in combincation with encoded commands that often appear in malware infection chains

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Suspicious PowerShell Parent Process
*SIGMA:754ed792-634f-40ae-b3bc-e0448d33f695 · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Detects a suspicious or uncommon parent processes of PowerShell

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Webshell Hacking Activity Patterns
*SIGMA:4ebc877f-4612-45cb-b3a5-8e3834db36c9 · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1018 Remote System Discovery; T1033 System Owner/User Discovery; T1087 Account Discovery; T1505.003 Server Software Component: Web Shell

Detects certain parent child patterns found in cases in which a web shell is used to perform certain credential dumping or exfiltration activities on a compromised system

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Webshell Detection With Command Line Keywords
*SIGMA:bed2a484-9348-4143-8a8a-b801c979301c · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1018 Remote System Discovery; T1033 System Owner/User Discovery; T1087 Account Discovery; T1505.003 Server Software Component: Web Shell

Detects certain command line parameters often used during reconnaissance activity via web shells

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Suspicious Process By Web Server Process
*SIGMA:8202070f-edeb-4d31-a010-a26c72ac5600 · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1190 Exploit Public-Facing Application; T1505.003 Server Software Component: Web Shell

Detects potentially suspicious processes being spawned by a web server process which could be the result of a successfully placed web shell or exploitation

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [HIGH] Process Memory Dump Via Comsvcs.DLL
*SIGMA:646ea171-dded-4578-8a4d-65e9822892e3 · Sigma · 1x · 2019-08-30T12:54:08 to 2019-08-30T12:54:08*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory; T1036 Masquerading

Detects a process memory dump via "comsvcs.dll" using rundll32, covering multiple different techniques (ordinal, minidump function, etc.)

- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `User`: MSEDGEWIN10\IEUser

### [HIGH] Suspicious WmiPrvSE Child Process
*SIGMA:8a582fe2-0882-4b89-a82a-da6b2dc32937 · Sigma · 1x · 2019-08-30T12:54:08 to 2019-08-30T12:54:08*

MITRE: T1047 Windows Management Instrumentation; T1204.002 User Execution: Malicious File; T1218.010 System Binary Proxy Execution: Regsvr32

Detects suspicious and uncommon child processes of WmiPrvSE

- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `User`: MSEDGEWIN10\IEUser

### [HIGH] PowerShell Credential Prompt
*SIGMA:ca8b77a9-d499-4095-b793-5d5f330d450e · Sigma · 1x · 2019-09-09T13:35:09 to 2019-09-09T13:35:09*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Detects PowerShell calling a credential prompt

- 2019-09-09T13:35:09 MSEDGEWIN10 (record 1123): `ScriptBlockText`: function Invoke-LoginPrompt{ ⏎ $cred = $Host.ui.PromptForCredential("Windows Security", "Please enter user credentials", "$env:userdomain\$env:username","") ⏎ $username = "$env:username" ⏎ $domain = "$env:userdomain" ⏎ $full = "$domain" + "\" + "$use ...

### [HIGH] Password spraying (one password, many accounts)
*WCS-002 · built-in rule · 1x · 2019-11-04T13:46:01 to 2019-11-04T13:46:01*

MITRE: T1110.003 Brute Force: Password Spraying

10 accounts failed to log on from 10.0.2.17 within 10 minutes. Password spraying: one password tried against many accounts.

- 2019-11-04T13:46:01 MSEDGEWIN10 (record 13026): `source`: 10.0.2.17; `distinct_users`: 10; `users`: ['##ms_agentsigningcertificate##', '##ms_policyeventprocessinglogin##', '##ms_policysigningcertificate##', '##ms_policytsqlexecutionlogin##', '##ms_smoextendedsigningcertificate##', '##ms_sqlauthenticatorcertificate##', '##ms_sqlreplicationsigningcer ...; `last`: 2019-11-04T13:46:01.2798252Z

### [HIGH] LSASS process access (Security audit)
*WCS-051 · built-in rule · 1x · 2020-03-08T22:11:34 to 2020-03-08T22:11:34*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

4656/4663, lsass.exe opened with memory read rights. Main credential dumping signal when Sysmon is absent.

- 2020-03-08T22:11:34 MSEDGEWIN10 (record 314462): `ProcessName`: C:\Windows\System32\cscript.exe; `ObjectName`: \Device\HarddiskVolume1\Windows\System32\lsass.exe; `AccessMask`: 0x10; `SubjectUserName`: IEUser

### [HIGH] PowerShell Get-Process LSASS in ScriptBlock
*SIGMA:84c174ab-d3ef-481f-9c86-a50d0b8e3edb · Sigma · 1x · 2020-06-30T14:24:08 to 2020-06-30T14:24:08*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects a Get-Process command on lsass process, which is in almost all cases a sign of malicious activity

- 2020-06-30T14:24:08 MSEDGEWIN10 (record 971): `ScriptBlockText`: function Memory($path)  ⏎ {  ⏎ 			    ⏎ 			    ⏎ 		$Process = Get-Process lsass  ⏎ 		$DumpFilePath = $path  ⏎ 		  ⏎ 		$WER = [PSObject].Assembly.GetType('System.Management.Automation.WindowsErrorReporting')  ⏎ 		$WERNativeMethods = $WER.GetNestedType ...

### [HIGH] Protected Storage Service Access
*SIGMA:45545954-4016-43c6-855e-eae8f1c369dc · Sigma · 1x · 2020-07-19T13:06:52 to 2020-07-19T13:06:52*

MITRE: T1021.002 Remote Services: SMB/Windows Admin Shares

Detects access to a protected_storage service over the network. Potential abuse of DPAPI to extract domain backup keys from Domain Controllers

- 2020-07-19T13:06:52 01566s-win16-ir.threebeesco.com (record 886983): `SubjectUserName`: backdoor; `IpAddress`: 172.16.66.1; `ShareName`: \\*\IPC$; `RelativeTargetName`: protected_storage

### [HIGH] Event log cleared
*WCS-021 · built-in rule · 1x · 2020-09-15T19:28:31 to 2020-09-15T19:28:31*

MITRE: T1685.005 Disable or Modify Tools: Clear Windows Event Logs

System 104, event log cleared.

- 2020-09-15T19:28:31 01566s-win16-ir.threebeesco.com (record 63220): `SubjectUserName`: a-jbrown; `Channel`: System

### [HIGH] Important Windows Eventlog Cleared
*SIGMA:100ef69e-3327-481c-8e5c-6d80d9507556 · Sigma · 1x · 2020-09-15T19:28:31 to 2020-09-15T19:28:31*

MITRE: T1685.005 Disable or Modify Tools: Clear Windows Event Logs

Detects the clearing of one of the Windows Core Eventlogs. e.g. caused by "wevtutil cl" command execution

- 2020-09-15T19:28:31 01566s-win16-ir.threebeesco.com (record 63220): `SubjectUserName`: a-jbrown

### [HIGH] NetrServerPasswordSet2 RPC call (Zerologon)
*WCS-013 · built-in rule · 1x · 2020-09-18T14:02:46 to 2020-09-18T14:02:46*

MITRE: T1210 Exploitation of Remote Services

Netlogon RPC procedure 30 (NetrServerPasswordSet2). Called by the Zerologon exploit to blank the DC password.

- 2020-09-18T14:02:46 LAPTOP-JU4M3I0E (record 2121): `InterfaceUuid`: {12345678-1234-abcd-ef00-01234567cffb}; `ProcNum`: 30; `Endpoint`: 49668; `NetworkAddress`: NULL

### [HIGH] Process Memory Dump via RdrLeakDiag.EXE
*SIGMA:edadb1e5-5919-4e4c-8462-a9e643b02c4b · Sigma · 1x · 2020-09-28T12:47:36 to 2020-09-28T12:47:36*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects the use of the Microsoft Windows Resource Leak Diagnostic tool "rdrleakdiag.exe" to dump process memory

- 2020-09-28T12:47:36 DESKTOP-PIU87N6 (record 5226): `Image`: C:\Windows\System32\rdrleakdiag.exe; `CommandLine`: rdrleakdiag.exe  /p 668 /o C:\Users\wanwan\Desktop /fullmemdmp /snap; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: DESKTOP-PIU87N6\wanwan

### [HIGH] RunMRU Registry Key Deletion - Registry
*SIGMA:3a9b8c1e-5b2e-4f7a-9d1c-2a7f3b6e1c55 · Sigma · 1x · 2021-04-22T22:09:35 to 2021-04-22T22:09:35*

MITRE: T1070.003 Indicator Removal: Clear Command History

Detects attempts to delete the RunMRU registry key or its values, which stores the history of commands executed via the run dialog.In the clickfix techniques, the phishing lures instruct users to open a run dialog through (Win + R) and execute malicious commands.Adversaries may delete this key to cover their tracks after executing commands.

- 2021-04-22T22:09:35 MSEDGEWIN10 (record 564603): `Image`: C:\Windows\system32\mmc.exe; `TargetObject`: HKU\S-1-5-21-3461203602-4096304019-2269080069-1000\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU

### [HIGH] Forced authentication over RPC (PetitPotam/PrinterBug)
*WCS-073 · built-in rule · 1x · 2021-08-17T12:26:55 to 2021-08-17T12:26:55*

MITRE: T1187 Forced Authentication

Remote RPC call to EFSRPC (PetitPotam), procedure 0. Authentication coercion.

- 2021-08-17T12:26:55 LAPTOP-JU4M3I0E (record 185281): `InterfaceUuid`: {c681d488-d850-11d0-8c52-00c04fd90f7e}; `ProcNum`: 0; `NetworkAddress`: \\10.0.2.14; `Endpoint`: \pipe\lsarpc

### [HIGH] SeDebugPrivilege enabled
*WCS-056 · built-in rule · 1x · 2021-12-07T17:33:01 to 2021-12-07T17:33:01*

MITRE: T1134 Access Token Manipulation

4703, SeDebugPrivilege enabled. Needed to read the memory of other processes, including LSASS.

- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329915): `ProcessName`: \Device\Mup\VBoxSvr\Users\bouss\Downloads\MalSeclogon-master\x64\Debug\MalSeclogon.exe; `SubjectUserName`: IEUser; `EnabledPrivilegeList`: SeDebugPrivilege

### [HIGH] Logon with alternate credentials (possible pass-the-hash)
*WCS-003 · built-in rule · 1x · 2021-12-07T17:33:01 to 2021-12-07T17:33:01*

MITRE: T1550.002 Use Alternate Authentication Material: Pass the Hash

4624, logon type 9, logon process seclogo. Created by runas /netonly and by pass-the-hash tools (mimikatz sekurlsa::pth).

- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329918): `TargetUserName`: IEUser; `TargetDomainName`: MSEDGEWIN10; `LogonType`: 9; `IpAddress`: ::1; `WorkstationName`: -; `LogonProcessName`: seclogo; `AuthenticationPackageName`: Negotiate

### [HIGH] Successful Overpass the Hash Attempt
*SIGMA:192a0330-c20b-4356-90b6-7b7049ae0b87 · Sigma · 1x · 2021-12-07T17:33:01 to 2021-12-07T17:33:01*

MITRE: T1550.002 Use Alternate Authentication Material: Pass the Hash

Detects successful logon with logon type 9 (NewCredentials) which matches the Overpass the Hash behavior of e.g Mimikatz's sekurlsa::pth module.

- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329918): `TargetUserName`: IEUser; `SubjectUserName`: IEUser; `IpAddress`: ::1; `LogonType`: 9

### [MEDIUM] Windows Default Domain GPO Modification
*SIGMA:e5ac86dd-2da1-454b-be74-05d26c769d7d · Sigma · 22x · 2019-03-25T10:33:56 to 2019-03-25T12:33:44*

MITRE: T1484.001 Domain or Tenant Policy Modification: Group Policy Modification

Detects modifications to Default Domain or Default Domain Controllers Group Policy Objects (GPOs).Adversaries may modify these default GPOs to deploy malicious configurations across the domain.

- 2019-03-25T10:33:56 DC1.insecurebank.local (record 198238043): `SubjectUserName`: bob
- 2019-03-25T10:33:56 DC1.insecurebank.local (record 198238044): `SubjectUserName`: bob
- 2019-03-25T10:34:16 DC1.insecurebank.local (record 198238046): `SubjectUserName`: bob

### [MEDIUM] Potential Credential Dumping Activity Via LSASS
*SIGMA:5ef9853e-4d0e-4a70-846f-a9ca37d876da · Sigma · 15x · 2019-03-17T19:09:41 to 2021-04-22T22:09:26*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects process access requests to the LSASS process with specific call trace calls and access masks.This behaviour is expressed by many credential dumping tools such as Mimikatz, NanoDump, Invoke-Mimikatz, Procdump and even the Taskmgr dumping feature.

- 2019-03-17T19:09:41 PC04.example.corp (record 4434): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Users\IEUser\Desktop\procdump.exe; `GrantedAccess`: 0x1fffff
- 2019-03-17T19:10:03 PC04.example.corp (record 4442): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Windows\system32\taskmgr.exe; `GrantedAccess`: 0x1fffff
- 2019-05-02T14:50:17 IEWIN7 (record 10273): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `GrantedAccess`: 0x143a

### [MEDIUM] Audit policy changed
*WCS-022 · built-in rule · 8x · 2019-03-25T10:36:03 to 2019-03-25T12:33:59*

MITRE: T1685.001 Disable or Modify Tools: Disable or Modify Windows Event Log

4719, audit policy changed. Disabled categories stop being logged.

- 2019-03-25T10:36:03 DC1.insecurebank.local (record 198238054): `SubjectUserName`: DC1$; `CategoryId`: %%8273; `SubcategoryId`: %%12544; `AuditPolicyChanges`: %%8449, %%8451
- 2019-03-25T10:36:03 DC1.insecurebank.local (record 198238055): `SubjectUserName`: DC1$; `CategoryId`: %%8274; `SubcategoryId`: %%12811; `AuditPolicyChanges`: %%8449
- 2019-03-25T11:14:50 DC1.insecurebank.local (record 198238428): `SubjectUserName`: DC1$; `CategoryId`: %%8278; `SubcategoryId`: %%13824; `AuditPolicyChanges`: %%8449

### [MEDIUM] Ntdsutil Abuse
*SIGMA:e6e88853-5f20-4c4a-8d26-cd469fd8d31f · Sigma · 4x · 2019-11-26T23:55:00 to 2019-11-26T23:55:02*

MITRE: T1003.003 OS Credential Dumping: NTDS

Detects potential abuse of ntdsutil to dump ntds.dit database

- 2019-11-26T23:55:00 DC1.insecurebank.local (record 1969): `EventID`: 326; `Channel`: Application
- 2019-11-26T23:55:00 DC1.insecurebank.local (record 1970): `EventID`: 325; `Channel`: Application
- 2019-11-26T23:55:02 DC1.insecurebank.local (record 1971): `EventID`: 327; `Channel`: Application

### [MEDIUM] Active Directory Replication from Non Machine Account - DcSync Indicator
*SIGMA:17d619c1-e020-4347-957e-1d1207455c93 · Sigma · 3x · 2019-05-08T02:10:43 to 2019-05-08T02:10:43*

MITRE: T1003.006 OS Credential Dumping: DCSync

Detects potential abuse of Active Directory Replication Service (ADRS) from a non machine account to request credentials.

- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202791): `SubjectUserName`: Administrator
- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202792): `SubjectUserName`: Administrator
- 2019-05-08T02:10:43 DC1.insecurebank.local (record 202793): `SubjectUserName`: Administrator

### [MEDIUM] Sysmon Configuration Change
*SIGMA:8ac03a65-6c84-4116-acad-dc1558ff7a77 · Sigma · 2x · 2019-04-18T16:55:37 to 2019-04-18T16:55:44*

Detects a Sysmon configuration change, which could be the result of a legitimate reconfiguration or someone trying manipulate the configuration

- 2019-04-18T16:55:37 IEWIN7 (record 1): `EventID`: 16; `Channel`: Microsoft-Windows-Sysmon/Operational
- 2019-04-18T16:55:44 IEWIN7 (record 7): `EventID`: 16; `Channel`: Microsoft-Windows-Sysmon/Operational

### [MEDIUM] Suspicious DLL load
*WCS-070 · built-in rule · 2x · 2019-04-27T18:47:00 to 2019-04-27T18:47:00*

MITRE: T1574.001 Hijack Execution Flow: DLL

Sysmon 7, unsigned DLL loaded from a user-writable folder.

- 2019-04-27T18:47:00 IEWIN7 (record 7021): `Image`: C:\Program Files\KeePass Password Safe 2\KeePass.exe; `ImageLoaded`: C:\Users\Public\BootstrapDLL.dll; `Signed`: false
- 2019-04-27T18:47:00 IEWIN7 (record 7022): `Image`: C:\Users\Public\KeeFarce.exe; `ImageLoaded`: C:\Users\Public\BootstrapDLL.dll; `Signed`: false

### [MEDIUM] Potentially Suspicious AccessMask Requested From LSASS
*SIGMA:4a1b6da0-d94f-4fc3-98fc-2d9cb9e5ee76 · Sigma · 2x · 2020-03-08T22:11:34 to 2020-03-08T22:11:34*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects process handle on LSASS process with certain access mask

- 2020-03-08T22:11:34 MSEDGEWIN10 (record 314461): `SubjectUserName`: IEUser
- 2020-03-08T22:11:34 MSEDGEWIN10 (record 314462): `SubjectUserName`: IEUser

### [MEDIUM] Sysmon Configuration Update
*SIGMA:87911521-7098-470b-a459-9a57fc80bdfd · Sigma · 1x · 2019-04-18T16:55:44 to 2019-04-18T16:55:44*

MITRE: T1685 Disable or Modify Tools

Detects updates to Sysmon's configuration. Attackers might update or replace the Sysmon configuration with a bare bone one to avoid monitoring without shutting down the service completely

- 2019-04-18T16:55:44 IEWIN7 (record 6): `Image`: C:\Users\IEUser\Desktop\Sysmon.exe; `CommandLine`: sysmon  -c sysmonconfig-18-apr-2019.xml; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: IEWIN7\IEUser

### [MEDIUM] Potentially Suspicious GrantedAccess Flags On LSASS
*SIGMA:a18dd26b-6450-46de-8c91-9659150cf088 · Sigma · 1x · 2019-04-30T12:43:43 to 2019-04-30T12:43:43*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects process access requests to LSASS process with potentially suspicious access flags

- 2019-04-30T12:43:43 IEWIN7 (record 9065): `TargetImage`: C:\Windows\system32\lsass.exe; `SourceImage`: \\VBOXSVR\HTools\voice_mail.msg.exe; `GrantedAccess`: 0x1f1fff

### [MEDIUM] Suspicious Execution of Powershell with Base64
*SIGMA:fb843269-508c-4b76-8b8d-88679db22ce7 · Sigma · 1x · 2019-05-27T01:28:42 to 2019-05-27T01:28:42*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Commandline to launch powershell with a base64 payload

- 2019-05-27T01:28:42 IEWIN7 (record 5875): `Image`: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; `CommandLine`: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"  -nop -noni -enc JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAiAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIgA7ACQAcABhAHQAaABfAGkAbgBfAG0AbwBkAHUAbABlAD0AIgBDADoAXABXAGkAbgBkA ...; `ParentImage`: C:\Windows\System32\inetsrv\w3wp.exe; `User`: IIS APPPOOL\DefaultAppPool

### [MEDIUM] Potentially Suspicious Rundll32 Activity
*SIGMA:e593cf51-88db-4ee1-b920-37e89012a3c9 · Sigma · 1x · 2019-08-30T12:54:08 to 2019-08-30T12:54:08*

MITRE: T1218.011 System Binary Proxy Execution: Rundll32

Detects suspicious execution of rundll32, with specific calls to some DLLs with known LOLBIN functionalities

- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `User`: MSEDGEWIN10\IEUser

### [MEDIUM] WmiPrvSE Spawned A Process
*SIGMA:d21374ff-f574-44a7-9998-4a8c8bf33d7d · Sigma · 1x · 2019-08-30T12:54:08 to 2019-08-30T12:54:08*

MITRE: T1047 Windows Management Instrumentation

Detects WmiPrvSE spawning a process

- 2019-08-30T12:54:08 MSEDGEWIN10 (record 32154): `Image`: C:\Windows\System32\rundll32.exe; `CommandLine`: rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full; `ParentImage`: C:\Windows\System32\wbem\WmiPrvSE.exe; `User`: MSEDGEWIN10\IEUser

### [MEDIUM] PowerShell script: Encoded or compressed content
*WCS-080 · built-in rule · 1x · 2019-09-09T13:35:08 to 2019-09-09T13:35:08*

MITRE: T1027 Obfuscated Files or Information

PowerShell 4104, found: Encoded or compressed content ('frombase64string')

- 2019-09-09T13:35:08 MSEDGEWIN10 (record 1122): `ScriptBlockText`: &([scriptblock]::create((New-Object System.IO.StreamReader(New-Object System.IO.Compression.GzipStream((New-Object System.IO.MemoryStream(,[System.Convert]::FromBase64String('H4sIAAlVdl0CA81UXW/aMBR996+4svJANJIfgNQHBNs6aaWIsO2hnSbXuaVeEzuyHdKI8d93YwI ...; `ScriptBlockId`: 37f6d110-cfdf-4118-8748-17638e258531; `match`: ['frombase64string']

### [MEDIUM] Suspicious FromBase64String Usage On Gzip Archive - Ps Script
*SIGMA:df69cb1d-b891-4cd9-90c7-d617d90100ce · Sigma · 1x · 2019-09-09T13:35:08 to 2019-09-09T13:35:08*

MITRE: T1132.001 Data Encoding: Standard Encoding

Detects attempts of decoding a base64 Gzip archive in a PowerShell script. This technique is often used as a method to load malicious content into memory afterward.

- 2019-09-09T13:35:08 MSEDGEWIN10 (record 1122): `ScriptBlockText`: &([scriptblock]::create((New-Object System.IO.StreamReader(New-Object System.IO.Compression.GzipStream((New-Object System.IO.MemoryStream(,[System.Convert]::FromBase64String('H4sIAAlVdl0CA81UXW/aMBR996+4svJANJIfgNQHBNs6aaWIsO2hnSbXuaVeEzuyHdKI8d93YwI ...

### [MEDIUM] Manipulation of User Computer or Group Security Principals Across AD
*SIGMA:b29a93fb-087c-4b5b-a84d-ee3309e69d08 · Sigma · 1x · 2019-09-09T13:35:09 to 2019-09-09T13:35:09*

MITRE: T1136.002 Create Account: Domain Account

Adversaries may create a domain account to maintain access to victim systems.Domain accounts are those managed by Active Directory Domain Services where access and permissions are configured across systems and services that are part of that domain..

- 2019-09-09T13:35:09 MSEDGEWIN10 (record 1123): `ScriptBlockText`: function Invoke-LoginPrompt{ ⏎ $cred = $Host.ui.PromptForCredential("Windows Security", "Please enter user credentials", "$env:userdomain\$env:username","") ⏎ $username = "$env:username" ⏎ $domain = "$env:userdomain" ⏎ $full = "$domain" + "\" + "$use ...

### [MEDIUM] Dump Ntds.dit To Suspicious Location
*SIGMA:94dc4390-6b7c-4784-8ffc-335334404650 · Sigma · 1x · 2019-11-26T23:55:00 to 2019-11-26T23:55:00*

Detects potential abuse of ntdsutil to dump ntds.dit database to a suspicious location

- 2019-11-26T23:55:00 DC1.insecurebank.local (record 1970): `EventID`: 325; `Channel`: Application

### [MEDIUM] LSASS Access From Non System Account
*SIGMA:962fe167-e48d-4fd6-9974-11e5b9a5d6d1 · Sigma · 1x · 2020-03-08T22:11:34 to 2020-03-08T22:11:34*

MITRE: T1003.001 OS Credential Dumping: LSASS Memory

Detects potential mimikatz-like tools accessing LSASS from non system account

- 2020-03-08T22:11:34 MSEDGEWIN10 (record 314461): `SubjectUserName`: IEUser

### [MEDIUM] Malicious PowerShell Keywords
*SIGMA:f62176f3-8128-4faa-bf6c-83261322e5eb · Sigma · 1x · 2020-06-30T14:24:08 to 2020-06-30T14:24:08*

MITRE: T1059.001 Command and Scripting Interpreter: PowerShell

Detects keywords from well-known PowerShell exploitation frameworks

- 2020-06-30T14:24:08 MSEDGEWIN10 (record 971): `ScriptBlockText`: function Memory($path)  ⏎ {  ⏎ 			    ⏎ 			    ⏎ 		$Process = Get-Process lsass  ⏎ 		$DumpFilePath = $path  ⏎ 		  ⏎ 		$WER = [PSObject].Assembly.GetType('System.Management.Automation.WindowsErrorReporting')  ⏎ 		$WERNativeMethods = $WER.GetNestedType ...

### [MEDIUM] Uncommon Svchost Parent Process
*SIGMA:01d2e2a1-5f09-44f7-9fc1-24faa7479b6d · Sigma · 1x · 2021-04-22T22:09:35 to 2021-04-22T22:09:35*

MITRE: T1036.005 Masquerading: Match Legitimate Resource Name or Location

Detects an uncommon svchost parent process

- 2021-04-22T22:09:35 MSEDGEWIN10 (record 564605): `Image`: C:\Windows\System32\svchost.exe; `CommandLine`: C:\Windows\system32\svchost.exe -k LocalService -p -s fdPHost; `ParentImage`: ?; `User`: NT AUTHORITY\LOCAL SERVICE

### [MEDIUM] Pass the Hash Activity 2
*SIGMA:8eef149c-bd26-49f2-9e5a-9b00e3af499b · Sigma · 1x · 2021-12-07T17:33:01 to 2021-12-07T17:33:01*

MITRE: T1550.002 Use Alternate Authentication Material: Pass the Hash

Detects the attack technique pass the hash which is used to move laterally inside the network

- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329918): `TargetUserName`: IEUser; `SubjectUserName`: IEUser; `IpAddress`: ::1; `LogonType`: 9

### [LOW] Program run from a suspicious folder
*WCS-045 · built-in rule · 5x · 2019-04-27T18:47:00 to 2021-12-07T17:33:01*

MITRE: T1036.005 Masquerading: Match Legitimate Resource Name or Location; T1204.002 User Execution: Malicious File

Executable run from Temp, AppData, Public, Downloads or ProgramData. These folders are user-writable. Identify the file.

- 2019-04-27T18:47:00 IEWIN7 (record 7020): `Image`: C:\Users\Public\KeeFarce.exe; `CommandLine`: KeeFarce.exe; `ParentImage`: C:\Windows\System32\cmd.exe; `ParentCommandLine`: "C:\Windows\System32\cmd.exe" ; `User`: IEWIN7\IEUser; `IntegrityLevel`: High; `match`: \users\public\
- 2021-12-07T17:33:01 MSEDGEWIN10 (record 329914): `Image`: \Device\Mup\VBoxSvr\Users\bouss\Downloads\MalSeclogon-master\x64\Debug\MalSeclogon.exe; `ParentImage`: C:\Windows\System32\cmd.exe; `User`: IEUser; `match`: \downloads\
- 2021-12-07T17:33:01 MSEDGEWIN10 (record 619515): `Image`: \\VBoxSvr\Users\bouss\Downloads\MalSeclogon-master\x64\Debug\MalSeclogon.exe; `CommandLine`: MalSeclogon.exe  -p 636 -d 2; `ParentImage`: C:\Windows\System32\cmd.exe; `ParentCommandLine`: "C:\Windows\system32\cmd.exe" ; `User`: MSEDGEWIN10\IEUser; `IntegrityLevel`: High; `match`: \downloads\

## Timeline (high and critical findings)

| Time (UTC) | Severity | Finding | Detail |
|---|---|---|---|
| 2017-06-09T19:21:26 | high | DSRM password changed (domain controller backdoor admin) | administrator |
| 2017-06-09T19:21:26 | high | Password Change on Directory Service Restore Mode (DSRM) Account | administrator |
| 2019-03-17T19:09:41 | critical | LSASS memory access (credential theft) | C:\Users\IEUser\Desktop\procdump.exe |
| 2019-03-17T19:09:41 | high | LSASS Process Memory Dump Files | C:\Users\IEUser\Desktop\procdump.exe |
| 2019-03-17T19:09:41 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\Windows\system32\lsass.exe |
| 2019-03-17T19:09:41 | high | Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs | C:\Windows\system32\lsass.exe |
| 2019-03-17T19:10:03 | high | LSASS Process Memory Dump Files | C:\Windows\system32\taskmgr.exe |
| 2019-03-17T19:10:03 | high | LSASS Process Memory Dump Creation Via Taskmgr.EXE | C:\Windows\system32\taskmgr.exe |
| 2019-03-17T19:37:11 | critical | LSASS memory access (credential theft) | C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe |
| 2019-03-17T19:37:11 | high | HackTool - Generic Process Access | C:\Windows\system32\lsass.exe |
| 2019-03-25T09:09:14 | high | Security log cleared | bob |
| 2019-03-25T09:09:14 | high | Security Eventlog Cleared | bob |
| 2019-04-18T16:58:14 | critical | LSASS memory access (credential theft) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-04-18T17:01:35 | critical | LSASS memory access (credential theft) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-04-27T18:47:00 | high | Remote thread created in another process (code injection) | C:\Users\Public\KeeFarce.exe |
| 2019-04-27T18:47:00 | high | Remote Thread Created In KeePass.EXE | C:\Program Files\KeePass Password Safe 2\KeePass.exe |
| 2019-04-27T18:55:04 | high | Remote thread created in another process (code injection) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-04-27T18:55:04 | high | Remote Thread Created In KeePass.EXE | C:\Program Files\KeePass Password Safe 2\KeePass.exe |
| 2019-04-27T18:55:04 | high | Remote thread created in another process (code injection) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-04-27T18:55:04 | high | Remote Thread Created In KeePass.EXE | C:\Program Files\KeePass Password Safe 2\KeePass.exe |
| 2019-04-27T19:27:55 | high | Security log cleared | IEUser |
| 2019-04-27T19:27:55 | high | Security Eventlog Cleared | IEUser |
| 2019-04-30T12:43:43 | critical | LSASS memory access (credential theft) | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Remote thread created in another process (code injection) | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Password Dumper Remote Thread in LSASS | C:\Windows\System32\lsass.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Process memory accessed from unbacked code | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Remote thread created in another process (code injection) | \\VBOXSVR\HTools\voice_mail.msg.exe |
| 2019-04-30T12:43:43 | high | Password Dumper Remote Thread in LSASS | C:\Windows\System32\lsass.exe |
| 2019-05-02T14:50:17 | critical | LSASS memory access (credential theft) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-08T02:10:43 | critical | DCSync: password replication from a domain controller | Administrator |
| 2019-05-08T02:10:43 | critical | DCSync: password replication from a domain controller | Administrator |
| 2019-05-08T02:10:43 | critical | DCSync: password replication from a domain controller | Administrator |
| 2019-05-27T01:28:42 | high | Suspicious parent/child process pair | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | PowerShell with an encoded command | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Suspicious Encoded PowerShell Command Line | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Suspicious PowerShell Encoded Command Patterns | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Suspicious PowerShell Parent Process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Webshell Hacking Activity Patterns | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Webshell Detection With Command Line Keywords | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:28:42 | high | Suspicious Process By Web Server Process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| 2019-05-27T01:29:17 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:17 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:17 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:17 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:18 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:19 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:19 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:19 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:19 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:19 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:20 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:20 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-05-27T01:29:20 | high | Microsoft IIS Service Account Password Dumped | C:\Windows\System32\inetsrv\appcmd.exe |
| 2019-06-21T07:35:37 | critical | Known offensive tool: credential dumping tool | C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe |
| 2019-06-21T07:35:37 | critical | HackTool - Dumpert Process Dumper Execution | C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe |
| 2019-06-21T07:35:37 | critical | LSASS memory access (credential theft) | C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe |
| 2019-06-21T07:35:37 | critical | HackTool - Dumpert Process Dumper Default File | C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe |
| 2019-06-21T07:35:37 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\Windows\system32\lsass.exe |
| 2019-06-21T07:35:37 | critical | LSASS memory access (credential theft) | C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe |
| 2019-06-21T07:35:37 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\Windows\system32\lsass.exe |
| 2019-06-21T07:35:37 | high | Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs | C:\Windows\system32\lsass.exe |
| 2019-06-21T07:35:50 | critical | Known offensive tool: credential dumping tool | C:\Windows\System32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | LSASS memory access (credential theft) | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | HackTool - Dumpert Process Dumper Default File | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | LSASS memory access (credential theft) | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | LSASS memory access (credential theft) | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | HackTool - Dumpert Process Dumper Default File | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:35:50 | critical | LSASS memory access (credential theft) | C:\Windows\system32\rundll32.exe |
| 2019-06-21T07:36:51 | critical | LSASS memory access (credential theft) | C:\Users\administrator\Desktop\AndrewSpecial.exe |
| 2019-06-21T07:36:51 | high | LSASS Process Memory Dump Files | C:\Users\administrator\Desktop\AndrewSpecial.exe |
| 2019-06-21T07:36:51 | critical | LSASS memory access (credential theft) | C:\Users\administrator\Desktop\AndrewSpecial.exe |
| 2019-06-21T07:36:51 | high | Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs | C:\Windows\system32\lsass.exe |
| 2019-08-30T12:54:08 | critical | LOLBin abuse: rundll32.exe | C:\Windows\System32\rundll32.exe |
| 2019-08-30T12:54:08 | high | Process Memory Dump Via Comsvcs.DLL | C:\Windows\System32\rundll32.exe |
| 2019-08-30T12:54:08 | high | Suspicious WmiPrvSE Child Process | C:\Windows\System32\rundll32.exe |
| 2019-09-06T13:49:35 | high | Suspicious named pipe | c:\Users\IEUser\Desktop\kekeo.exe |
| 2019-09-06T13:49:39 | high | Suspicious named pipe | C:\Users\IEUser\Desktop\kekeo.exe |
| 2019-09-09T13:35:09 | high | PowerShell Credential Prompt | function Invoke-LoginPrompt{ ⏎ $cred = $Host.ui.PromptForCredential("Windows Security", "Please enter user credentials", ... |
| 2019-11-04T13:46:01 | high | Password spraying (one password, many accounts) | 10.0.2.17 |
| 2020-03-08T22:11:34 | high | LSASS process access (Security audit) | C:\Windows\System32\cscript.exe |
| 2020-06-30T14:24:08 | critical | PowerShell script: Mimikatz / credential theft in PowerShell | function Memory($path)  ⏎ {  ⏎ 			    ⏎ 			    ⏎ 		$Process = Get-Process lsass  ⏎ 		$DumpFilePath = $path  ⏎ 		  ⏎ 		$W ... |
| 2020-06-30T14:24:08 | high | PowerShell Get-Process LSASS in ScriptBlock | function Memory($path)  ⏎ {  ⏎ 			    ⏎ 			    ⏎ 		$Process = Get-Process lsass  ⏎ 		$DumpFilePath = $path  ⏎ 		  ⏎ 		$W ... |
| 2020-07-07T21:51:39 | critical | LSASS memory access (credential theft) | C:\Users\Public\tools\SysinternalsSuite\procdump.exe |
| 2020-07-07T21:51:39 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\windows\system32\lsass.exe |
| 2020-07-07T21:51:39 | critical | LSASS memory access (credential theft) | C:\Users\Public\tools\SysinternalsSuite\procdump64.exe |
| 2020-07-07T21:51:39 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\windows\system32\lsass.exe |
| 2020-07-07T21:51:39 | critical | LSASS memory access (credential theft) | C:\Users\Public\tools\SysinternalsSuite\procdump64.exe |
| 2020-07-07T21:51:39 | high | LSASS Memory Access by Tool With Dump Keyword In Name | C:\windows\system32\lsass.exe |
| 2020-07-19T13:06:52 | high | Protected Storage Service Access | backdoor |
| 2020-07-22T20:29:27 | high | Security log cleared | a-jbrown |

## Assumptions and limitations

- Verdict thresholds: COMPROMISED if 1 critical or 2 different high findings; SUSPICIOUS if 1 high or 3 different medium findings. Thresholds are not calibrated against normal activity.
- False positive rate is unknown. The rules have not been run against a clean, normally used host.
- Sigma rules (SigmaHQ) run through a simplified interpreter. Correlation rules and rules with placeholders are skipped.
- Security 4688 fields are mapped to Sysmon names (NewProcessName to Image, etc.). For 4688, OriginalFileName is taken from the file name.
- MITRE ATT&CK data is from the current release (Defense Evasion split into Stealth and Defense Impairment). Revoked technique IDs are mapped to their replacements.
