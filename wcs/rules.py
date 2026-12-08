"""Built-in detection rules.

Each rule is a function that receives a normalized event (see parser.py) and returns
None (no match) or a dict with finding details. Metadata (ID, title, severity, MITRE
technique, explanation) live in the @rule decorator. A rule may override title, severity,
techniques and explanation per event by returning them in the dict, and may add evidence
via "evidence_extra".

Aggregation rules (brute force, password spraying, bursts of discovery commands) are
classes with feed() and finish() methods.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable
from urllib.parse import urlparse

from .model import Finding, sev_rank

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def g(ev: dict, key: str) -> str:
    v = ev.get(key)
    return "" if v is None else str(v)


def gl(ev: dict, key: str) -> str:
    return g(ev, key).lower()


def basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def any_in(text: str, needles) -> str | None:
    for n in needles:
        if n in text:
            return n
    return None


def is_proc_creation(ev) -> bool:
    return (ev["Channel"] == SYSMON and ev["EventID"] == 1) or (
        ev["Channel"] == "Security" and ev["EventID"] == 4688
    )


def parse_time(s: str) -> datetime | None:
    if not s:
        return None
    s = s.rstrip("Z").replace("T", " ")[:26]
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


PROC_EVIDENCE = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "IntegrityLevel"]


@dataclass
class RuleDef:
    id: str
    title: str
    severity: str
    techniques: list
    explanation: str
    func: Callable
    evidence: list


RULES: list[RuleDef] = []


def rule(id, title, severity, techniques, explanation, evidence=None):
    def deco(func):
        RULES.append(RuleDef(id, title, severity, list(techniques), explanation, func,
                             evidence or PROC_EVIDENCE))
        return func
    return deco


# user-writable locations where malware is commonly dropped
SUSP_DIRS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\$recycle.bin\\",
             "\\perflogs\\", "\\programdata\\", "\\appdata\\roaming\\", "\\downloads\\")


# --------------------------------------------------------------------------
# 1. Accounts and logons
# --------------------------------------------------------------------------
LOGON_EV = ["TargetUserName", "TargetDomainName", "LogonType", "IpAddress",
            "WorkstationName", "LogonProcessName", "AuthenticationPackageName"]


@rule("WCS-003", "Logon with alternate credentials (possible pass-the-hash)", "high",
      ["T1550.002"],
      '4624, logon type 9, logon process seclogo. Created by runas /netonly and by '
      'pass-the-hash tools (mimikatz sekurlsa::pth).',
      LOGON_EV)
def r_pth(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4624 and g(ev, "LogonType") == "9" \
            and "seclogo" in gl(ev, "LogonProcessName"):
        return {}


@rule("WCS-004", "Remote Desktop (RDP) logon", "low", ["T1021.001"],
      '4624, logon type 10 (RDP). Confirm the source IP and account.', LOGON_EV)
def r_rdp(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4624 and g(ev, "LogonType") == "10":
        ip = g(ev, "IpAddress")
        if ip in ("127.0.0.1", "::1") or ip.startswith("127."):
            return {"severity": "high", "techniques": ["T1572", "T1021.001"],
                    "explanation": 'RDP logon from 127.0.0.1. Tunnelled session (plink or ssh port forwarding).'}
        return {}


@rule("WCS-006", "New user account created", "medium", ["T1136.001"],
      '4720, local or domain account created. Confirm who created it and why.',
      ["TargetUserName", "TargetDomainName", "SubjectUserName"])
def r_new_user(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4720:
        return {}


PRIV_GROUPS = ("admin", "domain admins", "enterprise admins", "schema admins", "remote desktop",
               "backup operators", "account operators", "dnsadmins")


@rule("WCS-007", "Account added to a group", "low", ["T1098"],
      '4728/4732/4756, member added to a security group.',
      ["MemberName", "MemberSid", "TargetUserName", "SubjectUserName"])
def r_group_add(ev):
    if ev["Channel"] == "Security" and ev["EventID"] in (4728, 4732, 4756):
        if any_in(gl(ev, "TargetUserName"), PRIV_GROUPS):
            return {"severity": "high",
                    "explanation": f"Account added to privileged group '{g(ev, 'TargetUserName')}'."}
        return {}


@rule("WCS-008", "Kerberoasting (RC4 service ticket request)", "high", ["T1558.003"],
      '4769, ticket encryption 0x17 (RC4) for a service account. Kerberoasting: the ticket is '
      'cracked offline (Rubeus, Invoke-Kerberoast).',
      ["ServiceName", "TargetUserName", "IpAddress", "TicketEncryptionType", "TicketOptions"])
def r_kerberoast(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4769:
        svc = gl(ev, "ServiceName")
        if gl(ev, "TicketEncryptionType") == "0x17" and not svc.endswith("$") and svc != "krbtgt" \
                and g(ev, "Status") in ("", "0x0"):
            return {}


@rule("WCS-009", "AS-REP roasting (account without pre-authentication)", "high", ["T1558.004"],
      '4768, PreAuthType 0. AS-REP roasting: the reply is cracked offline to recover the '
      'account password.',
      ["TargetUserName", "IpAddress", "TicketEncryptionType", "PreAuthType"])
def r_asrep(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4768 and g(ev, "PreAuthType") == "0" \
            and g(ev, "Status") in ("", "0x0"):
        return {}


DCSYNC_GUIDS = ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                "89e95b76-444d-4c62-991a-0facbeda640c")


@rule("WCS-010", "DCSync: password replication from a domain controller", "critical", ["T1003.006"],
      '4662, replication rights (DS-Replication-Get-Changes) used by an account that is not a '
      'domain controller. DCSync (mimikatz lsadump::dcsync) reads all domain password hashes.',
      ["SubjectUserName", "SubjectDomainName", "Properties", "AccessMask"])
def r_dcsync(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4662:
        if any_in(gl(ev, "Properties"), DCSYNC_GUIDS) and not g(ev, "SubjectUserName").endswith("$"):
            return {}


@rule("WCS-011", "SID History modified", "high", ["T1134.005"],
      '4765/4766, SID History added. The account gets the rights of the SID it inherits, up to '
      'Domain Admins.',
      ["TargetUserName", "SourceUserName", "SubjectUserName", "SidList"])
def r_sidhistory(ev):
    if ev["Channel"] == "Security" and ev["EventID"] in (4765, 4766):
        return {}


@rule("WCS-012", "Computer account changed by ANONYMOUS LOGON (Zerologon)", "critical", ["T1210"],
      '4742 by ANONYMOUS LOGON. Zerologon (CVE-2020-1472) resets the domain controller machine '
      'account password.',
      ["TargetUserName", "SubjectUserName", "PasswordLastSet"])
def r_zerologon_4742(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4742 and "anonymous" in gl(ev, "SubjectUserName"):
        return {}


@rule("WCS-013", "NetrServerPasswordSet2 RPC call (Zerologon)", "high", ["T1210"],
      'Netlogon RPC procedure 30 (NetrServerPasswordSet2). Called by the Zerologon exploit to '
      'blank the DC password.',
      ["InterfaceUuid", "ProcNum", "Endpoint", "NetworkAddress"])
def r_zerologon_rpc(ev):
    if "12345678-1234-abcd-ef00-01234567cffb" in gl(ev, "InterfaceUuid") and g(ev, "ProcNum") == "30":
        return {}


@rule("WCS-053", "DSRM password changed (domain controller backdoor admin)", "high", ["T1098"],
      '4794, Directory Services Restore Mode password changed. Known DC backdoor.', ["SubjectUserName", "Workstation", "Status"])
def r_dsrm(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4794:
        return {}


@rule("WCS-056", "SeDebugPrivilege enabled", "medium", ["T1134"],
      '4703, SeDebugPrivilege enabled. Needed to read the memory of other processes, including '
      'LSASS.',
      ["ProcessName", "SubjectUserName", "EnabledPrivilegeList"])
def r_sedebug(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4703 and \
            "sedebugprivilege" in gl(ev, "EnabledPrivilegeList"):
        pn = gl(ev, "ProcessName")
        if pn.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files")):
            return None
        return {"severity": "high" if any_in(pn, SUSP_DIRS + ("\\desktop\\",)) else "medium"}


@rule("WCS-057", "Kerberos logon from localhost (Kerberos relay)", "high", ["T1558", "T1068"],
      "4624 type 3 over Kerberos from 127.0.0.1 for the built-in administrator: sign of a local Kerberos "
      "relay attack (KrbRelayUp) used to gain SYSTEM.", LOGON_EV)
def r_krbrelay(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4624 and g(ev, "LogonType") == "3" and \
            gl(ev, "AuthenticationPackageName") == "kerberos" and g(ev, "IpAddress") in ("127.0.0.1", "::1") \
            and g(ev, "TargetUserSid").endswith("-500"):
        return {}


@rule("WCS-076", "Local group or account membership enumerated", "medium", ["T1069.001", "T1087.001"],
      '4798/4799, local group or account group membership listed. Suspicious when the caller is '
      'unusual or remote (net, PowerView, BloodHound).',
      ["CallerProcessName", "SubjectUserName", "TargetUserName"])
def r_group_enum(ev):
    if ev["Channel"] == "Security" and ev["EventID"] in (4798, 4799):
        cp = gl(ev, "CallerProcessName")
        if cp.endswith(("\\mmc.exe", "\\explorer.exe", "\\svchost.exe", "\\lsass.exe", "\\services.exe",
                        "\\vssvc.exe", "\\systemsettings.exe", "\\consent.exe", "\\searchindexer.exe",
                        "\\usoclient.exe", "\\msiexec.exe", "\\winlogon.exe", "\\logonui.exe")):
            return None
        if cp in ("-", ""):
            return {"explanation": "Remote enumeration (CallerProcessName '-'), for example SAMR from another host."}
        return {}


# --------------------------------------------------------------------------
# 2. Covering tracks and impairing defenses
# --------------------------------------------------------------------------
@rule("WCS-020", "Security log cleared", "high", ["T1070.001"],
      '1102, Security log cleared.',
      ["SubjectUserName", "SubjectDomainName"])
def r_sec_cleared(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 1102:
        return {}


@rule("WCS-021", "Event log cleared", "high", ["T1070.001"],
      'System 104, event log cleared.',
      ["SubjectUserName", "Channel", "BackupPath"])
def r_sys_cleared(ev):
    if ev["Channel"] == "System" and ev["EventID"] == 104 and "eventlog" in gl(ev, "Provider_Name"):
        return {}


@rule("WCS-022", "Audit policy changed", "medium", ["T1562.002"],
      '4719, audit policy changed. Disabled categories stop being logged.',
      ["SubjectUserName", "CategoryId", "SubcategoryId", "AuditPolicyChanges"])
def r_audit_policy(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4719:
        return {}


@rule("WCS-025", "Microsoft Defender disabled", "high", ["T1562.001"],
      'Defender 5001/5010/5012, real-time protection or scanning disabled.',
      ["Threat Name", "Path", "Process Name", "Detection User", "Product Name"])
def r_defender(ev):
    if "Windows Defender" in g(ev, "Channel"):
        if ev["EventID"] in (5001, 5010, 5012):
            return {}
        if ev["EventID"] in (1116, 1117):
            return {"title": "Microsoft Defender detected malware", "techniques": ["T1204"],
                    "explanation": 'Defender detection (1116/1117).'}


@rule("WCS-054", "Boot protections disabled (TestSigning/KernelDebug)", "high", ["T1553.006", "T1562"],
      '4826, boot configuration with kernel debugging, test signing or integrity checks off. '
      'Allows unsigned drivers.',
      ["KernelDebug", "TestSigning", "DisableIntegrityChecks", "FlightSigning"])
def r_bcd(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 4826:
        # %%1842 = Yes
        if "%%1842" in (g(ev, "KernelDebug"), g(ev, "TestSigning"), g(ev, "DisableIntegrityChecks")):
            return {}


@rule("WCS-055", "Event Log service stopped or crashed", "high", ["T1562.002"],
      'System 7031/7034/7036, Event Log service stopped unexpectedly. Killing or suspending it '
      '(Invoke-Phant0m) stops logging.', ["param1", "param2"])
def r_eventlog_svc(ev):
    if ev["Channel"] == "System" and ev["EventID"] in (7031, 7034, 7036):
        p1, p2 = gl(ev, "param1"), gl(ev, "param2")
        if p1 in ("windows event log", "event log", "eventlog") and \
                (ev["EventID"] in (7031, 7034) or p2 == "stopped"):
            return {}
    if ev["Channel"] == "Security" and ev["EventID"] == 1100:
        return {"severity": "medium", "explanation": '1100, event logging service shut down.'}


# --------------------------------------------------------------------------
# 3. Services, scheduled tasks, WMI, BITS
# --------------------------------------------------------------------------
SUSP_SERVICE = ("cmd.exe", "cmd /c", "%comspec%", "powershell", "pwsh", "\\admin$", "\\c$",
                "\\temp\\", "\\appdata\\", "\\users\\public\\", "rundll32", "mshta", "regsvr32",
                " -enc", " -e ", "echo ", "\\\\127.0.0.1", ".bat", ".vbs", ".ps1", "frombase64")


@rule("WCS-030", "New service installed", "medium", ["T1543.003"],
      '7045/4697, service installed. Services run as SYSTEM; used for persistence and remote '
      'execution (PsExec).',
      ["ServiceName", "ImagePath", "ServiceFileName", "ServiceType", "StartType", "AccountName"])
def r_service(ev):
    if (ev["Channel"] == "System" and ev["EventID"] == 7045) or \
            (ev["Channel"] == "Security" and ev["EventID"] == 4697):
        img = gl(ev, "ImagePath") or gl(ev, "ServiceFileName")
        name = gl(ev, "ServiceName")
        if "psexesvc" in img or "psexesvc" in name or any_in(name, ("paexec", "remcom", "csexec")):
            return {"severity": "high", "techniques": ["T1569.002", "T1021.002"],
                    "explanation": 'PSEXESVC, PAExec or RemCom service. Remote command execution.'}
        hit = any_in(img, SUSP_SERVICE)
        if hit:
            return {"severity": "high", "techniques": ["T1543.003", "T1569.002"],
                    "explanation": f"Service command contains '{hit.strip()}'. Matches services created by Metasploit, Cobalt Strike or Impacket."}
        return {}


SUSP_TASK = ("powershell", "cmd.exe", "cmd /c", "\\temp\\", "\\appdata\\", "\\users\\public\\",
             "rundll32", "mshta", "regsvr32", "wscript", "cscript", "-enc", "frombase64", "http")


@rule("WCS-031", "Scheduled task created", "medium", ["T1053.005"],
      '4698 / TaskScheduler 106, scheduled task created.',
      ["TaskName", "SubjectUserName", "UserName", "TaskContent"])
def r_task(ev):
    if (ev["Channel"] == "Security" and ev["EventID"] == 4698) or \
            (ev["Channel"] == "Microsoft-Windows-TaskScheduler/Operational" and ev["EventID"] == 106):
        hit = any_in(gl(ev, "TaskContent") or gl(ev, "TaskContentNew"), SUSP_TASK)
        if hit:
            return {"severity": "high", "explanation": f"Task command contains '{hit}'."}
        return {}


WMI_BUILTIN = ("scm event log", "bvtfilter", "bvtconsumer", "tsloginfilter", "tslogonevents",
               "rmassistconsumer", "rmassistfilter", "kernrdbgfilter", "msft_scm", "dellcommandupdate",
               "lenovo", "sccm", "ccm_")


def r_wmi_builtin(ev) -> bool:
    blob = " ".join(gl(ev, k) for k in ("Name", "Consumer", "Filter", "Query", "Destination", "PossibleCause",
                                          "ESS", "CONSUMER")).lower()
    return any(x in blob for x in WMI_BUILTIN)


@rule("WCS-032", "Permanent WMI event subscription", "high", ["T1546.003"],
      'Sysmon 19/20/21 or WMI-Activity 5861, WMI event filter or consumer created. Runs code on '
      'boot or on an event, with no file on disk.',
      ["EventType", "Operation", "Name", "Query", "Destination", "Consumer", "Filter", "User"])
def r_wmi(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] in (19, 20, 21):
        return None if r_wmi_builtin(ev) else {}
    if "WMI-Activity" in g(ev, "Channel") and ev["EventID"] == 5861:
        return None if r_wmi_builtin(ev) else {}


# update domains for Windows, Office, OneDrive, Chrome, Edge and MSN live tiles
BITS_BENIGN = ("microsoft.com", "windowsupdate.com", "msn.com", "live.com", "bing.com", "windows.com",
               "office.com", "office.net", "onenote.net", "sfx.ms", "msedge.net", "img-s-msn-com.akamaized.net",
               "gvt1.com", "google.com", "googleapis.com", "mozilla.net", "adobe.com", "azureedge.net")


@rule("WCS-033", "BITS job downloading from the internet", "medium", ["T1197"],
      'BITS job from an external URL (event 59 holds the URL). Used to download payloads '
      '(bitsadmin /transfer).',
      ["jobTitle", "url", "jobOwner", "processPath"])
def r_bits(ev):
    if "Bits-Client" in g(ev, "Channel") and ev["EventID"] == 59:
        url = gl(ev, "url")
        if not url.startswith(("http://", "https://")):
            return None
        host = urlparse(url).hostname or ""
        if host.endswith(BITS_BENIGN):
            return None
        return {}


@rule("WCS-071", "Shim database or Winsock LSP installed", "medium", ["T1546.011", "T1547"],
      'Application Experience 500 (shim) or Winsock 1 (new LSP). Both load code into other '
      'processes or network traffic.', ["FixName", "ExePath", "LSPName", "Installer"])
def r_shim(ev):
    ch = g(ev, "Channel")
    if "Application-Experience/Program-Telemetry" in ch and ev["EventID"] == 500:
        return {}
    if "Winsock-WS2HELP" in ch and ev["EventID"] == 1:
        return {}


@rule("WCS-075", "MSI package installed from the internet", "medium", ["T1218.007"],
      'MsiInstaller 1040/1042, package installed directly from a URL.',
      ["Data"])
def r_msi_url(ev):
    if ev["Channel"] == "Application" and ev["EventID"] in (1040, 1042) and \
            "msiinstaller" in gl(ev, "Provider_Name") and "http" in gl(ev, "Data"):
        return {}


@rule("WCS-059", "SQL Server abuse (xp_cmdshell)", "high", ["T1505.001", "T1059.003"],
      'MSSQL 15457/15281, xp_cmdshell enabled or used. Runs OS commands from SQL.',
      ["Data"])
def r_mssql(ev):
    if ev["Channel"] == "Application" and "mssql" in gl(ev, "Provider_Name") and \
            ev["EventID"] in (15457, 15281, 33205) and "xp_cmdshell" in gl(ev, "Data"):
        return {}


# --------------------------------------------------------------------------
# 4. Process creation (Sysmon 1 / Security 4688)
# --------------------------------------------------------------------------
OFFICE = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
          "onenote.exe", "visio.exe", "eqnedt32.exe")
SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe",
          "wmic.exe", "msbuild.exe", "scriptrunner.exe", "hh.exe")
WEB_SERVERS = ("w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe",
               "php-cgi.exe", "sqlservr.exe", "java.exe")
BROWSERS = ("iexplore.exe", "chrome.exe", "firefox.exe", "msedge.exe", "opera.exe", "brave.exe",
            "flashplayer.exe", "acrord32.exe", "acrobat.exe")


@rule("WCS-040", "Office application spawned a shell or script host", "high",
      ["T1566.001", "T1204.002"],
      'Office process started a shell or script host. Usual result of a malicious macro or '
      'document exploit.')
def r_office_child(ev):
    if is_proc_creation(ev) and basename(g(ev, "ParentImage")) in OFFICE and \
            basename(g(ev, "Image")) in SHELLS:
        return {}


@rule("WCS-041", "Suspicious parent/child process pair", "medium", ["T1059"],
      'Parent/child pair not seen in normal operation.')
def r_parent_child(ev):
    if not is_proc_creation(ev):
        return None
    p, c = basename(g(ev, "ParentImage")), basename(g(ev, "Image"))
    if p in WEB_SERVERS and c in ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
                                  "net1.exe", "certutil.exe", "bitsadmin.exe"):
        return {"severity": "high", "techniques": ["T1505.003"],
                "explanation": f"{p} (web or database server) started {c}. Web shell."}
    if p == "wmiprvse.exe" and c in ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe",
                                     "mshta.exe", "regsvr32.exe"):
        return {"techniques": ["T1047"],
                "explanation": f"wmiprvse.exe started {c}. Remote WMI execution (wmic /node, Impacket wmiexec)."}
    if p == "services.exe" and c in ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe"):
        return {"techniques": ["T1569.002"],
                "explanation": f"services.exe started {c}. Service created to run one command (PsExec, Metasploit, Impacket smbexec)."}
    if p in ("mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe") and \
            c in ("powershell.exe", "pwsh.exe", "cmd.exe"):
        return {"severity": "high", "techniques": ["T1059.005", "T1218"],
                "explanation": f"{p} started {c}. Script host used as a launcher."}
    if p in ("wsmprovhost.exe", "winrshost.exe"):
        return {"techniques": ["T1021.006"],
                "explanation": f"{p} started {c}. Command run over WinRM or PowerShell Remoting."}
    if p == "spoolsv.exe" and c in ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "conhost.exe"):
        return {"severity": "high", "techniques": ["T1068"],
                "explanation": f"spoolsv.exe started {c}. Spooler exploit (PrintNightmare and similar)."}
    if p == "smss.exe" and c not in ("smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "autochk.exe",
                                     "setupcl.exe", "chkdsk.exe", "autoconv.exe"):
        return {"severity": "high", "techniques": ["T1547.001"],
                "explanation": f"smss.exe started {c}. BootExecute/SetupExecute persistence."}
    if p in BROWSERS and c in ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe",
                               "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"):
        return {"severity": "high", "techniques": ["T1189", "T1203"],
                "explanation": f"{p} (browser or PDF reader) started {c}. Possible drive-by exploit."}
    if p == "svchost.exe" and c in ("cmd.exe", "powershell.exe") and \
            "dcomlaunch" in gl(ev, "ParentCommandLine") and " /c " not in gl(ev, "CommandLine") + " ":
        return {"severity": "high", "techniques": ["T1059.003", "T1068"],
                "explanation": "svchost (DcomLaunch) started an interactive shell: likely a shell obtained by "
                               "exploiting a system service."}
    if p == "lsass.exe" and c not in ("werfault.exe", "efsui.exe"):
        return {"severity": "critical", "techniques": ["T1055"],
                "explanation": "lsass.exe started a child process: a strong sign of injected code."}
    return None


ENC_RE = re.compile(r"\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[a-z0-9+/=]{16,}", re.I)
ENC_ARG_RE = re.compile(r"\s[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+([a-z0-9+/=]{16,})", re.I)


def decode_enc(text: str) -> str | None:
    """Decoded -EncodedCommand payload (UTF-16LE Base64), or None if absent or not decodable."""
    import base64
    import binascii
    m = ENC_ARG_RE.search(" " + text)
    if not m:
        return None
    b = m.group(1)
    try:
        out = base64.b64decode(b + "=" * (-len(b) % 4), validate=False).decode("utf-16le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(c.isprintable() or c in "\r\n\t" for c in out)
    return out if out and printable / len(out) > 0.95 else None


def enc_severity(text: str) -> str:
    """Severity of an -EncodedCommand: high if the payload cannot be decoded or holds a high indicator,
    otherwise the strongest indicator in the decoded script (installers, Packer and management agents
    encode harmless scripts)."""
    dec = decode_enc(text)
    if dec is None or ENC_RE.search(" " + dec):
        return "high"
    sev = [h[0] for h in _ps_match(dec)]
    for level in ("critical", "high", "medium"):
        if level in sev:
            return "high" if level == "critical" else level
    return "low"


@rule("WCS-042", "PowerShell with an encoded command", "high", ["T1059.001", "T1027"],
      "-EncodedCommand hides the real command in Base64. Legitimate software rarely uses it; malware and "
      "frameworks (Empire, Cobalt Strike) use it all the time.")
def r_ps_encoded(ev):
    if is_proc_creation(ev) and basename(g(ev, "Image")) in ("powershell.exe", "pwsh.exe"):
        if ENC_RE.search(" " + g(ev, "CommandLine")):
            sev = enc_severity(g(ev, "CommandLine"))
            if sev != "high":
                return {"severity": sev,
                        "explanation": "Encoded PowerShell command; the decoded script has no strong attack "
                                       "indicator."}
            return {}


PS_DOWNLOAD = ("downloadstring", "downloadfile", "downloaddata", "net.webclient", "invoke-webrequest",
               "iwr ", "start-bitstransfer", "invoke-restmethod", "iex(", "iex (", "invoke-expression")


@rule("WCS-043", "PowerShell downloading and running code", "high", ["T1059.001", "T1105"],
      'PowerShell command line downloads from the web or calls Invoke-Expression (download '
      'cradle).')
def r_ps_download(ev):
    if is_proc_creation(ev):
        cl = gl(ev, "CommandLine")
        if ("powershell" in cl or "pwsh" in cl) and any_in(cl, PS_DOWNLOAD):
            return {"evidence_extra": {"match": any_in(cl, PS_DOWNLOAD)}}


# (binary, command line patterns, techniques, severity, explanation)
LOLBINS = [
    ("certutil.exe", ("urlcache", "-decode", "/decode", "-encode", "verifyctl", "-split"), ["T1105", "T1140"],
     "high", "certutil abused to download or decode files."),
    ("regsvr32.exe", ("/i:http", "-i:http", "scrobj", "/i:\\\\"), ["T1218.010"], "high",
     "regsvr32 with scrobj.dll/URL runs a remote script (Squiblydoo)."),
    ("mshta.exe", ("http", "javascript:", "vbscript:", ".hta"), ["T1218.005"], "high",
     "mshta runs an HTA or script, often downloaded from the internet."),
    ("rundll32.exe", ("javascript:", "url.dll", "shell32.dll,shellexec_rundll", "advpack", "pcwutl",
                      "setupapi", "zipfldr", "ieadvpack", "\\appdata\\", "\\temp\\", "\\users\\public"),
     ["T1218.011"], "high", "rundll32 runs a script or a DLL from an unusual location."),
    ("rundll32.exe", ("comsvcs", "minidump"), ["T1003.001"], "critical",
     "rundll32 comsvcs.dll MiniDump: dumping LSASS memory to steal credentials."),
    ("bitsadmin.exe", ("/transfer", "/addfile", "/setnotifycmdline", "/create"), ["T1197", "T1105"], "high",
     "bitsadmin downloads a file or sets a command to run after the download."),
    ("msiexec.exe", ("http", "/y", "/z"), ["T1218.007"], "high", "msiexec installs a package from a URL or registers a DLL."),
    ("installutil.exe", ("/logfile=", "/u"), ["T1218.004"], "high", "InstallUtil runs code from a .NET assembly."),
    ("regasm.exe", ("/u",), ["T1218.009"], "high", "RegAsm runs code from a .NET assembly."),
    ("regsvcs.exe", ("",), ["T1218.009"], "medium", "RegSvcs runs code from a .NET assembly."),
    ("msbuild.exe", (".xml", ".csproj", "\\temp\\", "\\appdata\\", "\\users\\"), ["T1127.001"], "high",
     "MSBuild compiles and runs inline C# from a project file."),
    ("wmic.exe", ("process call create", "/format:", "/node:", "shadowcopy delete"), ["T1047"], "high",
     "WMIC starts a process (possibly remotely) or loads an XSL script."),
    ("cmstp.exe", ("/s", "/ni", ".inf"), ["T1218.003"], "high", "CMSTP runs an INF file (UAC/AppLocker bypass)."),
    ("odbcconf.exe", ("/a", "regsvr", "-f"), ["T1218.008"], "high", "odbcconf registers and runs a DLL."),
    ("forfiles.exe", ("/c",), ["T1202"], "medium", "forfiles runs commands indirectly."),
    ("pcalua.exe", ("-a",), ["T1202"], "medium", "pcalua runs programs indirectly."),
    ("control.exe", (".cpl",), ["T1218.002"], "medium", "control.exe loads a CPL (a DLL)."),
    ("hh.exe", ("http", ".chm"), ["T1218.001"], "medium", "hh.exe opens a compiled HTML (CHM) file."),
    ("csc.exe", ("\\temp\\", "\\appdata\\"), ["T1027.004"], "medium", "csc compiles code from a temporary folder."),
    ("msxsl.exe", (".xsl", ".xml", "http"), ["T1220"], "high", "msxsl runs script hidden in an XSL stylesheet."),
    ("desktopimgdownldr.exe", ("/lockscreenurl:",), ["T1105"], "high", "desktopimgdownldr downloads a file from a URL."),
    ("vshadow.exe", ("-exec",), ["T1202"], "high", "vshadow -exec runs an arbitrary program."),
    ("wuauclt.exe", ("/runhandlercomserver", "/updatedeploymentprovider"), ["T1218"], "high",
     "wuauclt loads an arbitrary DLL (UpdateDeploymentProvider)."),
    ("esentutl.exe", ("ntds", "/vss", "sam", "webcache"), ["T1003.003"], "high",
     "esentutl copies locked databases (ntds.dit, SAM)."),
    ("ntdsutil.exe", ("ifm", "create full", "snapshot"), ["T1003.003"], "critical",
     "ntdsutil creates a copy of the Active Directory database (ntds.dit) with password hashes."),
    ("vssadmin.exe", ("create shadow",), ["T1003.003"], "high",
     'Shadow copy created. Used to copy ntds.dit or SAM.'),
    ("reg.exe", ("save hklm\\sam", "save hklm\\system", "save hklm\\security",
                 "save hkey_local_machine\\sam", "save hkey_local_machine\\security"),
     ["T1003.002"], "critical", 'SAM/SYSTEM/SECURITY hives saved for offline hash extraction.'),
    ("procdump.exe", ("lsass",), ["T1003.001"], "critical", "ProcDump dumps LSASS memory."),
    ("procdump64.exe", ("lsass",), ["T1003.001"], "critical", "ProcDump dumps LSASS memory."),
    ("sqldumper.exe", ("0x0110", "0x01100"), ["T1003.001"], "critical", "SqlDumper dumps process memory."),
    ("winrs.exe", ("-r:", "/r:", "-remote:"), ["T1021.006"], "high", "WinRS runs commands on a remote machine."),
    ("sc.exe", ("\\\\",), ["T1021.002", "T1543.003"], "high", "sc.exe creates or controls a service on a remote machine."),
    ("schtasks.exe", ("/s ",), ["T1053.005", "T1021"], "high", "schtasks creates a task on a remote machine."),
]


@rule("WCS-044", "Living-off-the-land binary abuse (LOLBin)", "high", ["T1218"],
      'Signed Windows binary run with arguments used in attacks.')
def r_lolbin(ev):
    if not is_proc_creation(ev):
        return None
    img = basename(g(ev, "Image"))
    ofn = gl(ev, "OriginalFileName")
    cl = gl(ev, "CommandLine")
    for binary, pats, tech, sev, expl in LOLBINS:
        if img == binary or ofn == binary:
            hit = any_in(cl, pats) if pats != ("",) else ""
            if hit is not None:
                return {"severity": sev, "techniques": tech, "explanation": expl,
                        "title": f"LOLBin abuse: {binary}", "evidence_extra": {"match": hit}}
    return None


@rule("WCS-045", "Program run from a suspicious folder", "low", ["T1204.002", "T1036.005"],
      'Executable run from Temp, AppData, Public, Downloads or ProgramData. These folders are '
      'user-writable. Identify the file.')
def r_susp_dir(ev):
    if is_proc_creation(ev):
        hit = any_in(gl(ev, "Image"), SUSP_DIRS)
        if hit:
            return {"evidence_extra": {"match": hit}}


# (patterns, techniques, severity, label)
TOOLS = [
    (("mimikatz", "sekurlsa::", "lsadump::", "kerberos::golden", "kerberos::ptt", "privilege::debug",
      "invoke-mimikatz", "mimilib", "mimidrv"), ["T1003.001"], "critical", "Mimikatz (credential theft)"),
    (("wce.exe", "pwdump", "gsecdump", "fgdump", "lazagne", "secretsdump", "nanodump", "pypykatz",
      "safetykatz", "sharpkatz", "dumpert", "outflank-dumpert"), ["T1003"], "critical", "credential dumping tool"),
    (("rubeus", "kekeo", "invoke-kerberoast", "asreproast", "kerberoast"), ["T1558"], "high", "Kerberos attack tool"),
    (("sharphound", "bloodhound", "adfind", "invoke-bloodhound", "powerview", "get-netuser", "get-domainuser"),
     ["T1087.002", "T1482"], "high", "Active Directory reconnaissance"),
    (("psexec", "paexec", "remcom", "csexec", "wmiexec", "smbexec", "atexec", "dcomexec", "crackmapexec",
      "invoke-smbexec", "invoke-wmiexec", "invoke-psexec"), ["T1021.002", "T1569.002"], "high",
     "lateral movement tool"),
    (("winpwnage", "akagi", "uacme", "uacbypass", "bypassuac"), ["T1548.002"], "high", "UAC bypass"),
    (("meterpreter", "cobaltstrike", "beacon.exe", "empire", "covenant", "sliver", "invoke-shellcode",
      "invoke-reflectivepeinjection"), ["T1055", "T1071"], "critical", "offensive framework"),
    ((" nc.exe ", "nc.exe -", "nc64.exe", "\\ncat.exe", "ncat.exe ", "\\plink.exe", "plink.exe ", "chisel", "ngrok",
      "\\socat.exe", "powercat"),
     ["T1572", "T1090"], "medium", "tunnelling / reverse shell"),
    (("juicypotato", "rottenpotato", "printspoofer", "roguepotato", "sweetpotato", "godpotato",
      "badpotato", "efspotato"), ["T1134.001"], "critical", "privilege escalation by token impersonation"),
]


@rule("WCS-046", "Known offensive tool", "high", ["T1588.002"],
      'Process name or command line matches a known offensive tool.')
def r_tools(ev):
    if not is_proc_creation(ev):
        return None
    blob = " " + " ".join((gl(ev, "Image"), gl(ev, "CommandLine"), gl(ev, "OriginalFileName"),
                           gl(ev, "Description"), gl(ev, "Product"))) + " "
    for pats, tech, sev, label in TOOLS:
        hit = any_in(blob, pats)
        if hit:
            return {"severity": sev, "techniques": tech, "title": f"Known offensive tool: {label}",
                    "explanation": f"Matched '{hit.strip()}' ({label}).",
                    "evidence_extra": {"match": hit.strip()}}
    return None


# (patterns, techniques, severity, short title, explanation)
SUSP_COMMANDS = [
    (("vssadmin delete shadows", "vssadmin.exe delete shadows", "shadowcopy delete", "wbadmin delete catalog",
      "wbadmin delete systemstatebackup", "recoveryenabled no", "bootstatuspolicy ignoreallfailures",
      "win32_shadowcopy", "resize shadowstorage"),
     ["T1490"], "critical", "Backups / shadow copies deleted", 'Backups or shadow copies deleted. Ransomware precursor.'),
    (("wevtutil cl", "wevtutil.exe cl", "clear-eventlog", "remove-eventlog", "wevtutil sl", "limit-eventlog"),
     ["T1070.001"], "high", "Event logs cleared", "Clearing or shrinking event logs."),
    (("set-mppreference", "add-mppreference -exclusionpath", "disablerealtimemonitoring", "sc stop windefend",
      "sc config windefend", "disableantispyware", "mpcmdrun.exe -removedefinitions",
      "net stop sysmon", "sysmon -u", "fltmc unload"),
     ["T1562.001"], "high", "Security tools disabled", "Disabling antivirus or monitoring."),
    (("netsh advfirewall set", "netsh firewall set opmode disable", "netsh advfirewall firewall add rule",
      "netsh firewall add", "set-netfirewallprofile"), ["T1562.004"], "medium", "Firewall modified",
     "Changing firewall settings."),
    (("portproxy add",), ["T1090"], "high", "Port forwarding via netsh", 'netsh port forwarding (pivoting).'),
    (("fdenytsconnections", "enable-psremoting", "winrm quickconfig"), ["T1021.001", "T1021.006"], "medium",
     "Remote access enabled", "Enabling remote access (RDP/WinRM)."),
    (("net user /add", "net1 user /add", "/add /domain", "new-localuser"), ["T1136"], "high",
     "Account created from the command line", "An account was created from the command line."),
    (("localgroup administrators", "group \"domain admins\"", "add-localgroupmember"), ["T1098"], "medium",
     "Administrators group modified", 'Administrators group changed.'),
    (("\\currentversion\\run", "\\currentversion\\runonce", "\\winlogon\" /v shell", "\\winlogon /v userinit",
      "image file execution options"), ["T1547.001", "T1546.012"], "high", "Autostart registry key written",
     'Autostart registry key written.'),
    (("schtasks /create", "schtasks.exe /create", "register-scheduledtask", "new-scheduledtask"),
     ["T1053.005"], "medium", "Scheduled task created from the command line",
     "A scheduled task was created from the command line."),
    (("sc create", "sc.exe create", "new-service"), ["T1543.003"], "medium",
     "Service created from the command line", "A service was created from the command line."),
    (("attrib +h", "attrib +s +h"), ["T1564.001"], "low", "Files hidden with attributes", "Hiding files with attributes."),
]


@rule("WCS-047", "Suspicious administrative command", "medium", ["T1059"],
      'Command often run after initial access.')
def r_susp_command(ev):
    if not is_proc_creation(ev):
        return None
    cl = re.sub(r"\s+", " ", gl(ev, "CommandLine").replace('"', ""))
    cl_q = re.sub(r"\s+", " ", gl(ev, "CommandLine"))
    parent = gl(ev, "ParentImage")
    for pats, tech, sev, title, expl in SUSP_COMMANDS:
        hit = any_in(cl, pats) or any_in(cl_q, pats)
        if hit:
            if sev in ("high", "critical") and parent.startswith(("c:\\program files\\",
                                                                  "c:\\program files (x86)\\")) \
                    and basename(parent) not in ("pwsh.exe", "powershell.exe", "cmd.exe", "python.exe",
                                                 "pythonw.exe", "wscript.exe", "cscript.exe", "bash.exe",
                                                 "git-bash.exe", "node.exe", "java.exe", "javaw.exe"):
                # started directly by installed software (e.g. Deep Freeze sets bcdedit boot options), not by
                # a shell or script host
                sev = "medium"
            return {"severity": sev, "techniques": tech, "explanation": expl,
                    "title": f"Suspicious command: {title}", "evidence_extra": {"match": hit}}
    return None


AUTOELEVATE = ("fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe", "slui.exe",
               "wsreset.exe", "cmstp.exe", "changepk.exe", "dccw.exe", "perfmon.exe", "mmc.exe",
               "sysprep.exe", "pkgmgr.exe", "consent.exe", "osk.exe", "migwiz.exe", "cliconfg.exe")


@rule("WCS-048", "UAC bypass through an auto-elevated program", "high", ["T1548.002"],
      'Auto-elevating binary (fodhelper, eventvwr, sdclt) started a shell or unknown program. '
      'UAC bypass.')
def r_uac(ev):
    if is_proc_creation(ev):
        p, c = basename(g(ev, "ParentImage")), basename(g(ev, "Image"))
        if p in AUTOELEVATE and p != c and c not in ("werfault.exe", "conhost.exe", "mmc.exe", "dllhost.exe",
                                                       "mscorsvw.exe", "control.exe", "slui.exe"):
            return {}


# file description in the PE header -> expected file name (for binaries without OriginalFileName)
KNOWN_BINARIES = {
    "microsoft(c) register server": "regsvr32.exe", "windows command processor": "cmd.exe",
    "windows powershell": "powershell.exe", "windows host process (rundll32)": "rundll32.exe",
    "microsoft (r) html application host": "mshta.exe", "certutil.exe": "certutil.exe",
    "microsoft ® console based script host": "cscript.exe", "microsoft ® windows based script host": "wscript.exe",
    "execute processes remotely": "psexec.exe", "bitsadmin": "bitsadmin.exe",
}


# binaries that attackers copy under another name (LOLBins, shells, admin and dump tools)
MASQ_TARGETS = {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
                "cscript.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
                "regsvcs.exe", "cmstp.exe", "wmic.exe", "psexec.exe", "psexec64.exe", "procdump.exe",
                "procdump64.exe", "net.exe", "net1.exe", "schtasks.exe", "sc.exe", "reg.exe", "vssadmin.exe",
                "ntdsutil.exe", "nltest.exe", "whoami.exe", "at.exe", "wevtutil.exe", "bcdedit.exe", "csc.exe",
                "odbcconf.exe", "msiexec.exe", "hh.exe", "forfiles.exe", "esentutl.exe", "expand.exe",
                "makecab.exe", "diskshadow.exe", "ftp.exe", "curl.exe", "tar.exe", "7z.exe", "7za.exe",
                "rar.exe", "winrar.exe", "anydesk.exe", "teamviewer.exe", "nc.exe", "plink.exe", "mimikatz.exe",
                "rclone.exe", "adfind.exe", "taskkill.exe", "netsh.exe", "conhost.exe", "svchost.exe",
                "lsass.exe", "explorer.exe", "winlogon.exe", "csrss.exe", "services.exe", "smss.exe",
                "taskhost.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe", "wininit.exe"}


@rule("WCS-050", "Renamed system program (masquerading)", "high", ["T1036.003"],
      'OriginalFileName in the PE header does not match the file name on disk. Renamed tool or '
      'binary posing as a system file.')
def r_masquerade(ev):
    if not is_proc_creation(ev) or ev["Channel"] != SYSMON:
        return None
    img = basename(g(ev, "Image"))
    ofn = gl(ev, "OriginalFileName").replace(".mui", "")
    desc = gl(ev, "Description")
    expected = None
    if ofn and ofn not in ("?", "-") and "microsoft" in gl(ev, "Company"):
        expected = ofn
    elif desc in KNOWN_BINARIES:
        expected = KNOWN_BINARIES[desc]
    if not expected or not expected.endswith(".exe"):
        return None
    if expected not in MASQ_TARGETS:
        return None  # e.g. electron.exe -> code.exe, vendor renames; not interesting
    if img == expected or img.replace(".exe", "") == expected.replace(".exe", ""):
        return None
    if expected in ("werfault.exe", "conhost.exe", "dllhost.exe") and img.startswith(expected[:4]):
        return None
    return {"evidence_extra": {"expected_name": expected},
            "explanation": f"'{img}' is '{expected}' renamed."}


@rule("WCS-077", "Event Log service crash (WerFault)", "high", ["T1562.002"],
      'WerFault.exe ran for the EventLog service process. The service crashed.')
def r_eventlog_crash(ev):
    if is_proc_creation(ev) and basename(g(ev, "Image")) == "werfault.exe" and \
            "-s eventlog" in gl(ev, "ParentCommandLine"):
        return {}


# --------------------------------------------------------------------------
# 5. Sysmon: memory, registry, files, pipes, network, drivers
# --------------------------------------------------------------------------
LSASS_BENIGN_SRC = ("\\wmiprvse.exe", "\\msmpeng.exe", "\\svchost.exe", "\\csrss.exe", "\\wininit.exe",
                    "\\vmtoolsd.exe", "\\mrt.exe", "\\lsm.exe", "\\taskmgr.exe", "\\sysmon.exe",
                    "\\sysmon64.exe", "\\wmiadap.exe", "\\searchindexer.exe", "\\services.exe")
LSASS_ADMIN_TOOLS = ("procexp.exe", "procexp64.exe", "procexp64a.exe", "taskmgr.exe", "perfmon.exe",
                     "resmon.exe", "processhacker.exe", "systeminformer.exe")
LSASS_SUSP_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff", "0x1f1fff",
                     "0x1f0fff", "0x40", "0x1418", "0x1f2fff", "0x1fff", "0x10", "0x1000", "0x1400"}


@rule("WCS-060", "LSASS memory access (credential theft)", "critical", ["T1003.001"],
      'Sysmon 10, lsass.exe opened with memory read rights. Used by mimikatz, procdump and '
      'comsvcs to dump credentials.',
      ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "SourceUser"])
def r_lsass(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 10 and gl(ev, "TargetImage").endswith("\\lsass.exe"):
        if gl(ev, "SourceImage").endswith(LSASS_BENIGN_SRC):
            return None
        if gl(ev, "GrantedAccess") in LSASS_SUSP_ACCESS:
            ct = gl(ev, "CallTrace")
            src = gl(ev, "SourceImage")
            # 32-bit programs always show UNKNOWN frames (WOW64 thunks); only count UNKNOWN as unbacked code
            # when the trace is not a WOW64 one
            unbacked = "unknown" in ct and "wow64" not in ct
            if unbacked or "dbghelp" in ct or "dbgcore" in ct or "comsvcs" in ct:
                return {"explanation": 'Sysmon 10, lsass.exe memory read. CallTrace contains dbghelp/dbgcore (MiniDump) or '
                                       'unbacked code.'}
            # Installed software (AV, updaters, installers) opens lsass routinely; without a dump-style
            # call trace it is a weak signal.
            if src.startswith(("c:\\program files", "c:\\windows\\")) or basename(src) in LSASS_ADMIN_TOOLS:
                return {"severity": "medium",
                        "explanation": 'Sysmon 10, lsass.exe opened with memory read rights by installed software. '
                                       'No dump-style call trace.'}
            if gl(ev, "GrantedAccess") in ("0x1010", "0x1410", "0x1438", "0x143a", "0x40"):
                return {}  # mimikatz-style access mask from a non-installed program
            return {"severity": "high"}
    return None


@rule("WCS-051", "LSASS process access (Security audit)", "high", ["T1003.001"],
      '4656/4663, lsass.exe opened with memory read rights. Main credential dumping signal when '
      'Sysmon is absent.',
      ["ProcessName", "ObjectName", "AccessMask", "SubjectUserName"])
def r_lsass_sec(ev):
    if ev["Channel"] == "Security" and ev["EventID"] in (4656, 4663) and \
            gl(ev, "ObjectName").endswith("\\lsass.exe"):
        pn = gl(ev, "ProcessName")
        if pn.endswith(LSASS_BENIGN_SRC) or pn.endswith(("\\lsass.exe", "\\mrt.exe")):
            return None
        if gl(ev, "AccessMask") in ("0x10", "0x1010", "0x1410", "0x1fffff", "0x1438", "0x143a", "0x40"):
            return {}


@rule("WCS-072", "SilentProcessExit abused to dump LSASS", "critical", ["T1003.001"],
      'Application 3001 (ProcessExitMonitor), dump written when lsass.exe exited. '
      'LsassSilentProcessExit technique.', ["param1", "param2"])
def r_silentexit(ev):
    if ev["Channel"] == "Application" and ev["EventID"] == 3001 and "lsass" in gl(ev, "param1"):
        return {}


@rule("WCS-052", "Process memory accessed from unbacked code", "medium", ["T1055"],
      'Sysmon 10, CallTrace contains UNKNOWN (code not backed by a file). Seen with injected '
      'shellcode.',
      ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace"])
def r_unknown_calltrace(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 10:
        if gl(ev, "TargetImage").endswith("\\lsass.exe"):
            return None  # handled by WCS-060
        if "unknown(" in gl(ev, "CallTrace"):
            src, tgt = gl(ev, "SourceImage"), gl(ev, "TargetImage")
            if src == tgt:
                return None  # JIT runtimes (Electron, .NET, browsers) open themselves from unbacked code
            if any_in(src, SUSP_DIRS) and not src.startswith("c:\\program files"):
                return {"severity": "high"}
            return {}
        if gl(ev, "GrantedAccess") in ("0x1fffff", "0x147a", "0x1f3fff", "0x143a") and \
                any_in(gl(ev, "SourceImage"), SUSP_DIRS):
            return {}


@rule("WCS-061", "Remote thread created in another process (code injection)", "high", ["T1055"],
      'Sysmon 8, thread created in another process. Code injection (Meterpreter, Cobalt Strike, '
      'mimikatz).',
      ["SourceImage", "TargetImage", "StartAddress", "StartModule", "StartFunction"])
def r_remote_thread(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 8:
        if gl(ev, "SourceImage").endswith(("\\csrss.exe", "\\wininit.exe", "\\services.exe", "\\vmtoolsd.exe",
                                           "\\msmpeng.exe")):
            return None
        if gl(ev, "StartFunction") == "ctrlroutine":
            return None
        src = gl(ev, "SourceImage")
        if any_in(src, SUSP_DIRS) or gl(ev, "StartModule") in ("", "-") or \
                gl(ev, "TargetImage").endswith(("\\lsass.exe", "\\winlogon.exe")):
            return {}
        return {"severity": "medium",
                "explanation": 'Sysmon 8, remote thread from an installed program (AV, browsers and system '
                               'services do this). Weak signal on its own.'}


# (registry key patterns, techniques, explanation)
REG_PERSIST = [
    (("\\currentversion\\run\\", "\\currentversion\\runonce\\", "\\currentversion\\runonceex\\",
      "\\policies\\explorer\\run\\", "\\currentversion\\runservices"), ["T1547.001"],
     "Run/RunOnce autostart key: the program starts at logon."),
    (("\\winlogon\\shell", "\\winlogon\\userinit", "\\winlogon\\notify", "\\winlogon\\taskman"),
     ["T1547.004"], "Winlogon Shell/Userinit: runs at logon."),
    (("\\image file execution options\\",), ["T1546.012"],
     "Image File Execution Options (Debugger/GlobalFlag): hijacks program start."),
    (("\\silentprocessexit\\",), ["T1546.012"], "SilentProcessExit: runs when a process exits."),
    (("\\appinit_dlls", "\\loadappinit_dlls"), ["T1546.010"], "AppInit_DLLs: DLL loaded into every process."),
    (("\\environment\\userinitmprlogonscript",), ["T1037.001"], "Logon script set through the registry."),
    (("\\shell\\open\\command", "\\shell\\runas\\command"), ["T1548.002"],
     'File association hijack (ms-settings, mscfile, exefile). UAC bypass.'),
    (("\\inprocserver32", "\\localserver32", "\\treatas"), ["T1546.015"], "COM hijacking."),
    (("\\control\\lsa\\security packages", "\\control\\lsa\\authentication packages",
      "\\control\\lsa\\notification packages", "\\lsa\\runasppl", "\\control\\securityproviders\\"),
     ["T1547.002", "T1547.005"], "LSA packages: DLLs loaded into LSASS."),
    (("\\wdigest\\uselogoncredential",), ["T1112", "T1003.001"],
     "WDigest UseLogonCredential: forces plaintext passwords to be kept in memory."),
    (("\\services\\",), ["T1543.003"], "Service configuration changed (ImagePath/ServiceDll)."),
    (("\\terminal server\\fdenytsconnections", "\\terminal server\\winstations\\rdp-tcp\\portnumber"),
     ["T1021.001"], "RDP enabled or its port changed."),
    (("\\windows defender\\", "\\microsoft antimalware\\"), ["T1562.001"], "Defender settings changed."),
    (("\\print\\monitors\\", "\\netsh\\", "\\currentversion\\explorer\\shell folders\\startup",
      "\\microsoft\\office\\", "\\office test\\special\\perf"), ["T1547"], "Other persistence mechanism."),
]


# processes that write autostart keys as part of normal servicing
REG_TRUSTED_WRITERS = ("\\msiexec.exe", "\\trustedinstaller.exe", "\\tiworker.exe", "\\officeclicktorun.exe",
                       "\\musnotification.exe", "\\usoclient.exe", "\\wuauclt.exe", "\\compattelrunner.exe")
# writers that make an autostart change suspicious by themselves
REG_SUSP_WRITERS = ("reg.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                    "rundll32.exe", "regsvr32.exe", "wmic.exe", "regedit.exe")


@rule("WCS-062", "Registry persistence key modified", "high", ["T1547.001"],
      'Sysmon 12/13/14, autostart registry location changed.',
      ["Image", "EventType", "TargetObject", "Details"])
def r_registry(ev):
    if not (ev["Channel"] == SYSMON and ev["EventID"] in (12, 13, 14)):
        return None
    t = gl(ev, "TargetObject") + "\\"
    img = gl(ev, "Image")
    for pats, tech, expl in REG_PERSIST:
        hit = any_in(t, pats)
        if not hit:
            continue
        sev = "high"
        if hit == "\\services\\":
            if not t.rstrip("\\").endswith(("\\imagepath", "\\servicedll", "\\failurecommand")):
                return None
            if img.endswith(("\\services.exe", "\\msiexec.exe", "\\trustedinstaller.exe", "\\tiworker.exe")):
                return None
            sev = "medium"
        if hit in ("\\inprocserver32", "\\localserver32", "\\treatas"):
            if "hkcu" not in t and "\\users\\" not in t and "_classes" not in t:
                return None
            sev = "medium"
        if hit in ("\\shell\\open\\command", "\\shell\\runas\\command") and \
                not any_in(t, ("ms-settings", "mscfile", "exefile", "folder\\", "launcher.systemsettings",
                               "\\appx", "classes\\")):
            return None
        if ev["EventID"] == 12 and gl(ev, "EventType") == "deletekey":
            sev = "low"
        if "\\clicktorun\\" in t or img.endswith(REG_TRUSTED_WRITERS):
            return None
        if sev == "high" and not any_in(img, SUSP_DIRS) and basename(img) not in REG_SUSP_WRITERS:
            sev = "medium"  # installed program registering itself
        return {"severity": sev, "techniques": tech, "explanation": expl, "evidence_extra": {"match": hit}}
    return None


@rule("WCS-074", "Defenses weakened through the registry", "high", ["T1562.001"],
      'Sysmon 12/13, registry change that disables UAC or PowerShell logging, alters Language '
      'Mode or Execution Policy, or clears MRU lists.', ["Image", "TargetObject", "Details"])
def r_reg_defense(ev):
    if not (ev["Channel"] == SYSMON and ev["EventID"] in (12, 13, 14)):
        return None
    t = gl(ev, "TargetObject")
    d = gl(ev, "Details")
    zero = d.startswith("dword (0x00000000)")
    deleted = ev["EventID"] == 12 and "delete" in gl(ev, "EventType")
    # (key pattern, condition, explanation, techniques)
    checks = [
        ("\\enablelua", zero, "UAC disabled (EnableLUA=0).", ["T1548.002"]),
        ("\\consentpromptbehavioradmin", zero, "UAC set to elevate without prompting.", ["T1548.002"]),
        ("\\enablescriptblocklogging", zero, "PowerShell Script Block Logging disabled.", ["T1562.002"]),
        ("\\enablemodulelogging", zero, "PowerShell Module Logging disabled.", ["T1562.002"]),
        ("__pslockdownpolicy", True, "PowerShell Constrained Language Mode changed.", ["T1562.001"]),
        ("\\executionpolicy", bool(any_in(d, ("bypass", "unrestricted"))),
         "PowerShell Execution Policy set to Bypass/Unrestricted.", ["T1562.001"]),
        ("\\runmru", deleted, "Run command history (MRU) deleted.", ["T1070"]),
        ("\\typedpaths", deleted, "Explorer history (TypedPaths) deleted.", ["T1070"]),
        ("\\lanmanserver\\shares\\", True, "Network share added.", ["T1021.002", "T1135"]),
        ("\\nullsessionpipes", True, "NullSessionPipes changed (anonymous pipe access).", ["T1021.002"]),
        ("\\user shell folders\\startup", True, "Startup folder redirected.", ["T1547.001"]),
        ("\\currentversion\\group policy\\", ("pending" in t or "gpext" in t) and "\\group policy\\status\\" not in t
         and not gl(ev, "Image").endswith("\\svchost.exe"), "Pending GPO changed.", ["T1484.001"]),
        ("\\session manager\\bootexecute", True, "BootExecute: runs at boot.", ["T1547.001"]),
        ("\\session manager\\setupexecute", True, "SetupExecute: runs at boot.", ["T1547.001"]),
        ("\\sam\\domains\\account\\users\\names\\", True, "Local account created (SAM write).", ["T1136.001"]),
        ("\\sam\\domains\\account\\users\\000001f5", True, "Guest account changed in SAM (RID hijacking).", ["T1098"]),
        ("\\uscheduler", "cmd" in d or "powershell" in d or ".exe" in d, "UScheduler abuse (CVE-2020-1313).",
         ["T1068"]),
        ("\\portproxy\\", True, "Port forwarding (netsh portproxy).", ["T1090"]),
        ("\\directoryserviceextpt", True, "DLL loaded into LSASS through NTDS DirectoryServiceExtPt.", ["T1547.008"]),
    ]
    for key, cond, expl, tech in checks:
        if key in t and cond:
            sev = "high"
            if key == "\\sam\\domains\\account\\users\\names\\":
                if t.rstrip("\\").endswith("$") or "$\\" in t:
                    expl, tech = "Hidden local account created (name ends in '$').", ["T1564.002", "T1136.001"]
                else:
                    sev = "medium"
            return {"severity": sev, "techniques": tech, "explanation": expl,
                    "title": f"Registry: {expl.rstrip('.')}"}


@rule("WCS-063", "File created in the Startup folder", "high", ["T1547.001"],
      'Sysmon 11, file written to a Startup folder. Runs at every logon.', ["Image", "TargetFilename"])
def r_startup(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 11 and "\\start menu\\programs\\startup\\" in gl(ev, "TargetFilename"):
        return {}


SUSP_DROP_EXT = (".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".scr", ".sct", ".jse")


@rule("WCS-064", "Office app or script host wrote an executable", "high", ["T1105", "T1204.002"],
      'Sysmon 11, Office process or script host wrote an executable or script. Payload drop '
      'from a malicious document.', ["Image", "TargetFilename"])
def r_drop(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 11:
        img = basename(g(ev, "Image"))
        if img in OFFICE + ("mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
                            "regsvr32.exe") and gl(ev, "TargetFilename").endswith(SUSP_DROP_EXT):
            return {}


SUSP_PIPES = [
    (("\\psexesvc", "\\paexec", "\\remcom", "\\csexec", "-stdin", "-stdout", "-stderr", "\\kekeo",
      "\\remshell"), ["T1021.002", "T1569.002"], "high",
     "Pipe used by PsExec/PAExec/RemCom-style tools: remote command execution."),
    (("\\msagent_", "\\msse-", "\\postex_", "\\status_", "\\mojo.5688.8052", "\\interprocess_",
      "\\lsarpc_", "\\samr_", "\\netlogon_", "\\srvsvc_", "\\wkssvc_", "\\spoolss_", "\\win_svc",
      "\\dce_3d", "\\demoagent"), ["T1071", "T1055"], "critical",
     "Named pipe typical of Cobalt Strike / Meterpreter."),
    (("\\lsadump", "\\cachedump", "\\wceservicepipe", "\\gsecdump"), ["T1003"], "critical",
     "Pipe used by a credential dumping tool."),
    (("\\winsession", "\\atctl", "\\userpipe", "\\iehelper", "\\sdlrpc", "\\comnap"), ["T1071"], "high",
     "Pipe used by known malware."),
]


@rule("WCS-065", "Suspicious named pipe", "high", ["T1021.002"],
      'Sysmon 17/18, named pipe matching a known tool.',
      ["Image", "PipeName", "EventType"])
def r_pipe(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] in (17, 18):
        p = gl(ev, "PipeName")
        for pats, tech, sev, expl in SUSP_PIPES:
            if any_in(p, pats):
                return {"severity": sev, "techniques": tech, "explanation": expl}


NET_LOLBINS = ("rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe",
               "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "wscript.exe", "cscript.exe",
               "notepad.exe", "calc.exe", "odbcconf.exe", "msiexec.exe", "hh.exe")


def _private_ip(ip: str) -> bool:
    return ip.startswith(("10.", "192.168.", "127.", "169.254.", "::1", "fe80", "0:0:0:0")) or \
        bool(re.match(r"172\.(1[6-9]|2\d|3[01])\.", ip))


@rule("WCS-066", "Network connection from a system utility", "medium", ["T1218", "T1105"],
      'Sysmon 3, network connection from a binary that normally has none (rundll32, regsvr32, '
      'mshta, notepad). Payload download or C2.',
      ["Image", "DestinationIp", "DestinationPort", "DestinationHostname", "User"])
def r_net(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 3 and basename(g(ev, "Image")) in NET_LOLBINS:
        return {"severity": "medium" if _private_ip(g(ev, "DestinationIp")) else "high"}


@rule("WCS-067", "Unsigned driver loaded", "high", ["T1543.003", "T1014"],
      'Sysmon 6, unsigned driver loaded. Rootkits and BYOVD EDR killers.', ["ImageLoaded", "Signed", "Signature", "SignatureStatus"])
def r_driver(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 6:
        if gl(ev, "Signed") == "false" or gl(ev, "SignatureStatus") not in ("valid", ""):
            return {}


@rule("WCS-068", "Process image tampering (process hollowing)", "high", ["T1055.012"],
      'Sysmon 25, process image in memory differs from the file (hollowing, herpaderping).',
      ["Image", "Type"])
def r_tamper(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 25:
        img = gl(ev, "Image")
        if any_in(img, SUSP_DIRS) or img in ("", "<unknown process>"):
            return {}
        return {"severity": "medium",
                "explanation": 'Sysmon 25 on an installed program. AV products and conhost/wmiadap trigger this '
                               'routinely; weak signal on its own.'}


@rule("WCS-069", "Alternate data stream (ADS) created", "medium", ["T1564.004"],
      'Sysmon 15, alternate data stream created (not Zone.Identifier).',
      ["Image", "TargetFilename", "Hash"])
def r_ads(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 15 and not gl(ev, "TargetFilename").endswith(":zone.identifier"):
        return {}


@rule("WCS-070", "Suspicious DLL load", "medium", ["T1574.002"],
      'Sysmon 7, unsigned DLL loaded from a user-writable folder.',
      ["Image", "ImageLoaded", "Signed", "Signature"])
def r_imageload(ev):
    if ev["Channel"] == SYSMON and ev["EventID"] == 7:
        il = gl(ev, "ImageLoaded")
        img = basename(g(ev, "Image"))
        if il.endswith(("\\dbghelp.dll", "\\dbgcore.dll")) and img in ("rundll32.exe", "powershell.exe",
                                                                       "cmd.exe", "wmic.exe", "regsvr32.exe"):
            return {"severity": "high", "techniques": ["T1003.001"],
                    "explanation": f"{img} loaded {basename(il)} (memory dump library)."}
        if il.endswith(".dll") and any_in(il, ("\\appdata\\local\\temp\\", "\\users\\public\\",
                                               "\\windows\\temp\\")) and gl(ev, "Signed") == "false":
            return {}


# --------------------------------------------------------------------------
# 6. PowerShell Script Block Logging (4104) and the classic PowerShell log
# --------------------------------------------------------------------------
# (severity, techniques, label, patterns)
PS_GROUPS = [
    ("critical", ["T1003.001"], "Mimikatz / credential theft in PowerShell",
     ("invoke-mimikatz", "sekurlsa::", "lsadump::", "kerberos::", "dumpcreds", "get-gpppassword",
      "out-minidump", "invoke-ninjacopy", "get-vaultcredential", "minidumpwritedump",
      "get-process lsass", "windowserrorreporting")),
    ("high", ["T1562.001"], "AMSI bypass (script antivirus scanning)",
     ("amsiutils", "amsiinitfailed", "amsiscanbuffer", "amsicontext", "amsi.dll")),
    ("high", ["T1620", "T1055"], "Code loaded directly into memory",
     ("reflection.assembly]::load", "virtualalloc", "getdelegateforfunctionpointer", "createthread",
      "writeprocessmemory", "invoke-shellcode", "invoke-reflectivepeinjection",
      "[system.runtime.interopservices.marshal]", "kernel32.dll", "definedynamicassembly")),
    ("high", ["T1087.002", "T1558.003"], "Offensive PowerShell module (PowerView, PowerUp, Empire...)",
     ("invoke-kerberoast", "get-netuser", "get-domainuser", "get-netcomputer", "get-domaincomputer",
      "invoke-sharefinder", "invoke-userhunter", "invoke-bloodhound", "get-netgroupmember", "find-localadminaccess",
      "invoke-allchecks", "invoke-privesccheck", "invoke-smbexec", "invoke-wmiexec", "invoke-thehash",
      "invoke-psexec", "invoke-dcsync", "powersploit", "empire", "invoke-portscan", "get-keystrokes",
      "invoke-tokenmanipulation", "invoke-runas", "invoke-powershelltcp", "powercat")),
    ("high", ["T1059.001", "T1105"], "Downloading and running code from the internet",
     ("downloadstring(", "downloadfile(", "downloaddata(", "net.webclient", "start-bitstransfer")),
    ("medium", ["T1027"], "Encoded or compressed content",
     ("frombase64string", "io.compression.gzipstream", "io.compression.deflatestream", "-bxor", "[char[]]")),
    ("medium", ["T1562.001"], "Disabling protection",
     ("set-mppreference", "disablerealtimemonitoring", "add-mppreference", "-exclusionpath")),
    ("low", ["T1059.001"], "Dynamic code execution (Invoke-Expression)",
     ("invoke-expression", "iex(", "iex (", "| iex", "|iex")),
]


def _ps_match(text: str):
    t = text.lower()
    hits = []
    for sev, tech, label, pats in PS_GROUPS:
        h = any_in(t, pats)
        if h:
            hits.append((sev, tech, label, h))
    return hits


@rule("WCS-080", "Suspicious PowerShell script", "medium", ["T1059.001"],
      '4104 script block with attack indicators.',
      ["ScriptBlockText", "Path", "ScriptBlockId"])
def r_ps_block(ev):
    if ev["Channel"] == PS_OP and ev["EventID"] == 4104:
        hits = _ps_match(g(ev, "ScriptBlockText"))
        if hits:
            top = max(hits, key=lambda h: sev_rank(h[0]))
            return {"severity": top[0], "techniques": sorted({t for h in hits for t in h[1]}),
                    "title": f"PowerShell script: {top[2]}",
                    "explanation": "PowerShell 4104, found: " + "; ".join(f"{h[2]} ('{h[3]}')" for h in hits),
                    "evidence_extra": {"match": [h[3] for h in hits]}}


@rule("WCS-081", "Suspicious PowerShell start (classic log)", "medium", ["T1059.001"],
      'Windows PowerShell 400/800 or 4103 with a suspicious command.',
      ["Data", "HostApplication", "Payload", "ContextInfo"])
def r_ps_classic(ev):
    if (ev["Channel"] == PS_CLASSIC and ev["EventID"] in (400, 403, 600, 800)) or \
            (ev["Channel"] == PS_OP and ev["EventID"] == 4103):
        text = " ".join(g(ev, k) for k in ("Data", "Payload", "ContextInfo", "HostApplication"))
        hits = _ps_match(text)
        if ENC_RE.search(" " + text):
            hits.append((enc_severity(text), ["T1027"], "Encoded command (-EncodedCommand)", "-enc"))
        hits = [h for h in hits if h[0] != "low"]
        if hits:
            top = max(hits, key=lambda h: sev_rank(h[0]))
            return {"severity": top[0], "techniques": sorted({t for h in hits for t in h[1]} | {"T1059.001"}),
                    "title": f"PowerShell: {top[2]}",
                    "explanation": "Classic PowerShell log, found: " +
                                   "; ".join(f"{h[2]} ('{h[3]}')" for h in hits)}


# --------------------------------------------------------------------------
# 7. Network shares, RPC, RDP, WinRM
# --------------------------------------------------------------------------
@rule("WCS-090", "Remote access to admin interfaces over SMB", "high", ["T1021.002"],
      '5145, svcctl/atsvc/winreg pipe opened over IPC$, or executable written to ADMIN$/C$. '
      'Remote service or task creation (PsExec, Impacket).',
      ["ShareName", "RelativeTargetName", "SubjectUserName", "IpAddress", "AccessList"])
def r_smb(ev):
    if ev["Channel"] == "Security" and ev["EventID"] == 5145:
        share = gl(ev, "ShareName")
        tgt = gl(ev, "RelativeTargetName")
        if share.endswith("ipc$") and tgt in ("svcctl", "atsvc", "winreg"):
            tech = {"svcctl": ["T1021.002", "T1569.002"], "atsvc": ["T1021.002", "T1053.002"],
                    "winreg": ["T1021.002", "T1112"]}[tgt]
            return {"techniques": tech,
                    "explanation": f"Remote client opened the '{tgt}' pipe over IPC$. Remote service, task or registry management."}
        if share.endswith(("admin$", "c$")) and tgt.endswith((".exe", ".dll", ".bat", ".ps1", ".vbs")) \
                and "%%4417" in g(ev, "AccessList"):
            return {"techniques": ["T1021.002", "T1570"],
                    "explanation": 'Executable written to ADMIN$ or C$.'}


COERCE_RPC = {
    "c681d488-d850-11d0-8c52-00c04fd90f7e": "EFSRPC (PetitPotam)",
    "df1941c5-fe89-4e79-bf10-463657acf44d": "EFSRPC (PetitPotam)",
    "12345778-1234-abcd-ef00-0123456789ab": "LSARPC",
    "12345678-1234-abcd-ef00-0123456789ab": "MS-RPRN (PrinterBug)",
    "4fc742e0-4a10-11cf-8273-00aa004ae673": "MS-DFSNM (DFSCoerce)",
}


@rule("WCS-073", "Forced authentication over RPC (PetitPotam/PrinterBug)", "high", ["T1187"],
      'RPC interface used for authentication coercion and NTLM relay (PetitPotam, PrinterBug, '
      'DFSCoerce).',
      ["InterfaceUuid", "ProcNum", "NetworkAddress", "Endpoint", "RelativeTargetName", "IpAddress"])
def r_coerce(ev):
    iu = gl(ev, "InterfaceUuid").strip("{}")
    if iu in COERCE_RPC and g(ev, "NetworkAddress") not in ("", "NULL", "127.0.0.1"):
        if iu.startswith("12345778") and g(ev, "ProcNum") not in ("0", "4"):
            return None
        return {"explanation": f"Remote RPC call to {COERCE_RPC[iu]}, procedure {g(ev, 'ProcNum')}. Authentication coercion."}
    if ev["Channel"] == "Security" and ev["EventID"] == 5145 and gl(ev, "ShareName").endswith("ipc$") \
            and gl(ev, "RelativeTargetName") in ("spoolss", "efsrpc", "netdfs"):
        return {"explanation": f"Remote access to the '{g(ev, 'RelativeTargetName')}' pipe over IPC$. PrinterBug/PetitPotam coercion."}


@rule("WCS-091", "RDP connection from localhost (tunnelling)", "high", ["T1572"],
      'RDP session from 127.0.0.1. Tunnelled connection (ssh, plink, chisel).',
      ["ClientIP", "Param3", "IpAddress", "param3"])
def r_rdp_tunnel(ev):
    ch = g(ev, "Channel")
    if "TerminalServices-RemoteConnectionManager" in ch and ev["EventID"] == 1149:
        if g(ev, "Param3") in ("127.0.0.1", "::1") or g(ev, "param3") in ("127.0.0.1", "::1"):
            return {}
    if "RdpCoreTS" in ch and ev["EventID"] == 131:
        if "127.0.0.1" in g(ev, "ClientIP") or "[::1]" in g(ev, "ClientIP"):
            return {}


@rule("WCS-058", "Remote PowerShell / WinRM session", "medium", ["T1021.006"],
      'WinRM 91/169, remote PowerShell session. Confirm it is expected administration.', ["username", "authenticationMechanism", "resourceUri"])
def r_winrm(ev):
    if ev["Channel"] == "Microsoft-Windows-WinRM/Operational" and ev["EventID"] in (91, 169):
        return {}


# --------------------------------------------------------------------------
# Aggregation rules
# --------------------------------------------------------------------------
class Aggregator:
    def feed(self, ev):  # pragma: no cover - interface
        ...

    def finish(self) -> list[Finding]:  # pragma: no cover - interface
        return []


class BruteForce(Aggregator):
    'Many failed logons in a short window (4625/4771/4776, MSSQL 18456).'
    WINDOW = timedelta(minutes=10)
    THRESHOLD = 10        # failures on one account
    SPRAY_USERS = 5       # distinct accounts from one source

    def __init__(self):
        self.by_user = defaultdict(deque)
        self.by_src = defaultdict(list)
        self.fired_user = {}
        self.spray = {}

    def feed(self, ev):
        if ev["Channel"] == "Application" and ev["EventID"] == 18456:
            data = g(ev, "Data")
            self._failed(ev, (data.split("\n") or ["?"])[0].lower(),
                         (re.findall(r"CLIENT: ([^\]]+)", data) or ["?"])[0])
            return
        if ev["Channel"] != "Security":
            return
        failed = ev["EventID"] == 4625 or (ev["EventID"] in (4771, 4776) and g(ev, "Status") not in ("", "0x0"))
        if failed:
            self._failed(ev, gl(ev, "TargetUserName"),
                         g(ev, "IpAddress") or g(ev, "Workstation") or g(ev, "WorkstationName") or "?")

    def _failed(self, ev, user, src):
        t = parse_time(ev["TimeCreated"])
        if not t:
            return
        key = (ev["Computer"], user)
        dq = self.by_user[key]
        dq.append((t, ev))
        while dq and t - dq[0][0] > self.WINDOW:
            dq.popleft()
        if len(dq) >= self.THRESHOLD:
            prev = self.fired_user.get(key)
            if not prev or len(dq) > prev[0]:
                self.fired_user[key] = (len(dq), dq[0][1], ev, src)
        skey = (ev["Computer"], src)
        recent = [x for x in self.by_src[skey] if t - x[0] <= self.WINDOW] + [(t, user, ev)]
        self.by_src[skey] = recent
        users = {x[1] for x in recent}
        if len(users) >= self.SPRAY_USERS:
            prev = self.spray.get(skey)
            if not prev or len(users) > prev[0]:
                self.spray[skey] = (len(users), recent[0][2], ev, sorted(users))

    def finish(self):
        out = []
        for (comp, user), (n, first, last, src) in self.fired_user.items():
            out.append(Finding(
                "WCS-001", "Password guessing (brute force)", "high", ["T1110.001"],
                f"{n} failed logons for '{user}' within 10 minutes from {src}. Password guessing.",
                "builtin", first["TimeCreated"], comp, first["_file"], first["EventRecordID"],
                {"TargetUserName": user, "count": n, "source": src, "last": last["TimeCreated"]}))
        for (comp, src), (n, first, last, users) in self.spray.items():
            out.append(Finding(
                "WCS-002", "Password spraying (one password, many accounts)", "high", ["T1110.003"],
                f"{n} accounts failed to log on from {src} within 10 minutes. Password spraying: one password tried against many accounts.",
                "builtin", first["TimeCreated"], comp, first["_file"], first["EventRecordID"],
                {"source": src, "distinct_users": n, "users": users[:20], "last": last["TimeCreated"]}))
        return out


RECON = {
    "whoami.exe": "T1033", "systeminfo.exe": "T1082", "ipconfig.exe": "T1016", "nltest.exe": "T1482",
    "net.exe": "T1087", "net1.exe": "T1087", "quser.exe": "T1033", "qwinsta.exe": "T1033",
    "tasklist.exe": "T1057", "netstat.exe": "T1049", "arp.exe": "T1018", "route.exe": "T1016",
    "nslookup.exe": "T1018", "dsquery.exe": "T1087.002", "adfind.exe": "T1087.002", "hostname.exe": "T1082",
    "cmdkey.exe": "T1555", "klist.exe": "T1558", "wmic.exe": "T1047", "setspn.exe": "T1558.003",
    "nbtstat.exe": "T1018", "query.exe": "T1033", "csvde.exe": "T1087.002", "ldifde.exe": "T1087.002",
    "netsh.exe": "T1016",
}


class DiscoveryBurst(Aggregator):
    'Several discovery commands in a short window on one host.'
    WINDOW = timedelta(minutes=15)
    THRESHOLD = 4

    def __init__(self):
        self.events = defaultdict(list)

    def feed(self, ev):
        if is_proc_creation(ev):
            img = basename(g(ev, "Image"))
            t = parse_time(ev["TimeCreated"])
            if img in RECON and t:
                self.events[ev["Computer"]].append((t, img, ev))

    def finish(self):
        out = []
        for comp, lst in self.events.items():
            lst.sort(key=lambda x: x[0])
            best, j = None, 0
            for i in range(len(lst)):
                while lst[i][0] - lst[j][0] > self.WINDOW:
                    j += 1
                win = lst[j:i + 1]
                distinct = {x[1] for x in win}
                if len(distinct) >= self.THRESHOLD and (not best or len(distinct) > len(best[1])):
                    best = (win, distinct)
            if best:
                win, distinct = best
                first = win[0][2]
                out.append(Finding(
                    "WCS-049", "Burst of discovery commands", "medium", sorted({RECON[x] for x in distinct}),
                    f"{len(distinct)} discovery tools within 15 minutes: {', '.join(sorted(distinct))}.",
                    "builtin", first["TimeCreated"], comp, first["_file"], first["EventRecordID"],
                    {"commands": [g(x[2], "CommandLine")[:200] for x in win][:15]}))
        return out


AGGREGATORS = [BruteForce, DiscoveryBurst]


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
class BuiltinEngine:
    def __init__(self):
        self.aggs = [cls() for cls in AGGREGATORS]

    def match(self, ev) -> list[Finding]:
        out = []
        for r in RULES:
            try:
                res = r.func(ev)
            except Exception:
                continue
            if res is None:
                continue
            evidence = {k: ev[k] for k in r.evidence if ev.get(k) not in (None, "")}
            for k, v in list(evidence.items()):
                if isinstance(v, str) and len(v) > 1500:
                    evidence[k] = v[:1500] + " ..."
            evidence.update(res.get("evidence_extra", {}))
            out.append(Finding(
                r.id, res.get("title", r.title), res.get("severity", r.severity),
                res.get("techniques", r.techniques), res.get("explanation", r.explanation), "builtin",
                ev.get("TimeCreated", ""), ev.get("Computer", ""), ev.get("_file", ""),
                ev.get("EventRecordID"), evidence))
        for a in self.aggs:
            a.feed(ev)
        return out

    def finish(self) -> list[Finding]:
        out = []
        for a in self.aggs:
            out.extend(a.finish())
        return out
