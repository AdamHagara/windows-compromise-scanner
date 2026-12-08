"""Features for the compromise model.

Two stages, used the same way in training and in a real scan:

1. ``event_record(ev, findings)`` turns one normalized event plus the rule findings it produced into a small
   record: timestamp, channel, event ID, indicator flags and rule hits. Events that carry nothing of
   interest return None and are not kept.
2. ``aggregate(records)`` turns all records of one sample (one machine, or one time window of a machine)
   into a fixed-length numeric vector, ``FEATURE_NAMES`` in order.

Design choices (see docs/model.md):
- No volume features (total events, number of channels, log size). Attack datasets are short captures and
  clean baselines are long full logs, so volume would let a model separate the two sources instead of
  learning what an attack looks like.
- Counts are log-scaled and most features are "does this happen at all" or "how many distinct things",
  which does not grow with log length.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .model import sev_rank, technique_tactics

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"

TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery",
           "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
_TACTIC_ALIAS = {"Defense Evasion": "Stealth"}

# --------------------------------------------------------------------------------------------------
# Per-event indicator flags
# --------------------------------------------------------------------------------------------------
USER_DIRS = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\",
             "\\desktop\\", "\\$recycle.bin\\", "\\perflogs\\")
OFFICE = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe")
SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "bash.exe", "powershell_ise.exe")
SCRIPT_HOSTS = ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "cmstp.exe")
WEB_SERVERS = ("w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "php-cgi.exe",
               "java.exe", "sqlservr.exe")
REMOTE_PARENTS = ("wmiprvse.exe", "wsmprovhost.exe", "winrshost.exe", "psexesvc.exe", "mmc.exe")
LOLBINS = ("certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msbuild.exe",
           "installutil.exe", "cmstp.exe", "odbcconf.exe", "regasm.exe", "regsvcs.exe", "msiexec.exe",
           "wmic.exe", "forfiles.exe", "pcalua.exe", "esentutl.exe", "expand.exe", "extrac32.exe",
           "hh.exe", "ieexec.exe", "makecab.exe", "replace.exe", "control.exe", "csc.exe", "vbc.exe",
           "jsc.exe", "msdt.exe", "mavinject.exe", "diskshadow.exe", "ntdsutil.exe", "vssadmin.exe",
           "wbadmin.exe", "bcdedit.exe", "schtasks.exe", "sc.exe", "reg.exe", "at.exe", "netsh.exe",
           "wevtutil.exe", "fsutil.exe", "procdump.exe", "procdump64.exe", "psexec.exe", "psexec64.exe")
RECON = ("whoami.exe", "systeminfo.exe", "ipconfig.exe", "nltest.exe", "net.exe", "net1.exe", "quser.exe",
         "qwinsta.exe", "tasklist.exe", "netstat.exe", "arp.exe", "route.exe", "nslookup.exe", "dsquery.exe",
         "adfind.exe", "hostname.exe", "cmdkey.exe", "klist.exe", "setspn.exe", "nbtstat.exe", "query.exe",
         "csvde.exe", "ldifde.exe", "ping.exe", "getmac.exe")
PS_SUSP = ("invoke-expression", "iex ", "iex(", "downloadstring", "downloadfile", "net.webclient",
           "frombase64string", "-enc", "-encodedcommand", "bypass", "-nop", "hidden", "invoke-mimikatz",
           "amsiutils", "amsiinitfailed", "virtualalloc", "reflection.assembly", "invoke-shellcode",
           "get-gpppassword", "powerview", "invoke-kerberoast", "sekurlsa", "add-mppreference",
           "set-mppreference", "disablerealtimemonitoring", "start-bitstransfer", "invoke-webrequest",
           "system.net.sockets", "compressed", "gzipstream", "-bxor", "[char[]]", "getdelegateforfunctionpointer")
B64_RE = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
RUN_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce", "\\winlogon\\", "\\image file execution options\\",
            "\\currentcontrolset\\services\\", "\\inprocserver32", "\\appinit_dlls", "\\explorer\\shell folders",
            "\\environment\\", "\\silentprocessexit\\", "\\lsa\\")
EXEC_EXT = (".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".scr", ".sct", ".jse", ".lnk")
LSASS = "\\lsass.exe"
LSASS_OK_SRC = ("\\wmiprvse.exe", "\\msmpeng.exe", "\\svchost.exe", "\\csrss.exe", "\\wininit.exe",
                "\\lsm.exe", "\\mrt.exe", "\\taskmgr.exe", "\\services.exe", "\\vmtoolsd.exe", "\\sysmon64.exe",
                "\\sysmon.exe", "\\wmiapsrv.exe", "\\securityhealthservice.exe", "\\mssense.exe")


def _base(p) -> str:
    p = str(p or "").lower()
    return p.rsplit("\\", 1)[-1]


def _s(ev, k) -> str:
    v = ev.get(k)
    return "" if v is None else str(v)


_CN_USER = re.compile(r"\\users\\[^\\\s\"]+", re.I)
_CN_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I)
_CN_NUM = re.compile(r"(?<![a-z])(0x)?[0-9a-f]*[0-9][0-9a-f]{3,}", re.I)
_CN_WS = re.compile(r"\s+")


def cmd_norm(cmd: str, image: str = "", parent: str = "") -> str:
    """Command line for the command-line model: parent and image names, lower case, user names, GUIDs and long
    numbers replaced, at most 400 characters. Uses the image name when the command line was not logged."""
    c = (cmd or _base(image.lower()) or "").lower()
    c = _CN_USER.sub(r"\\users\\u", c)
    c = _CN_GUID.sub("<g>", c)
    c = _CN_NUM.sub("<n>", c)
    c = _CN_WS.sub(" ", c).strip()
    return f"{_base(parent.lower())} > {c}"[:400]


def _proc_flags(ev, F, keys):
    img = _s(ev, "Image").lower()
    par = _s(ev, "ParentImage").lower()
    cmd = _s(ev, "CommandLine")
    cl = cmd.lower()
    b, pb = _base(img), _base(par)
    F.append("proc")
    if any(d in img for d in USER_DIRS):
        F.append("proc_user_dir")
    if b in LOLBINS:
        F.append("proc_lolbin")
        keys["lolbin"] = b
    if b in RECON:
        F.append("proc_recon")
        keys["recon"] = b
    if b in SHELLS:
        if pb in OFFICE:
            F.append("pc_office_shell")
        if pb in WEB_SERVERS:
            F.append("pc_web_shell")
        if pb in REMOTE_PARENTS:
            F.append("pc_remote_shell")
        if pb in ("services.exe",):
            F.append("pc_services_shell")
        if pb in SHELLS and pb != b:
            F.append("pc_shell_chain")
    if pb in OFFICE and b not in ("splwow64.exe", "msosync.exe", "werfault.exe"):
        F.append("pc_office_child")
    if len(cmd) > 400:
        F.append("cmd_long")
    if B64_RE.search(cmd):
        F.append("cmd_b64")
    if b in ("powershell.exe", "pwsh.exe"):
        hits = sum(1 for t in PS_SUSP if t in cl)
        if hits:
            F.append("ps_cmd_susp")
        if hits >= 3:
            F.append("ps_cmd_susp3")
    if "\\\\127.0.0.1\\" in cl or "\\admin$" in cl or "\\c$" in cl:
        F.append("cmd_admin_share")
    if ("http://" in cl or "https://" in cl) and b in SCRIPT_HOSTS:
        F.append("cmd_url_scripthost")
    il = _s(ev, "IntegrityLevel").lower()
    if il == "system" and b in SHELLS and pb not in ("services.exe", "svchost.exe"):
        F.append("proc_system_shell")
    ofn = _s(ev, "OriginalFileName").lower()
    if ofn and ofn not in ("-", "?") and b and ofn != b and ofn.endswith(".exe") and ev.get("Channel") == SYSMON:
        # renamed binary (OriginalFileName from PE header differs from file name)
        if not (ofn.replace(".exe", "") in b):
            F.append("proc_renamed")
    if pb and b:
        keys["pair"] = f"{pb}>{b}"
    keys["cl"] = cmd_norm(cmd, img, par)


def event_flags(ev) -> tuple[list[str], dict]:
    """Indicator flags for one event. Returns (flags, keys); keys hold values for distinct counts."""
    F: list[str] = []
    keys: dict = {}
    ch = ev.get("Channel")
    eid = ev.get("EventID")
    if (ch == SYSMON and eid == 1) or (ch == "Security" and eid == 4688):
        _proc_flags(ev, F, keys)
    elif ch == "Security":
        if eid == 4625:
            F.append("logon_fail")
            keys["fail_user"] = _s(ev, "TargetUserName").lower()
            keys["fail_src"] = _s(ev, "IpAddress") or _s(ev, "WorkstationName")
        elif eid == 4771 and _s(ev, "Status") not in ("", "0x0"):
            F.append("logon_fail")
            keys["fail_user"] = _s(ev, "TargetUserName").lower()
            keys["fail_src"] = _s(ev, "IpAddress")
        elif eid == 4776 and _s(ev, "Status") not in ("", "0x0"):
            F.append("logon_fail")
            keys["fail_user"] = _s(ev, "TargetUserName").lower()
            keys["fail_src"] = _s(ev, "Workstation")
        elif eid == 4624:
            lt = _s(ev, "LogonType")
            F.append("logon_ok")
            if lt == "3":
                ip = _s(ev, "IpAddress")
                if ip not in ("", "-", "127.0.0.1", "::1"):
                    F.append("logon_net_remote")
                    keys["logon_src"] = ip
            elif lt == "9":
                F.append("logon_newcreds")
            elif lt == "10":
                F.append("logon_rdp")
            if _s(ev, "AuthenticationPackageName").upper() == "NTLM" and lt == "3":
                F.append("logon_ntlm_net")
        elif eid == 4648:
            if _s(ev, "TargetServerName").lower() not in ("localhost", ""):
                F.append("explicit_creds")
        elif eid in (4720, 4722, 4724, 4738):
            F.append("account_change")
        elif eid in (4728, 4732, 4756):
            F.append("priv_group_add")
        elif eid == 4698 or eid == 4702:
            F.append("task_created")
        elif eid == 4697:
            F.append("service_installed")
        elif eid == 1102:
            F.append("log_cleared")
        elif eid in (4719, 4906, 4907):
            F.append("audit_changed")
        elif eid == 4769:
            if _s(ev, "TicketEncryptionType").lower() in ("0x17", "0x18"):
                F.append("kerb_rc4_tgs")
                keys["spn"] = _s(ev, "ServiceName").lower()
        elif eid == 4768:
            if _s(ev, "PreAuthType") == "0":
                F.append("kerb_no_preauth")
        elif eid == 4662:
            props = _s(ev, "Properties").lower()
            if "1131f6aa" in props or "1131f6ad" in props or "89e95b76" in props:
                F.append("dcsync_access")
        elif eid == 5145:
            rel = _s(ev, "RelativeTargetName").lower()
            if rel in ("svcctl", "atsvc", "samr", "lsarpc", "winreg", "srvsvc", "spoolss", "efsrpc", "netlogon"):
                F.append("smb_admin_pipe")
        elif eid in (4656, 4663) and LSASS in _s(ev, "ObjectName").lower():
            F.append("lsass_handle")
        elif eid == 4673 or eid == 4674:
            F.append("sensitive_priv")
    elif ch == "System":
        if eid == 7045:
            F.append("service_installed")
            ip = _s(ev, "ImagePath").lower()
            if any(d in ip for d in USER_DIRS) or "cmd" in ip or "powershell" in ip or "%comspec%" in ip:
                F.append("service_susp_path")
        elif eid == 104:
            F.append("log_cleared")
        elif eid in (7034, 7031):
            F.append("service_crash")
    elif ch == SYSMON:
        if eid == 3:
            if _base(_s(ev, "Image")) in SCRIPT_HOSTS:
                F.append("net_scripthost")
            if any(d in _s(ev, "Image").lower() for d in USER_DIRS):
                F.append("net_user_dir")
        elif eid == 8:
            F.append("remote_thread")
        elif eid == 10:
            tgt = _s(ev, "TargetImage").lower()
            src = _s(ev, "SourceImage").lower()
            if tgt.endswith(LSASS) and not src.endswith(LSASS_OK_SRC):
                F.append("lsass_access")
                if "unknown" in _s(ev, "CallTrace").lower():
                    F.append("lsass_access_unbacked")
        elif eid == 11:
            tf = _s(ev, "TargetFilename").lower()
            if tf.endswith(EXEC_EXT) and any(d in tf for d in USER_DIRS):
                F.append("file_exec_user_dir")
            if "\\start menu\\programs\\startup\\" in tf:
                F.append("file_startup")
        elif eid in (12, 13, 14):
            to = _s(ev, "TargetObject").lower()
            if any(k in to for k in RUN_KEYS):
                F.append("reg_persist_key")
        elif eid in (17, 18):
            F.append("pipe")
        elif eid in (19, 20, 21):
            F.append("wmi_subscription")
        elif eid == 25:
            F.append("process_tamper")
        elif eid == 6:
            if _s(ev, "Signed").lower() == "false" or _s(ev, "SignatureStatus").lower() not in ("valid", ""):
                F.append("driver_unsigned")
        elif eid == 7:
            il = _s(ev, "ImageLoaded").lower()
            if any(d in il for d in USER_DIRS) and _s(ev, "Signed").lower() == "false":
                F.append("dll_unsigned_user_dir")
        elif eid == 15:
            F.append("ads_created")
        elif eid == 23 or eid == 26:
            pass
    elif ch == PS_OP:
        if eid == 4104:
            sb = _s(ev, "ScriptBlockText").lower()
            hits = sum(1 for t in PS_SUSP if t in sb)
            if hits:
                F.append("ps_block_susp")
            if hits >= 3:
                F.append("ps_block_susp3")
            if B64_RE.search(sb):
                F.append("ps_block_b64")
    elif ch == PS_CLASSIC:
        if eid in (400, 800):
            d = _s(ev, "Data").lower()
            if any(t in d for t in PS_SUSP):
                F.append("ps_classic_susp")
            if "hostversion=2." in d:
                F.append("ps_downgrade")
    elif ch == DEFENDER:
        if eid in (1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119):
            F.append("av_detection")
        elif eid in (5001, 5004, 5007, 5010, 5012, 5013):
            F.append("av_config_change")
    elif ch == "Microsoft-Windows-TaskScheduler/Operational" and eid == 106:
        F.append("task_created")
    elif ch == "Microsoft-Windows-Bits-Client/Operational" and eid == 59:
        F.append("bits_job")
    elif ch == "Microsoft-Windows-WMI-Activity/Operational" and eid == 5861:
        F.append("wmi_subscription")
    elif ch == "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" and eid in (21, 25):
        F.append("rdp_session")
    return F, keys


def _epoch(ts) -> float | None:
    if not ts:
        return None
    s = str(ts).replace("Z", "+00:00").replace(" ", "T", 1)
    # trim fractional seconds to microseconds
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(.*)", s)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    tz = m.group(3) or "+00:00"
    try:
        dt = datetime.fromisoformat(m.group(1) + frac + tz)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def event_record(ev, findings) -> dict | None:
    """Compact record for one event, or None if the event carries nothing the model uses."""
    flags, keys = event_flags(ev)
    hits = []
    for f in findings:
        tac = set()
        for t in f.techniques:
            for x in technique_tactics(t):
                tac.add(_TACTIC_ALIAS.get(x, x))
        hits.append((f.source[0], f.rule_id, sev_rank(f.severity), tuple(sorted(tac))))
    if not flags and not hits:
        return None
    return {"t": _epoch(ev.get("TimeCreated")), "f": flags, "k": keys, "h": hits}


# --------------------------------------------------------------------------------------------------
# Aggregation: records of one sample -> feature vector
# --------------------------------------------------------------------------------------------------
FLAGS = ["proc_user_dir", "proc_lolbin", "proc_recon", "pc_office_shell", "pc_web_shell", "pc_remote_shell",
         "pc_services_shell", "pc_shell_chain", "pc_office_child", "cmd_long", "cmd_b64", "ps_cmd_susp",
         "ps_cmd_susp3", "cmd_admin_share", "cmd_url_scripthost", "proc_system_shell", "proc_renamed",
         "logon_fail", "logon_net_remote", "logon_newcreds", "logon_ntlm_net", "explicit_creds",
         "account_change", "priv_group_add", "task_created", "service_installed", "service_susp_path",
         "log_cleared", "audit_changed", "kerb_rc4_tgs", "kerb_no_preauth", "dcsync_access", "smb_admin_pipe",
         "lsass_handle", "sensitive_priv", "service_crash", "net_scripthost", "net_user_dir", "remote_thread",
         "lsass_access", "lsass_access_unbacked", "file_exec_user_dir", "file_startup", "reg_persist_key",
         "pipe", "wmi_subscription", "process_tamper", "driver_unsigned", "dll_unsigned_user_dir",
         "ads_created", "ps_block_susp", "ps_block_susp3", "ps_block_b64", "ps_classic_susp", "ps_downgrade",
         "av_detection", "av_config_change", "bits_job"]
# Not used as features: logon_rdp and rdp_session (RDP logons). Lab attack captures are full of the operator's
# RDP sessions and clean baselines are not, so the first model learned "RDP = attack" (docs/model.md).

SEV = ["low", "medium", "high", "critical"]   # rank 1..4


def feature_names() -> list[str]:
    n = [f"flag_{f}" for f in FLAGS]
    for src in ("builtin", "sigma"):
        n += [f"{src}_rules_{s}" for s in SEV]
        n += [f"{src}_max_sev"]
        n += [f"{src}_tactic_{t.lower().replace(' ', '_')}" for t in TACTICS]
        n += [f"{src}_n_tactics"]
    for src in ("builtin", "sigma"):
        n += [f"{src}_novel_rules_{s}" for s in SEV[1:]]
        n += [f"{src}_novel_max_sev", f"{src}_novel_n_tactics"]
    n += ["novel_pairs"]
    n += ["any_n_tactics", "fail_max_per_user", "fail_distinct_users", "fail_distinct_src",
          "fail_burst_10min", "recon_distinct", "recon_burst_15min", "lolbin_distinct", "pair_distinct_susp",
          "logon_src_distinct", "rc4_spn_distinct"]
    # density: the most rule activity inside one time window. A long clean log collects many different
    # rules and tactics over weeks; an attack packs them into minutes or hours.
    n += [f"win{w}_max_{x}" for w in ("10m", "1h") for x in ("tactics", "rules_med", "rules_high")]
    return n


FEATURE_NAMES = feature_names()


def _lg(x: float) -> float:
    return math.log1p(x)


def _burst(times: list[float], window: float) -> int:
    """Largest number of items inside any sliding window of `window` seconds."""
    ts = sorted(t for t in times if t is not None)
    best = 0
    j = 0
    for i, t in enumerate(ts):
        while ts[j] < t - window:
            j += 1
        best = max(best, i - j + 1)
    if not ts:
        return 0
    return best


def _window_max(hits, window: float) -> tuple[int, int, int]:
    """hits: time-sorted (t, rule_id, sev, tactics). Max distinct tactics / rules sev>=2 / rules sev>=3
    inside any sliding window of `window` seconds."""
    tac_c, med_c, high_c = Counter(), Counter(), Counter()
    best = [0, 0, 0]
    j = 0
    for i, (t, rid, sev, tactics) in enumerate(hits):
        for x in tactics:
            tac_c[x] += 1
        med_c[rid] += 1
        if sev >= 3:
            high_c[rid] += 1
        while hits[j][0] < t - window:
            _, r0, s0, t0 = hits[j]
            for x in t0:
                tac_c[x] -= 1
                if not tac_c[x]:
                    del tac_c[x]
            med_c[r0] -= 1
            if not med_c[r0]:
                del med_c[r0]
            if s0 >= 3:
                high_c[r0] -= 1
                if not high_c[r0]:
                    del high_c[r0]
            j += 1
        best = [max(best[0], len(tac_c)), max(best[1], len(med_c)), max(best[2], len(high_c))]
    return tuple(best)


def aggregate(records, context=None) -> list[float]:
    """Feature vector for one sample.

    context: what is normal on clean machines, learned in training and shipped in the model file:
      common_rules  rule IDs that fired on at least one clean training machine
      common_pairs  parent>child process pairs seen on clean training machines
    Hits of rules outside common_rules are counted separately ("novel"), so the model can tell a rule
    that is noisy everywhere from one that never fires on a clean machine.
    """
    context = context or {}
    common_rules = context.get("common_rules", set())
    common_pairs = context.get("common_pairs")
    novel = {"b": defaultdict(set), "s": defaultdict(set)}
    novel_tac = {"b": set(), "s": set()}
    novel_pairs = set()
    flag_n = Counter()
    rules = {"b": defaultdict(set), "s": defaultdict(set)}  # sev -> rule ids
    tac = {"b": defaultdict(set), "s": defaultdict(set)}    # tactic -> rule ids
    fail_user = Counter()
    fail_src = set()
    fail_t = []
    recon = set()
    recon_t = defaultdict(list)
    lolbins = set()
    pairs = set()
    logon_src = set()
    spns = set()
    dense = []
    for r in records:
        for f in r["f"]:
            flag_n[f] += 1
        k = r["k"]
        if "fail_user" in k:
            fail_user[k["fail_user"]] += 1
            fail_src.add(k.get("fail_src"))
            fail_t.append(r["t"])
        if "recon" in k:
            recon.add(k["recon"])
            recon_t[k["recon"]].append(r["t"])
        if "lolbin" in k:
            lolbins.add(k["lolbin"])
        if "pair" in k:
            if any(f.startswith("pc_") for f in r["f"]):
                pairs.add(k["pair"])
            if common_pairs is not None and k["pair"] not in common_pairs:
                novel_pairs.add(k["pair"])
        if "logon_src" in k:
            logon_src.add(k["logon_src"])
        if "spn" in k:
            spns.add(k["spn"])
        for src, rid, sev, tactics in r["h"]:
            if sev < 1:
                continue
            if sev >= 2 and r["t"] is not None:
                dense.append((r["t"], rid, sev, tactics))
            rules[src][sev].add(rid)
            for t in tactics:
                tac[src][t].add(rid)
            if sev >= 2 and rid not in common_rules:
                novel[src][sev].add(rid)
                novel_tac[src].update(tactics)
    v = [_lg(flag_n[f]) for f in FLAGS]
    all_tac = set()
    for src in ("b", "s"):
        v += [_lg(len(rules[src][i])) for i in range(1, 5)]
        v += [max([s for s in range(1, 5) if rules[src][s]], default=0)]
        v += [_lg(len(tac[src][t])) for t in TACTICS]
        v += [sum(1 for t in TACTICS if tac[src][t])]
        all_tac |= {t for t in TACTICS if tac[src][t]}
    for src in ("b", "s"):
        v += [_lg(len(novel[src][i])) for i in range(2, 5)]
        v += [max([s for s in range(2, 5) if novel[src][s]], default=0), len(novel_tac[src])]
    v += [_lg(len(novel_pairs))]
    # distinct recon tools inside any 15 minute window
    rt = sorted((t, n) for n, ts in recon_t.items() for t in ts if t is not None)
    best = 0
    for i, (t, _) in enumerate(rt):
        best = max(best, len({n for (u, n) in rt[i:] if u <= t + 900}))
        if i > 2000:
            break
    v += [len(all_tac), _lg(max(fail_user.values(), default=0)), _lg(len(fail_user)), _lg(len(fail_src)),
          _lg(_burst(fail_t, 600)), len(recon), best, len(lolbins), _lg(len(pairs)), _lg(len(logon_src)),
          _lg(len(spns))]
    dense.sort(key=lambda h: h[0])
    for w in (600, 3600):
        v += [float(x) for x in _window_max(dense, w)]
    return v
