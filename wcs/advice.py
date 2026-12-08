"""What to check for a finding: one short, practical step per ATT&CK technique, with a fallback per tactic.

The report shows it under each finding and collects the steps for the most severe findings at the top.
"""
from __future__ import annotations

from .model import canonical, technique_tactics

# technique or parent technique -> what to check (a sub-technique entry wins over its parent)
TECHNIQUE = {
    "T1685.005": "Windows event logs were cleared. Find out who cleared them and when; attackers do this to "
                 "hide what they did before.",
    "T1059.001": "Read the PowerShell command or script in the evidence. Look for downloads, encoded text (-enc, "
                 "base64) and paths in Temp or AppData. If you did not run it, find the parent program.",
    "T1003": "Check which program read LSASS memory (SourceImage). If it is not your antivirus or a known admin "
             "tool, assume passwords on this PC are stolen: change them from another, clean device.",
    "T1555": "Check which program read the browser or Windows password stores. If you do not know it, change "
             "the saved passwords from a clean device.",
    "T1552": "Check which program searched for passwords in files or the registry, and whether it ran under "
             "your account.",
    "T1558": "Kerberos ticket abuse points to an attack on the domain. Tell your IT admin.",
    "T1110": "Many failed logons. Check the source IP addresses and account names; make sure the attacked "
             "accounts have strong, unique passwords.",
    "T1059": "Read the command line in the evidence. Look for downloads, encoded text (-enc, base64) and paths in "
             "Temp, Downloads or AppData. If you did not run it, find the parent program.",
    "T1027": "Encoded or obfuscated commands. Decode the text (base64) and check what it runs.",
    "T1218": "A Windows program (rundll32, regsvr32, mshta, certutil...) ran something unusual. Check the file "
             "or URL in its command line.",
    "T1202": "A Windows program was used to start another one. Check what it started.",
    "T1127": "A developer tool (msbuild, csc...) ran code. Unusual on PCs where nobody develops software.",
    "T1204": "A user opened a file that ran code. Check the file name and where it came from (email, download).",
    "T1566": "Code started from an e-mail or Office document. Check the attachment and its sender.",
    "T1047": "Commands ran through WMI. Check the command line and whether an admin tool explains it.",
    "T1053": "Open Task Scheduler and look for the task named in the evidence. Delete it if you do not know it.",
    "T1543": "Open Services (services.msc) and check the service and its program path. Unknown services that "
             "run from Temp or AppData are a strong sign of compromise.",
    "T1569": "A service was used to run a program. Check the service name and its program path.",
    "T1547": "Check startup entries (Task Manager > Startup, or Sysinternals Autoruns). Remove programs you "
             "do not know.",
    "T1546": "Something was set to run automatically on an event (WMI, accessibility keys, file types). Check "
             "it with Sysinternals Autoruns.",
    "T1574": "A program loaded a DLL from an unusual folder. Check the DLL path and its digital signature.",
    "T1112": "A registry value was changed. Check the key in the evidence and which program changed it.",
    "T1505": "A web server ran commands (web shell). Check the web folders for new script files.",
    "T1136": "A new user account was created. Open Computer Management > Local Users and remove accounts you "
             "do not know.",
    "T1098": "An account or group was changed. Check who is in the Administrators group.",
    "T1078": "A valid account was used in an unusual way. Check when and from where it logged on.",
    "T1548": "UAC was bypassed to gain admin rights. Check which program did it.",
    "T1134": "A program used another account's token. Check the program and the account.",
    "T1055": "Code was injected into another process. Check the source program; this is rarely legitimate.",
    "T1036": "A program uses a misleading name or location. Check its path and digital signature.",
    "T1564": "Something was hidden (hidden files, accounts, windows). Check the path or account in the evidence.",
    "T1070": "Logs or traces were deleted. Find out who did it and when; attackers do this to hide.",
    "T1685": "Security tools or logging were turned off. Turn them back on and find out who changed them.",
    "T1686": "The firewall was changed. Check the firewall rules for new exceptions.",
    "T1553": "Trust settings were changed (certificates, code signing). Check new root certificates.",
    "T1021": "Remote access (RDP, SMB, WinRM) was used. Check the source computer and account; turn remote "
             "access off if you do not need it.",
    "T1219": "Remote control software was found. If you did not install it, uninstall it and change your "
             "passwords.",
    "T1105": "A file was downloaded by a command-line tool. Check the URL and the saved file.",
    "T1071": "A program talked to the internet in an unusual way. Check the destination address.",
    "T1090": "Traffic went through a proxy or tunnel. Check the tool and its destination.",
    "T1572": "A tunnelling tool was used. Check the tool and its destination.",
    "T1197": "A BITS job downloaded or ran something. Run 'bitsadmin /list /allusers /verbose' and check it.",
    "T1567": "Data may have been uploaded to a web service. Check which files and where.",
    "T1490": "Backups or shadow copies were deleted. This often comes right before ransomware: disconnect the "
             "PC from the network and back up your files.",
    "T1486": "Files may have been encrypted. Disconnect the PC from the network now.",
    "T1087": "Someone listed user accounts. Alone this is harmless; with other findings it is part of an attack.",
    "T1069": "Someone listed groups and admins. Alone this is harmless; with other findings it is part of an "
             "attack.",
    "T1033": "Someone checked which user is logged on (whoami). Alone this is harmless.",
    "T1482": "Someone listed domain trusts. Unusual on a home PC; tell your IT admin on a company PC.",
}

# tactic -> fallback
TACTIC = {
    "Credential Access": "Assume passwords used on this PC may be stolen. Change important ones from a clean device.",
    "Execution": "Check the program and command line in the evidence. If you did not start it, find its parent.",
    "Persistence": "Something was set to start again later. Check startup entries, services and scheduled tasks.",
    "Privilege Escalation": "A program tried to gain admin rights. Check which program and whether you trust it.",
    "Stealth": "Something tried to hide. Check the program path, name and digital signature.",
    "Defense Evasion": "Something tried to hide. Check the program path, name and digital signature.",
    "Defense Impairment": "Security settings were weakened. Turn them back on and find out who changed them.",
    "Discovery": "Someone looked around the system. Harmless alone; suspicious together with other findings.",
    "Lateral Movement": "Another computer connected to this one. Check the source computer and account.",
    "Command and Control": "A program may be controlled from the internet. Check the destination address.",
    "Collection": "Data was gathered (screenshots, clipboard, files). Check which program did it.",
    "Exfiltration": "Data may have left the PC. Check which files and where they went.",
    "Impact": "Data or the system may be damaged. Disconnect the PC from the network and back up your files.",
    "Initial Access": "Check how the attacker got in: e-mail attachments, downloads, exposed services.",
}

DEFAULT = "Check the program, command line and account in the evidence. If you cannot explain it, ask an expert."


def advice(techniques) -> str:
    """What to check for a finding with these ATT&CK techniques."""
    techs = [canonical(t) for t in techniques]
    for t in techs:
        a = TECHNIQUE.get(t) or TECHNIQUE.get(t.split(".")[0])
        if a:
            return a
    for t in techs:
        for ta in technique_tactics(t):
            if ta in TACTIC:
                return TACTIC[ta]
    return DEFAULT
