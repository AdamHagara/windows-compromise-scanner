"""Unit tests for built-in rules and the Sigma engine on synthetic events."""
import textwrap

from wcs.rules import SYSMON, BuiltinEngine
from wcs.scanner import ScanResult


def ev(**kw):
    base = {"Channel": SYSMON, "EventID": 1, "Computer": "PC1", "TimeCreated": "2024-01-01T10:00:00.000Z",
            "EventRecordID": 1, "_file": "test.evtx", "Provider_Name": ""}
    base.update(kw)
    return base


def ids(findings):
    return {f.rule_id for f in findings}


def test_office_spawns_powershell():
    f = BuiltinEngine().match(ev(ParentImage=r"C:\Program Files\Office\WINWORD.EXE",
                                 Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                 CommandLine="powershell -nop -w hidden"))
    assert "WCS-040" in ids(f)


def test_encoded_powershell():
    f = BuiltinEngine().match(ev(Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                 CommandLine="powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"))
    assert "WCS-042" in ids(f)


def test_lsass_access_is_critical():
    f = BuiltinEngine().match(ev(EventID=10, SourceImage=r"C:\Users\x\mimikatz.exe",
                                 TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x1010"))
    hit = [x for x in f if x.rule_id == "WCS-060"]
    assert hit and hit[0].severity == "critical"
    assert hit[0].techniques == ["T1003.001"]


def test_benign_process_has_no_findings():
    f = BuiltinEngine().match(ev(ParentImage=r"C:\Windows\explorer.exe",
                                 Image=r"C:\Windows\System32\notepad.exe", CommandLine="notepad.exe a.txt"))
    assert not f


def test_brute_force_aggregation():
    eng = BuiltinEngine()
    for i in range(12):
        eng.match(ev(Channel="Security", EventID=4625, TargetUserName="admin", IpAddress="10.0.0.5",
                     TimeCreated=f"2024-01-01T10:00:{i:02d}.000Z", EventRecordID=i))
    assert "WCS-001" in ids(eng.finish())


def test_old_technique_ids_are_mapped():
    f = BuiltinEngine().match(ev(Channel="Security", EventID=1102))
    assert f and "T1070.001" not in f[0].techniques  # replaced by its current ATT&CK ID


def test_verdict():
    r = ScanResult()
    assert r.verdict()[0] == "NO SIGNS OF ATTACK"
    r.findings = BuiltinEngine().match(ev(EventID=10, SourceImage=r"C:\x\a.exe",
                                          TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x1410"))
    assert r.verdict()[0] == "COMPROMISED"


def test_sigma_engine(tmp_path):
    from wcs.sigma_engine import SigmaEngine
    (tmp_path / "r.yml").write_text(textwrap.dedent("""
        title: Test whoami
        id: 11111111-1111-1111-1111-111111111111
        status: test
        level: high
        tags: [attack.t1033]
        logsource: {product: windows, category: process_creation}
        detection:
          sel:
            Image|endswith: '\\\\whoami.exe'
            CommandLine|contains|all: ['/priv', '/all']
          filter:
            User|startswith: 'NT AUTHORITY'
          condition: sel and not filter
    """))
    eng = SigmaEngine(tmp_path)
    assert len(eng.rules) == 1
    hit = ev(Image=r"C:\Windows\System32\whoami.exe", CommandLine="whoami /priv /all", User="PC\\bob")
    assert eng.match(hit)
    assert not eng.match(dict(hit, User="NT AUTHORITY\\SYSTEM"))
    assert not eng.match(dict(hit, CommandLine="whoami /priv"))
    # Security 4688 uses NewProcessName, mapped to Image
    sec = ev(Channel="Security", EventID=4688, NewProcessName=r"C:\Windows\System32\whoami.exe",
             CommandLine="whoami /all /priv", SubjectUserName="bob")
    assert eng.match(sec)
