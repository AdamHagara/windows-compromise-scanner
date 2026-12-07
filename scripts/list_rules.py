"""Print the built-in rule catalog as a Markdown table (used to build docs/rules.md)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wcs.model import canonical, technique_name  # noqa: E402
from wcs.rules import RULES  # noqa: E402

AGG = [("WCS-001", "Password guessing (brute force)", "high", ["T1110.001"]),
       ("WCS-002", "Password spraying (one password, many accounts)", "high", ["T1110.003"]),
       ("WCS-049", "Burst of discovery commands", "medium", ["T1033", "T1082", "T1087"])]

print("| ID | Rule | Default severity | MITRE ATT&CK |\n|---|---|---|---|")
rows = [(r.id, r.title, r.severity, r.techniques) for r in RULES] + AGG
for rid, title, sev, techs in sorted(rows):
    t = "; ".join(f"{canonical(x)} {technique_name(canonical(x))}" for x in techs)
    print(f"| {rid} | {title} | {sev} | {t} |")
