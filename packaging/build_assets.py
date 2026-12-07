"""Build-time assets for the Windows app (run before PyInstaller; see .github/workflows/release.yml).

  python packaging/build_assets.py <sigma repo checkout> <sigma commit>

Writes:
  wcs/data/sigma_rules.pkl.xz   parsed Sigma rules (loads in about a second instead of ~10 s)
  THIRD_PARTY_NOTICES.txt       licenses of the bundled rules, fonts and Python packages
"""
from __future__ import annotations

import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wcs.sigma_engine import SigmaEngine  # noqa: E402

# Python packages that end up inside WCS.exe
PACKAGES = ["evtx", "pySigma", "fpdf2", "fonttools", "pillow", "PyYAML", "pyparsing", "packaging",
            "defusedxml", "pyinstaller"]


def _license_files(dist) -> list[str]:
    out = []
    for f in dist.files or []:
        name = f.name.lower()
        if name.startswith(("license", "licence", "copying", "notice")) or "/licenses/" in str(f).lower():
            try:
                out.append(Path(f.locate()).read_text(encoding="utf-8", errors="replace").strip())
            except (OSError, FileNotFoundError):
                pass
    return out


def main():
    sigma_repo, commit = Path(sys.argv[1]), sys.argv[2]
    eng = SigmaEngine(sigma_repo / "rules" / "windows", min_level="low")
    eng.save(ROOT / "wcs" / "data" / "sigma_rules.pkl.xz")
    print(f"{len(eng.rules)} Sigma rules cached (skipped: {sum(eng.skipped.values())})")

    L = ["THIRD-PARTY NOTICES", "Windows Compromise Scanner bundles the following third-party material.", ""]
    L += ["=" * 78, "1. SigmaHQ detection rules", "=" * 78, "",
          f"Source: https://github.com/SigmaHQ/sigma (commit {commit}), folder rules/windows.",
          "The rules are converted to an internal format and evaluated by this program. They are licensed",
          "under the Detection Rule License (DRL) 1.1: https://github.com/SigmaHQ/Detection-Rule-License",
          "Each Sigma finding in a report names the author of the rule that matched.", "",
          (ROOT / "packaging" / "licenses" / "DRL-1.1.md").read_text(encoding="utf-8").strip(), "",
          "Rules included (title | id | author | file):", ""]
    base = f"https://github.com/SigmaHQ/sigma/blob/{commit}/"
    for r in sorted(eng.rules, key=lambda r: r.path):
        rel = Path(r.path).resolve().relative_to(sigma_repo.resolve()).as_posix()
        L.append(f"- {r.title} | {r.id} | {r.author or '-'} | {base}{rel}")
    L += ["", "=" * 78, "2. Fonts: Source Sans 3 and Source Code Pro (Adobe), SIL Open Font License 1.1", "=" * 78, "",
          (ROOT / "wcs" / "data" / "OFL-fonts.txt").read_text(encoding="utf-8").strip(), ""]
    L += ["=" * 78, "3. MITRE ATT&CK", "=" * 78, "",
          "Technique names and IDs from MITRE ATT&CK (https://attack.mitre.org/), (c) The MITRE Corporation.",
          "Used under the ATT&CK terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/", ""]
    L += ["=" * 78, "4. Python and Python packages", "=" * 78, "",
          f"Python {sys.version.split()[0]}, Python Software Foundation License: https://docs.python.org/3/license.html",
          "Source code of every package below is available from https://pypi.org/ at the version listed.", ""]
    for name in PACKAGES:
        try:
            d = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        lic = d.metadata.get("License-Expression") or d.metadata.get("License") or ""
        L += ["-" * 78, f"{d.metadata['Name']} {d.version}  {lic.splitlines()[0] if lic else ''}".rstrip(),
              d.metadata.get("Home-page") or next((u.split(", ", 1)[-1] for u in d.metadata.get_all("Project-URL") or []), ""),
              ""]
        L += _license_files(d) or ["(license text not shipped with the package; see the project page)"]
        L.append("")
    (ROOT / "THIRD_PARTY_NOTICES.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("THIRD_PARTY_NOTICES.txt written")


if __name__ == "__main__":
    main()
