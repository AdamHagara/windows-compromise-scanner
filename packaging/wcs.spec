# PyInstaller spec for the single-file Windows app (WCS.exe).
# Build: python packaging/build_assets.py <sigma checkout> <commit>; pyinstaller --noconfirm --clean packaging/wcs.spec
from pathlib import Path

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "packaging" / "wcs_main.py")],
    pathex=[str(ROOT)],
    datas=[(str(ROOT / "wcs" / "data"), "wcs/data"),
           (str(ROOT / "THIRD_PARTY_NOTICES.txt"), ".")],
    # classes needed to unpickle the Sigma rule cache
    hiddenimports=["sigma.collection", "sigma.conditions", "sigma.correlations", "sigma.exceptions",
                   "sigma.filters", "sigma.modifiers", "sigma.processing.tracking", "sigma.rule",
                   "sigma.rule.attributes", "sigma.rule.base", "sigma.rule.detection", "sigma.rule.logsource",
                   "sigma.rule.rule", "sigma.types"],
    # pySigma dependencies only used by backends and rule downloads, and training-only packages
    excludes=["jq", "re2", "requests", "jinja2", "diskcache", "urllib3", "numpy", "pandas", "sklearn",
              "scipy", "matplotlib", "tkinter", "pytest", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="WCS",
    console=True,
    uac_admin=True,       # reading the Security and Sysmon logs needs administrator rights
    upx=False,
    debug=False,
    strip=False,
)
