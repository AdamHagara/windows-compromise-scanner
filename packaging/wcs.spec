# PyInstaller spec for the single-file Windows app (WCS.exe).
# Build: python packaging/build_assets.py <sigma checkout> <commit>; pyinstaller --noconfirm --clean packaging/wcs.spec
import sys
from pathlib import Path

ROOT = Path(SPECPATH).parent
sys.path.insert(0, SPECPATH)
if sys.platform == "win32":   # needs pefile, which PyInstaller installs only on Windows
    from version_info import version_info  # noqa: E402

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
              "scipy", "matplotlib", "pytest", "IPython",
              # the report has no images: Pillow is imported by fpdf2 but its codecs are not needed (~6 MB)
              "PIL._avif", "PIL._imagingft", "PIL._webp", "PIL._imagingcms", "PIL._imagingtk",
              "PIL._imagingmath", "PIL._imagingmorph", "PIL.ImageTk", "PIL.ImageQt"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="WCS",
    icon=str(ROOT / "packaging" / "wcs.ico"),
    version=version_info(ROOT) if sys.platform == "win32" else None,   # file properties on Windows
    console=False,        # window app (wcs/gui.py); with arguments it attaches to the calling console
    uac_admin=True,       # reading the Security and Sysmon logs needs administrator rights
    upx=False,
    debug=False,
    strip=False,
)
