"""Windows file properties for WCS.exe (Details tab). Read by packaging/wcs.spec."""
import re
from pathlib import Path

from PyInstaller.utils.win32.versioninfo import (FixedFileInfo, StringFileInfo, StringStruct, StringTable,
                                                 VarFileInfo, VarStruct, VSVersionInfo)


def version_info(root: Path) -> VSVersionInfo:
    v = re.search(r'__version__ = "([\d.]+)"', (root / "wcs" / "__init__.py").read_text()).group(1)
    nums = tuple(int(x) for x in (v.split(".") + ["0"] * 4)[:4])
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=nums, prodvers=nums),
        kids=[StringFileInfo([StringTable("040904B0", [
            StringStruct("CompanyName", "Windows Compromise Scanner (open source)"),
            StringStruct("FileDescription", "Windows Compromise Scanner"),
            StringStruct("FileVersion", v),
            StringStruct("InternalName", "WCS"),
            StringStruct("LegalCopyright", "MIT License, github.com/AdamHagara/windows-compromise-scanner"),
            StringStruct("OriginalFilename", "WCS.exe"),
            StringStruct("ProductName", "Windows Compromise Scanner"),
            StringStruct("ProductVersion", v)])]),
              VarFileInfo([VarStruct("Translation", [1033, 1200])])])
