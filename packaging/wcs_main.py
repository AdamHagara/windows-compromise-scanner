"""PyInstaller entry point for WCS.exe."""
import sys

from wcs.app import main

if __name__ == "__main__":
    sys.exit(main())
