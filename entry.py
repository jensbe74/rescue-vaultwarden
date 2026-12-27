"""Einstiegspunkt fuer PyInstaller (die exe startet hier)."""
import sys

from rescue_vaultwarden.cli import main

if __name__ == "__main__":
    sys.exit(main())
