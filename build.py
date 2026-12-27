"""Builds dist/rescue-vaultwarden.pyz (single self-contained file for Python 3 on Windows, Linux, and macOS).

Usage:  python build.py
Verify: python dist/rescue-vaultwarden.pyz --selftest
"""

import hashlib
import os
import shutil
import tempfile
import zipapp

HERE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(HERE, "dist")
TARGET = os.path.join(DIST, "rescue-vaultwarden.pyz")


def main():
    os.makedirs(DIST, exist_ok=True)
    stage = tempfile.mkdtemp(prefix="rv-build-")
    try:
        shutil.copytree(os.path.join(HERE, "rescue_vaultwarden"), os.path.join(stage, "rescue_vaultwarden"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        zipapp.create_archive(stage, TARGET, interpreter="/usr/bin/env python3",
                              main="rescue_vaultwarden.cli:main", compressed=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with open(TARGET, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    with open(TARGET + ".sha256", "w", encoding="ascii") as fh:
        fh.write("%s  rescue-vaultwarden.pyz\n" % digest)
    print("built: %s (%d bytes)\nSHA-256: %s" % (TARGET, os.path.getsize(TARGET), digest))


if __name__ == "__main__":
    main()
