#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — Enterprise Superuser Terminal Management & Decryption Console
Root CLI executable for PowerShell / Command Prompt / Bash.

Usage:
  python manage_vault.py create-superuser
  python manage_vault.py view-files [path] [--tenant <username_or_id>]
  python manage_vault.py list-superusers
  python manage_vault.py list-files [--tenant <username_or_id>]
"""

import sys
import os

# Ensure UTF-8 output encoding across all Windows consoles/terminals
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Add root folder to sys.path
root_dir = os.path.dirname(os.path.abspath(__file__))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from osi_sftp.cli.__main__ import main

if __name__ == "__main__":
    main()
