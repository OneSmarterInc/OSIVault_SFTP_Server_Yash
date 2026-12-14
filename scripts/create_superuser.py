#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — Superuser Enrollment Utility
Allows creating an SFTP Superuser (Max 3 Allowed by Policy) either interactively or via CLI flags.

Usage:
  Interactive Wizard:
    python create_superuser.py

  Direct CLI Arguments:
    python create_superuser.py --username sftp_admin1 --email admin@example.com --mobile "+919876543210" --password "MySecretPass123!"
"""

import os
import sys
import argparse
import getpass

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.database.db_manager import DatabaseManager
from osi_sftp.security.auth import AuthManager

def main():
    parser = argparse.ArgumentParser(description="Create an SFTP Superuser (Max 3 Allowed with MFA)")
    parser.add_argument("--username", help="Superuser username")
    parser.add_argument("--email", help="Superuser email address")
    parser.add_argument("--mobile", default="+91 9876543210", help="Superuser mobile number")
    parser.add_argument("--password", help="Superuser password")
    args = parser.parse_args()

    db = DatabaseManager()

    # Check Max 3 policy limit
    active_count = db.count_active_superusers()
    if active_count >= 3:
        print("\n\033[91m\033[1m[ERROR] POLICY LIMIT EXCEEDED:\033[0m")
        print(f"Maximum limit of 3 active SFTP Superusers has already been reached ({active_count}/3).")
        print("To view current superusers, run: python -m osi_sftp.cli list-superusers\n")
        sys.exit(1)

    print(f"\n\033[96m\033[1m=========================================================================\033[0m")
    print(f"\033[92m\033[1m  OSI VAULT — SFTP SUPERUSER ENROLLMENT (Slot {active_count + 1} of 3 Allowed)\033[0m")
    print(f"\033[96m\033[1m=========================================================================\033[0m\n")

    username = args.username
    if not username:
        while True:
            username = input("\033[93mEnter Username (e.g. sftp_admin1):\033[0m ").strip()
            if not username:
                print("Username cannot be empty.")
                continue
            if db.get_superuser(username):
                print(f"Username '{username}' already exists. Choose another.")
                continue
            break
    else:
        if db.get_superuser(username):
            print(f"\033[91m[ERROR] Username '{username}' already exists.\033[0m")
            sys.exit(1)

    email = args.email
    if not email:
        while True:
            email = input("\033[93mEnter Email Address (e.g. admin@company.com):\033[0m ").strip()
            if not email or "@" not in email:
                print("Please enter a valid email address.")
                continue
            if db.get_superuser(email):
                print(f"Email '{email}' is already registered.")
                continue
            break
    else:
        if db.get_superuser(email):
            print(f"\033[91m[ERROR] Email '{email}' is already registered.\033[0m")
            sys.exit(1)

    mobile = args.mobile
    if not args.username and not args.mobile:
        mobile = input("\033[93mEnter Mobile Number (e.g. +91 9876543210):\033[0m ").strip() or "+91 9876543210"

    password = args.password
    if not password:
        while True:
            password = getpass.getpass("\033[93mEnter Superuser Password (min 8 chars):\033[0m ")
            if len(password) < 8:
                print("Password must be at least 8 characters.")
                continue
            confirm = getpass.getpass("\033[93mConfirm Password:\033[0m ")
            if password != confirm:
                print("Passwords do not match. Try again.")
                continue
            break

    # Setup TOTP MFA
    totp_secret = AuthManager.generate_totp_secret()
    totp_uri = AuthManager.get_totp_uri(totp_secret, email, issuer_name="OSI Vault SFTP SuperUser")

    print("\n\033[95m\033[1m[MFA SETUP] Scan this QR Code with Google Authenticator / Authy:\033[0m\n")
    try:
        if sys.stdout.encoding.lower() not in ["utf-8", "utf8"]:
            sys.stdout.reconfigure(encoding="utf-8")
        import qrcode
        qr = qrcode.QRCode(box_size=1, border=2)
        qr.add_data(totp_uri)
        qr.print_ascii(invert=True)
    except Exception:
        pass

    print(f"\033[96mManual Base32 Secret Key:\033[0m \033[93m\033[1m{totp_secret}\033[0m")
    print(f"\033[90mTOTP URI: {totp_uri}\033[0m\n")

    # Hash Password and Store
    pwd_hash, salt = AuthManager.hash_password(password)
    user_id = db.create_superuser(
        username=username,
        email=email,
        mobile_number=mobile,
        password_hash=pwd_hash,
        salt=salt,
        totp_secret=totp_secret
    )

    db.log_event("SUPERUSER_CREATED", None, "127.0.0.1", f"Superuser '{username}' ({email}) enrolled successfully.")

    print(f"\033[92m\033[1m" + "=" * 73)
    print(f" [SUCCESS] SFTP SUPERUSER ENROLLED SUCCESSFULLY (ID: {user_id})")
    print(f"  [+] Username     : {username}")
    print(f"  [+] Email        : {email}")
    print(f"  [+] Mobile       : {mobile}")
    print(f"  [+] MFA Status   : Enabled (RFC 6238 TOTP)")
    print(f"  [+] Active Slots : {active_count + 1} of 3 Allowed")
    print("=" * 73 + "\033[0m\n")
    print("\033[94mNext Steps:\033[0m")
    print("  1. List superusers:    python -m osi_sftp.cli list-superusers")
    print("  2. View encrypted RAM: python -m osi_sftp.cli view-files\n")

if __name__ == "__main__":
    main()
