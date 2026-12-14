#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — Instant Client Tenant Creator
Creates a client account for testing the Web Portal (/client/login) and FileZilla/WinSCP SFTP access.

Usage:
  Interactive:
    python create_client.py
  CLI Arguments:
    python create_client.py --username client1 --email client1@company.com --password "ClientPass@123" --quota-gb 10
"""

import os
import sys
import uuid
import argparse
import getpass

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.database.db_manager import DatabaseManager
from osi_sftp.security.auth import AuthManager

def main():
    parser = argparse.ArgumentParser(description="Create a Client Tenant account for Web Portal & SFTP")
    parser.add_argument("--username", help="Client username")
    parser.add_argument("--email", help="Client email address")
    parser.add_argument("--password", help="Client password")
    parser.add_argument("--quota-gb", type=float, default=5.0, help="Storage Quota in GB (default: 5.0 GB)")
    args = parser.parse_args()

    db = DatabaseManager()

    print("\n\033[96m\033[1m=========================================================================\033[0m")
    print("\033[92m\033[1m  OSI VAULT — CLIENT TENANT ONBOARDING (For Web Portal & FileZilla)\033[0m")
    print("\033[96m\033[1m=========================================================================\033[0m\n")

    username = args.username
    if not username:
        while True:
            username = input("\033[93mEnter Client Username (e.g. client_demo):\033[0m ").strip()
            if not username:
                print("Username cannot be empty.")
                continue
            if db.get_tenant_by_username_or_email(username):
                print(f"Username '{username}' already exists. Choose another.")
                continue
            break
    else:
        if db.get_tenant_by_username_or_email(username):
            print(f"\033[91m[ERROR] Username '{username}' already exists.\033[0m")
            sys.exit(1)

    email = args.email
    if not email:
        while True:
            email = input("\033[93mEnter Client Email (e.g. client@company.com):\033[0m ").strip()
            if not email or "@" not in email:
                print("Please enter a valid email address.")
                continue
            if db.get_tenant_by_username_or_email(email):
                print(f"Email '{email}' is already registered.")
                continue
            break
    else:
        if db.get_tenant_by_username_or_email(email):
            print(f"\033[91m[ERROR] Email '{email}' already registered.\033[0m")
            sys.exit(1)

    password = args.password
    if not password:
        while True:
            password = getpass.getpass("\033[93mEnter Client Password (min 6 chars):\033[0m ")
            if len(password) < 6:
                print("Password must be at least 6 characters.")
                continue
            confirm = getpass.getpass("\033[93mConfirm Password:\033[0m ")
            if password != confirm:
                print("Passwords do not match. Try again.")
                continue
            break

    # Setup TOTP MFA for Client
    totp_secret = AuthManager.generate_totp_secret()
    totp_uri = AuthManager.get_totp_uri(totp_secret, email, issuer_name="OSI Client Vault")

    print("\n\033[95m\033[1m[CLIENT 2FA] Scan this QR Code with Google Authenticator / Authy:\033[0m\n")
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

    tenant_id = str(uuid.uuid4())
    quota_bytes = int(args.quota_gb * 1024 * 1024 * 1024)
    pwd_hash, salt = AuthManager.hash_password(password)

    db.create_tenant(
        tenant_id=tenant_id,
        email=email,
        username=username,
        password_hash=pwd_hash,
        salt=salt,
        totp_secret=totp_secret,
        quota_bytes=quota_bytes
    )

    db.log_event("TENANT_CREATED", tenant_id, "127.0.0.1", f"Client '{username}' enrolled with {args.quota_gb} GB quota.")

    print("\033[92m\033[1m" + "=" * 73)
    print(f" [SUCCESS] CLIENT TENANT CREATED SUCCESSFULLY!")
    print(f"  [+] Tenant ID    : {tenant_id}")
    print(f"  [+] Username     : {username}")
    print(f"  [+] Email        : {email}")
    print(f"  [+] Storage Quota: {args.quota_gb} GB")
    print(f"  [+] 2FA Status   : Enabled (Google Authenticator TOTP)")
    print("=" * 73 + "\033[0m\n")
    print("\033[94mNow you can sign in to:\033[0m")
    print(f"  1. Web Explorer: http://localhost:8081/client/login")
    print(f"     -> Username: {username}")
    print(f"     -> Password: (your password)")
    print(f"     -> Authenticator Code: (6 digits from app)")
    print(f"  2. FileZilla / WinSCP SFTP Client:")
    print(f"     -> Host: localhost | Port: 2222")
    print(f"     -> User: {username}")
    print(f"     -> Password format: <Password>:<6-digit-TOTP>\n")

if __name__ == "__main__":
    main()
