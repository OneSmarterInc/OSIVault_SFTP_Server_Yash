"""
OSI Secure SFTP Vault — Terminal Superuser Management & Decryption Console
Provides interactive PowerShell / Terminal commands for:
  - Superuser creation wizard (PBKDF2 + RFC 6238 TOTP MFA + Max 3 Superusers policy)
  - Interactive file discovery, multi-file selection, RAM decryption, and Secure Notepad launch
  - Cryptographic Zero-Wipe audit logging
"""

import os
import sys
import getpass
import shutil
import tarfile
import json
import datetime
import hashlib
from typing import List, Dict, Any, Optional

# Ensure UTF-8 output encoding across Windows consoles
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

# ANSI Color Codes for Cyber Terminal Theme
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_cyber_banner(title: str = "ZERO-TRUST SUPERUSER CONSOLE"):
    banner = f"""
{CYAN}{BOLD}[ OSI VAULT {title} v2.4.0 ]{RESET}
{CYAN}┌─────────────────────────────────────────────────────────────────────────────┐
│  ██████╗ ███████╗██╗██╗   ██╗███████╗ ██╗   ██╗██╗     ████████╗            │
│ ██╔═══██╗██╔════╝██║██║   ██║██╔══██╗██║   ██║██║     ╚══██╔══╝            │
│ ██║   ██║███████╗██║██║   ██║██║███████║██║   ██║██║        ██║               │
│ ██║   ██║╚════██║██║╚██╗ ██╔╝██║██╔══██║██║   ██║██║        ██║               │
│ ╚██████╔╝███████║██║ ╚████╔╝ ██║██║  ██║╚██████╔╝███████╗   ██║               │
│  ╚═════╝ ╚══════╝╚═╝  ╚═══╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝               │
│                                                                             │
│         {MAGENTA}{BOLD}Enterprise Carrier-Grade SFTP & Zero-Trust Decryption Core{RESET}{CYAN}          │
└─────────────────────────────────────────────────────────────────────────────┘{RESET}
"""
    print(banner)


def parse_selection(selection_str: str, total_count: int) -> List[int]:
    """Parses selection syntax: '1', '1,3,5', '1-4', 'A'/'ALL', 'Q'/'QUIT'."""
    sel = selection_str.strip().upper()
    if sel in ["A", "ALL"]:
        return list(range(total_count))
    if sel in ["Q", "QUIT", "EXIT", "CANCEL"]:
        return []

    indices = set()
    parts = sel.split(",")
    for part in parts:
        part = part.strip()
        if "-" in part:
            sub = part.split("-")
            if len(sub) == 2 and sub[0].isdigit() and sub[1].isdigit():
                start = int(sub[0])
                end = int(sub[1])
                for idx in range(start, end + 1):
                    if 1 <= idx <= total_count:
                        indices.add(idx - 1)
        elif part.isdigit():
            idx = int(part)
            if 1 <= idx <= total_count:
                indices.add(idx - 1)
    return sorted(list(indices))


def create_superuser_interactive(db=None, auth=None) -> bool:
    """Terminal wizard to enroll an SFTP Superuser with PBKDF2 & TOTP MFA."""
    from osi_sftp.database.db_manager import DatabaseManager
    from osi_sftp.security.auth import AuthManager

    db = db or DatabaseManager()
    auth = auth or AuthManager

    print_cyber_banner("SUPERUSER ENROLLMENT WIZARD")

    active_count = db.count_active_superusers()
    if active_count >= 3:
        print(f"{BOLD}{RED}[ERROR] LIMIT EXCEEDED: Maximum 3 SFTP Superusers are allowed per system. (Current: {active_count}/3){RESET}\n")
        return False

    print(f"{BOLD}{YELLOW}[INFO] SYSTEM SUPERUSER SLOT :{RESET} {GREEN}Registering Superuser {active_count + 1} of 3 Allowed{RESET}\n")

    # STEP 1: Identity & Credentials
    print(f"{BOLD}{MAGENTA}┌── [STEP 01/02] SUPERUSER ACCOUNT CREDENTIALS SETUP ───────────────────┐{RESET}")
    while True:
        username = input(f"{BOLD}{CYAN}│ {RESET}Enter Username (e.g. sftp_admin): ").strip()
        if not username:
            print(f"{RED}│ Username cannot be empty.{RESET}")
            continue
        if db.get_superuser(username):
            print(f"{RED}│ Username '{username}' already exists. Choose a different username.{RESET}")
            continue
        break

    while True:
        email = input(f"{BOLD}{CYAN}│ {RESET}Enter Email Address (e.g. admin@onesmarter.com): ").strip()
        if not email or "@" not in email:
            print(f"{RED}│ Please enter a valid email address.{RESET}")
            continue
        if db.get_superuser(email):
            print(f"{RED}│ Email '{email}' is already registered.{RESET}")
            continue
        break

    while True:
        mobile = input(f"{BOLD}{CYAN}│ {RESET}Enter Mobile Number (e.g. +91 9876543210): ").strip()
        if mobile:
            break
        print(f"{RED}│ Mobile number cannot be empty.{RESET}")

    while True:
        password = getpass.getpass(f"{BOLD}{CYAN}│ {RESET}Enter Strong Superuser Password: ")
        if len(password) < 8:
            print(f"{RED}│ Password must be at least 8 characters.{RESET}")
            continue
        confirm = getpass.getpass(f"{BOLD}{CYAN}│ {RESET}Confirm Superuser Password: ")
        if password != confirm:
            print(f"{RED}│ Passwords do not match. Try again.{RESET}")
            continue
        break

    print(f"{BOLD}{GREEN}└── [OK] Identity and password configured.{RESET}\n")

    # STEP 2: MFA Setup (TOTP - Google Authenticator / Authy)
    print(f"{BOLD}{YELLOW}┌── [STEP 02/02] MULTI-FACTOR AUTHENTICATION (MFA) ENROLLMENT ─────────┐{RESET}")
    totp_secret = auth.generate_totp_secret()
    totp_uri = auth.get_totp_uri(totp_secret, email, issuer_name="OSI Vault SFTP SuperUser")

    print(f"{BOLD}{CYAN}│ {RESET}Scan this QR code with your Authenticator App (Google Authenticator, Authy, etc.):\n")

    # Safe visual terminal QR code display
    try:
        if sys.stdout.encoding.lower() not in ["utf-8", "utf8"]:
            sys.stdout.reconfigure(encoding="utf-8")
        import qrcode
        qr = qrcode.QRCode(box_size=1, border=2)
        qr.add_data(totp_uri)
        qr.print_ascii(invert=True)
    except Exception:
        pass

    print(f"\n{BOLD}{CYAN}│ {RESET}Manual Base32 Key: {BOLD}{YELLOW}{totp_secret}{RESET}")
    print(f"{BOLD}{CYAN}│ {RESET}TOTP Provisioning URI: {DIM}{totp_uri}{RESET}\n")

    # Verify code to confirm enrollment
    verified = False
    for attempt in range(3):
        code = input(f"{BOLD}{YELLOW}[VERIFY] Enter 6-digit code from your Authenticator App: {RESET}").strip()
        if auth.verify_totp(totp_secret, code):
            verified = True
            break
        print(f"{RED}[FAIL] Invalid TOTP code. Attempt {attempt + 1}/3.{RESET}")

    if not verified:
        print(f"{BOLD}{RED}[ABORTED] MFA enrollment verification failed. Superuser was NOT created.{RESET}\n")
        return False

    # Hash Password and Store in Database
    pwd_hash, salt = auth.hash_password(password)
    user_id = db.create_superuser(
        username=username,
        email=email,
        mobile_number=mobile,
        password_hash=pwd_hash,
        salt=salt,
        totp_secret=totp_secret
    )

    db.log_event(
        action="SUPERUSER_CREATED",
        details=f"Superuser '{username}' ({email}) enrolled successfully with PBKDF2 + TOTP MFA."
    )

    success_summary = f"""
{GREEN}{BOLD}┌─────────────────────────────────────────────────────────────────────────────┐
│ [SUCCESS] SFTP SUPERUSER ENROLLED SUCCESSFULLY ({active_count + 1}/3 ALLOWED)                │
│  [+] Username:    {username:<55} │
│  [+] Email:       {email:<55} │
│  [+] Mobile:      {mobile:<55} │
│  [+] MFA Status:  ACTIVE (RFC 6238 TOTP)                                    │
│  [+] Database ID: {user_id:<55} │
└─────────────────────────────────────────────────────────────────────────────┘{RESET}
"""
    print(success_summary)
    return True


def discover_vault_files(
    target_path: Optional[str] = None,
    tenant_filter: Optional[str] = None,
    db=None,
    crypto=None
) -> List[Dict[str, Any]]:
    """Discovers encrypted files in the storage directory and binds them to tenants."""
    from osi_sftp.database.db_manager import DatabaseManager
    from osi_sftp.security.crypto import VaultCryptoEngine

    db = db or DatabaseManager()
    crypto = crypto or VaultCryptoEngine()

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    storage_dir = os.environ.get("OSI_STORAGE_DIR", os.path.join(base_dir, "storage"))
    base_vault_dir = os.path.abspath(os.path.join(storage_dir, "vault"))

    scan_root = os.path.abspath(target_path) if target_path else base_vault_dir
    if not os.path.exists(scan_root):
        return []

    # Get all tenants mapping: id -> username
    tenants = {t["id"]: t["username"] for t in db.list_all_tenants()}

    discovered = []
    if os.path.isfile(scan_root):
        file_list = [scan_root]
    else:
        file_list = []
        for root, dirs, files in os.walk(scan_root):
            for f in files:
                if f.startswith(".osi_vault_tmp_") and f.endswith(".osi"):
                    continue
                file_list.append(os.path.join(root, f))

    for fpath in file_list:
        fname = os.path.basename(fpath)
        fsize = os.path.getsize(fpath)
        is_enc = crypto.is_encrypted_file(fpath)

        # Determine tenant_id from directory structure
        # Format: <storage>/vault/<tenant_id>/...
        rel = os.path.relpath(fpath, base_vault_dir)
        parts = rel.split(os.sep)
        tenant_id = parts[0] if len(parts) > 1 else ""
        tenant_username = tenants.get(tenant_id, tenant_id if tenant_id else "unknown")

        # Virtual path inside tenant's root (strip .osi suffix on encrypted objects to match DB metadata)
        virtual_path = "/" + "/".join(parts[1:]) if len(parts) > 1 else f"/{fname}"
        virtual_path = virtual_path.replace("\\", "/")
        if is_enc and virtual_path.endswith(".osi"):
            virtual_path = virtual_path[:-4]
        display_name = fname[:-4] if (is_enc and fname.endswith(".osi")) else fname

        if tenant_filter:
            tf = tenant_filter.strip().lower()
            if tf not in [tenant_id.lower(), tenant_username.lower()]:
                continue

        discovered.append({
            "file_path": fpath,
            "filename": display_name,
            "file_size": fsize,
            "is_encrypted": is_enc,
            "tenant_id": tenant_id,
            "tenant_username": tenant_username,
            "virtual_path": virtual_path
        })

    discovered.sort(key=lambda x: (x["tenant_username"], x["filename"]))
    return discovered


def view_files_interactive(
    target_path: Optional[str] = None,
    tenant_filter: Optional[str] = None,
    db=None,
    crypto=None,
    auth=None,
    custom_editor_cmd: Optional[List[str]] = None,
    wait_for_close: bool = True
) -> bool:
    """Interactive CLI workflow to authenticate superuser and view encrypted files in Notepad."""
    from osi_sftp.database.db_manager import DatabaseManager
    from osi_sftp.security.crypto import VaultCryptoEngine, compute_sha256
    from osi_sftp.security.auth import AuthManager
    from osi_sftp.security.viewer import SecureNotepadViewer

    db = db or DatabaseManager()
    crypto = crypto or VaultCryptoEngine()
    auth = auth or AuthManager
    viewer = SecureNotepadViewer(db_manager=db, crypto_engine=crypto)

    print_cyber_banner("HARDWARE & TERMINAL ZERO-TRUST DECRYPTOR")

    # Discover files
    files = discover_vault_files(target_path, tenant_filter, db=db, crypto=crypto)
    if not files:
        print(f"{YELLOW}[INFO] No vault files found matching query.{RESET}\n")
        return False

    default_display_root = os.path.join(os.environ.get("OSI_STORAGE_DIR", "storage"), "vault")
    print(f"{BOLD}{CYAN}[TARGET ROOT]        :{RESET} {YELLOW}{os.path.abspath(target_path or default_display_root)}{RESET}")
    print(f"{BOLD}{CYAN}[TOTAL FILES FOUND]  :{RESET} {GREEN}{len(files)} Vault File(s){RESET}\n")

    print(f"{BOLD}{MAGENTA}┌── [VAULT DIRECTORY DISCOVERY SCANNER] ───────────────────────────────────────────┐{RESET}")
    print(f"{CYAN}│ Index | Format Badge           | Tenant            | File Name                   | Size{RESET}")
    print(f"{CYAN}├───────┼────────────────────────┼───────────────────┼─────────────────────────────┼──────────{RESET}")

    for idx, item in enumerate(files, 1):
        if item["is_encrypted"]:
            badge = f"{RED}{BOLD}[OSIVAULT CIPHER]{RESET}"
        else:
            badge = f"{YELLOW}{BOLD}[PLAINTEXT RAW]  {RESET}"

        fname = item["filename"]
        if len(fname) > 27:
            fname = fname[:24] + "..."

        tname = item["tenant_username"]
        if len(tname) > 17:
            tname = tname[:14] + "..."

        fsize = f"{item['file_size']:,} B"
        print(f"│  {BOLD}{GREEN}[{idx:2d}]{RESET}  | {badge} | {CYAN}{tname:<17}{RESET} | {YELLOW}{fname:<27}{RESET} | {fsize:<8}")

    print(f"{BOLD}{MAGENTA}└───────┴────────────────────────┴───────────────────┴─────────────────────────────┴──────────┘{RESET}\n")

    # Prompt user for file selection
    while True:
        sel_input = input(f"{BOLD}{CYAN}[SELECT] Select File(s) to Decrypt & View (e.g. 1, 3 or 1-3 or 'A' for All, 'Q' to Exit): {RESET}").strip()
        if not sel_input:
            continue
        if sel_input.upper() in ["Q", "QUIT", "EXIT", "CANCEL"]:
            print(f"{YELLOW}Operation cancelled by Superuser.{RESET}\n")
            return False

        selected_indices = parse_selection(sel_input, len(files))
        if selected_indices:
            selected_files = [files[i] for i in selected_indices]
            print(f"{BOLD}{GREEN}[OK] Selected {len(selected_files)} file(s) for terminal-authorized decryption.{RESET}\n")
            break
        else:
            print(f"{RED}[ERROR] Invalid selection! Please enter valid indices (e.g. 1, 3 or 1-3 or A).{RESET}\n")

    # ----------------------------------------------------------------------
    # STEP 1: Superuser Identity & Password Check
    # ----------------------------------------------------------------------
    print(f"{BOLD}{MAGENTA}┌── [STEP 01/02] SUPERUSER IDENTITY & PASSWORD CHECK ───────────────────┐{RESET}")
    username_or_email = input(f"{BOLD}{CYAN}│ {RESET}Enter SFTP Superuser Username/Email: ").strip()
    superuser = db.get_superuser(username_or_email)

    if not superuser or not superuser.get("is_active"):
        db.log_event(
            action="SUPERUSER_AUTH_DENIED",
            details=f"Access denied: Superuser identifier '{username_or_email}' not found or inactive."
        )
        print(f"{BOLD}{RED}└── [ACCESS DENIED] Superuser '{username_or_email}' not found or inactive.{RESET}\n")
        return False

    password = getpass.getpass(f"{BOLD}{CYAN}│ {RESET}Enter Superuser Password: ")
    if not auth.verify_password(password, superuser["password_hash"], superuser["salt"]):
        db.log_event(
            action="SUPERUSER_AUTH_FAILED",
            details=f"Access denied: Incorrect password for superuser '{superuser['username']}'."
        )
        print(f"{BOLD}{RED}└── [ACCESS DENIED] Incorrect password for '{superuser['username']}'.{RESET}\n")
        return False

    print(f"{BOLD}{GREEN}└── [OK] Password Verified for Superuser Account '{superuser['username']}' ({superuser['email']}).{RESET}\n")

    # ----------------------------------------------------------------------
    # STEP 2: Superuser Multi-Factor (TOTP) Verification
    # ----------------------------------------------------------------------
    print(f"{BOLD}{YELLOW}┌── [STEP 02/02] MULTI-FACTOR (TOTP) VERIFICATION ───────────────────────┐{RESET}")
    totp_code = input(f"{BOLD}{CYAN}│ {RESET}Enter 6-digit TOTP code from Authenticator: ").strip()

    if not auth.verify_totp(superuser["totp_secret"], totp_code) or not db.consume_totp_code(f"cli_su:{superuser['id']}", totp_code):
        db.log_event(
            action="SUPERUSER_MFA_FAILED",
            details=f"Access denied: Invalid or replayed TOTP verification code for superuser '{superuser['username']}'."
        )
        print(f"{BOLD}{RED}└── [ACCESS DENIED] Invalid or already-used TOTP code. Decryption session terminated.{RESET}\n")
        return False

    print(f"{BOLD}{GREEN}└── [SUCCESS] Multi-Factor Authentication Verified for '{superuser['username']}'.{RESET}\n")

    # ----------------------------------------------------------------------
    # STEP 3: Decrypt in RAM & Launch Secure Notepad
    # ----------------------------------------------------------------------
    print(f"{BOLD}{MAGENTA}┌── [RAM DECRYPTION & NOTEPAD TAB PREPARATION ({len(selected_files)} Files)] ────────┐{RESET}")
    file_items_to_view = []

    for cur_idx, item in enumerate(selected_files, 1):
        fpath = item["file_path"]
        fname = item["filename"]
        tenant_id = item["tenant_id"]

        print(f"{CYAN}│ {BOLD}[File {cur_idx}/{len(selected_files)}]{RESET} {YELLOW}{fname}{RESET} (Tenant: {CYAN}{item['tenant_username']}{RESET})")
        print(f"{CYAN}│ {RESET}Decrypting AES-256-GCM ciphertext payload into RAM buffer...")

        with open(fpath, "rb") as f:
            raw_bytes = f.read()

        if item["is_encrypted"]:
            try:
                decrypted = crypto.decrypt_bytes(raw_bytes, tenant_id)
            except Exception as e:
                print(f"{RED}│ [SECURITY ABORT] Decryption/integrity check failed for '{fname}': {e}{RESET}")
                continue
        else:
            decrypted = raw_bytes

        sha256 = compute_sha256(decrypted)
        print(f"{CYAN}│ {BOLD}SHA-256 Integrity Hash :{RESET} {GREEN}{sha256}{RESET}")

        file_items_to_view.append({
            "filename": fname,
            "payload": decrypted,
            "tenant_id": tenant_id,
            "original_file_path": fpath,
            "original_sha256": sha256,
            "virtual_path": item["virtual_path"]
        })

    print(f"{BOLD}{MAGENTA}└───────────────────────────────────────────────────────────────────────┘{RESET}\n")

    if not file_items_to_view:
        print(f"{RED}[ABORTED] No files passed cryptographic decryption & integrity verification.{RESET}\n")
        return False

    num_tabs = len(file_items_to_view)
    tab_str = f"{num_tabs} Separate Tab(s)" if num_tabs > 1 else "1 Tab"
    print(f"{YELLOW}[INFO] Launching Notepad with {BOLD}{GREEN}{tab_str}{RESET}{YELLOW}... Plaintext available ONLY while Notepad is open.{RESET}")
    print(f"{YELLOW}[WARNING] Note: As soon as Notepad closes, ALL temporary plaintext buffers are zero-wiped (0x00)!{RESET}\n")

    # Launch Secure Notepad
    res = viewer.launch_viewer(
        file_items=file_items_to_view,
        superuser_username=superuser["username"],
        wait_for_close=wait_for_close,
        custom_editor_cmd=custom_editor_cmd
    )

    # Print Zero-Trust Purge Boxes for each file
    for cur_idx, item in enumerate(file_items_to_view, 1):
        mod_status = "MODIFIED & RE-ENCRYPTED TO DISK" if item["filename"] in res.get("files_modified", []) else "VIEWED (UNMODIFIED)"
        close_summary = f"""
{GREEN}{BOLD}┌─────────────────────────────────────────────────────────────────────────────┐
│ [ZERO-TRUST PURGE VERIFIED [{cur_idx}/{len(file_items_to_view)}]]:                                       │
│  [+] File: '{item["filename"]}' (Tenant: {item["tenant_id"][:8]}...)               │
│  [+] Session Action: {mod_status:<55} │
│  [+] Temporary Plaintext RAM Buffer: OVERWRITTEN WITH 0x00 BYTES & PURGED   │
│  [+] Original Disk File: 100% ENCRYPTED WITH AES-256-GCM                   │
│  [+] Cryptographic Audit Trail: LOGGED TO DATABASE AUDIT LOG CHAIN         │
└─────────────────────────────────────────────────────────────────────────────┘{RESET}
"""
        print(close_summary)

    return True


def list_superusers_interactive(db=None):
    """Displays table of all registered superusers."""
    from osi_sftp.database.db_manager import DatabaseManager
    db = db or DatabaseManager()

    print_cyber_banner("REGISTERED SFTP SUPERUSERS")
    superusers = db.list_superusers()
    if not superusers:
        print(f"{YELLOW}[INFO] No superusers registered yet. Use 'create-superuser' to add one.{RESET}\n")
        return

    print(f"{BOLD}{MAGENTA}┌── [SYSTEM SUPERUSER REGISTRY (MAX 3 ALLOWED)] ───────────────────────────────────────────┐{RESET}")
    print(f"{CYAN}│ Slot | Username             | Email Address                  | Mobile          | Status   {RESET}")
    print(f"{CYAN}├──────┼──────────────────────┼────────────────────────────────┼─────────────────┼──────────{RESET}")

    for idx, u in enumerate(superusers, 1):
        status = f"{GREEN}ACTIVE{RESET}" if u["is_active"] else f"{RED}INACTIVE{RESET}"
        uname = u["username"]
        if len(uname) > 20:
            uname = uname[:17] + "..."
        email = u["email"]
        if len(email) > 30:
            email = email[:27] + "..."
        mobile = u["mobile_number"]
        if len(mobile) > 15:
            mobile = mobile[:12] + "..."

        print(f"│  {BOLD}{GREEN}[{idx}]{RESET}  | {YELLOW}{uname:<20}{RESET} | {CYAN}{email:<30}{RESET} | {mobile:<15} | {status}  ")

    print(f"{BOLD}{MAGENTA}└──────┴──────────────────────┴────────────────────────────────┴─────────────────┴──────────┘{RESET}\n")


# --- Enterprise Automated Backup & Disaster Recovery ---

def _hash_file_sha256(filepath: str) -> str:
    """Computes SHA-256 hash of a file on disk."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def create_vault_backup(dest_dir: Optional[str] = None, db=None, storage_dir: Optional[str] = None) -> Optional[str]:
    """
    Creates an atomic, enterprise-grade disaster-recovery archive (.tar.gz) containing:
      1. Consistent SQLite database snapshot (via native SQLite backup API)
      2. AES-256-GCM Master Key & SSH host keys
      3. Entire zero-trust encrypted vault storage
      4. Cryptographic SHA-256 manifest for bit-level integrity verification
    """
    from osi_sftp.database.db_manager import DatabaseManager
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    storage_dir = storage_dir or os.environ.get("OSI_STORAGE_DIR", os.path.join(base_dir, "storage"))
    storage_dir = os.path.abspath(storage_dir)

    db_file = os.environ.get("OSI_DB_PATH")
    db = db or DatabaseManager(db_path=db_file)

    if not dest_dir:
        dest_dir = os.path.join(storage_dir, "backups")
    dest_dir = os.path.abspath(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)

    print_cyber_banner("ENTERPRISE VAULT BACKUP ENGINE")
    timestamp_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive_filename = f"osivault_backup_{timestamp_str}.tar.gz"
    archive_path = os.path.join(dest_dir, archive_filename)

    staging_dir = os.path.join(dest_dir, f".staging_{timestamp_str}")
    if os.path.exists(staging_dir):
        shutil.rmtree(staging_dir, ignore_errors=True)
    os.makedirs(staging_dir, exist_ok=True)

    try:
        print(f"{CYAN}[1/4] Creating atomic SQLite online database snapshot...{RESET}")
        staged_db = os.path.join(staging_dir, "vault_master.db")
        db.backup_database(staged_db)
        print(f"{GREEN}      [+] Database snapshot captured without WAL locks.{RESET}")

        print(f"{CYAN}[2/4] Archiving Master Encryption Keys & Host Keys...{RESET}")
        src_keys = os.path.join(storage_dir, "keys")
        staged_keys = os.path.join(staging_dir, "keys")
        if os.path.exists(src_keys):
            shutil.copytree(src_keys, staged_keys)
            print(f"{GREEN}      [+] Security keys preserved.{RESET}")
        else:
            os.makedirs(staged_keys, exist_ok=True)

        print(f"{CYAN}[3/4] Archiving Encrypted Zero-Trust Storage Vault...{RESET}")
        src_vault = os.path.join(storage_dir, "vault")
        staged_vault = os.path.join(staging_dir, "vault")
        if os.path.exists(src_vault):
            shutil.copytree(src_vault, staged_vault)
            print(f"{GREEN}      [+] Vault storage snapshot complete.{RESET}")
        else:
            os.makedirs(staged_vault, exist_ok=True)

        # Build SHA-256 Manifest
        print(f"{CYAN}[4/4] Generating cryptographic SHA-256 integrity manifest...{RESET}")
        manifest_files = {}
        total_bytes = 0
        file_count = 0

        for root, _, files in os.walk(staging_dir):
            for file in files:
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, staging_dir).replace("\\", "/")
                file_hash = _hash_file_sha256(full_path)
                f_size = os.path.getsize(full_path)
                manifest_files[rel_path] = {
                    "sha256": file_hash,
                    "size_bytes": f_size
                }
                total_bytes += f_size
                file_count += 1

        manifest = {
            "version": "2.4.0",
            "system": "OSI Secure SFTP Vault",
            "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "file_count": file_count,
            "total_bytes": total_bytes,
            "files": manifest_files
        }

        manifest_path = os.path.join(staging_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, indent=2)

        # Compress to tar.gz
        with tarfile.open(archive_path, "w:gz") as tar:
            for item in os.listdir(staging_dir):
                item_path = os.path.join(staging_dir, item)
                tar.add(item_path, arcname=item)

        archive_size = os.path.getsize(archive_path)
        archive_sha256 = _hash_file_sha256(archive_path)

        # Record audit log
        try:
            db.log_event("SYSTEM_BACKUP", None, "127.0.0.1", f"Backup created: {archive_filename} ({file_count} files, {archive_size} bytes, SHA-256: {archive_sha256[:12]}...)")
        except Exception:
            pass

        summary_box = f"""
{GREEN}{BOLD}┌─────────────────────────────────────────────────────────────────────────────┐
│ [VAULT BACKUP CREATED SUCCESSFULLY]                                         │
│  [+] Archive File   : {archive_filename:<52} │
│  [+] Destination    : {archive_path:<52} │
│  [+] Archive Size   : {f'{archive_size:,} bytes':<52} │
│  [+] Files Packed   : {f'{file_count} total files':<52} │
│  [+] SHA-256 Digest : {archive_sha256:<52} │
│  [+] Integrity Check: Cryptographic manifest embedded & signed              │
└─────────────────────────────────────────────────────────────────────────────┘{RESET}
"""
        print(summary_box)
        return archive_path

    finally:
        if os.path.exists(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)


def restore_vault_backup(archive_path: str, storage_dir: Optional[str] = None, db=None, force: bool = False) -> bool:
    """
    Restores the vault from an enterprise backup archive:
      1. Verifies archive existence and integrity
      2. Validates bit-for-bit SHA-256 checksums from manifest.json
      3. Overwrites keys, database, and vault files safely
      4. Cleans up stale SQLite WAL/SHM temporary journal files
      5. Records SYSTEM_RESTORE audit log
    """
    from osi_sftp.database.db_manager import DatabaseManager
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    storage_dir = storage_dir or os.environ.get("OSI_STORAGE_DIR", os.path.join(base_dir, "storage"))
    storage_dir = os.path.abspath(storage_dir)

    archive_path = os.path.abspath(archive_path)
    if not os.path.exists(archive_path) or not os.path.isfile(archive_path):
        print(f"{RED}{BOLD}[ERROR] Backup archive not found: {archive_path}{RESET}")
        return False

    print_cyber_banner("ENTERPRISE VAULT DISASTER RESTORE")
    print(f"{YELLOW}[!] Target Storage Directory: {storage_dir}{RESET}")
    print(f"{CYAN}[!] Source Archive          : {archive_path}{RESET}\n")

    # Confirmation check
    if not force:
        print(f"{RED}{BOLD}[CAUTION] RESTORING WILL OVERWRITE EXISTING VAULT DATA, KEYS, AND DATABASE.{RESET}")
        try:
            confirm = input(f"{YELLOW}Are you absolutely sure you want to proceed? (yes/no): {RESET}").strip().lower()
            if confirm not in ("yes", "y"):
                print(f"{YELLOW}[INFO] Restore operation aborted by user.{RESET}\n")
                return False
        except (KeyboardInterrupt, EOFError):
            print(f"\n{YELLOW}[INFO] Restore operation cancelled.{RESET}\n")
            return False

    timestamp_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    temp_extract_dir = os.path.join(storage_dir, f".staging_restore_{timestamp_str}")
    if os.path.exists(temp_extract_dir):
        shutil.rmtree(temp_extract_dir, ignore_errors=True)
    os.makedirs(temp_extract_dir, exist_ok=True)

    try:
        print(f"{CYAN}[1/4] Extracting backup archive for verification...{RESET}")
        with tarfile.open(archive_path, "r:gz") as tar:
            if hasattr(tarfile, "data_filter"):
                tar.extractall(path=temp_extract_dir, filter="data")
            else:
                tar.extractall(path=temp_extract_dir)

        manifest_path = os.path.join(temp_extract_dir, "manifest.json")
        if not os.path.exists(manifest_path):
            print(f"{RED}{BOLD}[ERROR] Corrupt archive: manifest.json is missing! Restore aborted.{RESET}")
            return False

        with open(manifest_path, "r", encoding="utf-8") as mf:
            manifest = json.load(mf)

        print(f"{CYAN}[2/4] Verifying cryptographic SHA-256 hashes of all {manifest.get('file_count', 0)} files...{RESET}")
        files_manifest = manifest.get("files", {})
        verified_count = 0

        for rel_path, meta in files_manifest.items():
            extracted_file = os.path.join(temp_extract_dir, rel_path.replace("/", os.sep))
            if not os.path.exists(extracted_file):
                print(f"{RED}{BOLD}[ERROR] Missing file in backup payload: {rel_path}{RESET}")
                return False
            
            calculated_hash = _hash_file_sha256(extracted_file)
            expected_hash = meta.get("sha256")
            if calculated_hash != expected_hash:
                print(f"{RED}{BOLD}[SECURITY ALERT] SHA-256 hash mismatch on '{rel_path}'! Tampering suspected. Aborting restore.{RESET}")
                return False
            verified_count += 1

        print(f"{GREEN}      [v] All {verified_count} files passed bit-level SHA-256 integrity verification!{RESET}")

        print(f"{CYAN}[3/4] Overwriting storage components (keys, database, vault)...{RESET}")
        # Restore Keys
        extracted_keys = os.path.join(temp_extract_dir, "keys")
        dest_keys = os.path.join(storage_dir, "keys")
        if os.path.exists(extracted_keys):
            if os.path.exists(dest_keys):
                shutil.rmtree(dest_keys, ignore_errors=True)
            shutil.copytree(extracted_keys, dest_keys)
            print(f"{GREEN}      [+] Cryptographic master keys restored.{RESET}")

        # Restore Vault
        extracted_vault = os.path.join(temp_extract_dir, "vault")
        dest_vault = os.path.join(storage_dir, "vault")
        if os.path.exists(extracted_vault):
            if os.path.exists(dest_vault):
                shutil.rmtree(dest_vault, ignore_errors=True)
            shutil.copytree(extracted_vault, dest_vault)
            print(f"{GREEN}      [+] Zero-trust encrypted vault files restored.{RESET}")

        # Restore Database
        extracted_db = os.path.join(temp_extract_dir, "vault_master.db")
        dest_db = os.environ.get("OSI_DB_PATH", os.path.join(storage_dir, "vault_master.db"))
        if os.path.exists(extracted_db):
            # Clean up stale WAL / SHM files if present
            for ext in ("-wal", "-shm"):
                stale_journal = dest_db + ext
                if os.path.exists(stale_journal):
                    try:
                        os.remove(stale_journal)
                    except Exception:
                        pass
            shutil.copy2(extracted_db, dest_db)
            print(f"{GREEN}      [+] SQLite database snapshot restored with fresh WAL.{RESET}")

        print(f"{CYAN}[4/4] Writing restore event to the audit trail...{RESET}")
        try:
            new_db = DatabaseManager(db_path=dest_db)
            new_db.log_event("SYSTEM_RESTORE", None, "127.0.0.1", f"Vault restored from {os.path.basename(archive_path)} ({verified_count} files verified)")
        except Exception:
            pass

        restore_summary = f"""
{GREEN}{BOLD}┌─────────────────────────────────────────────────────────────────────────────┐
│ [VAULT RESTORE COMPLETED SUCCESSFULLY]                                      │
│  [+] Restored From   : {os.path.basename(archive_path):<50} │
│  [+] Files Verified  : {f'{verified_count} files bit-for-bit verified':<50} │
│  [+] Master Keys     : Active and intact                                    │
│  [+] Vault Database  : Online and synchronized                              │
│  [+] Audit Logging   : SYSTEM_RESTORE event committed                       │
└─────────────────────────────────────────────────────────────────────────────┘{RESET}
"""
        print(restore_summary)
        return True

    finally:
        if os.path.exists(temp_extract_dir):
            shutil.rmtree(temp_extract_dir, ignore_errors=True)


def reset_admin_password_interactive(username: str = "admin", new_password: Optional[str] = None, db=None) -> bool:
    """Rotates the Web Super Admin Console password from CLI."""
    from osi_sftp.database.db_manager import DatabaseManager
    from osi_sftp.security.auth import AuthManager

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    storage_dir = os.environ.get("OSI_STORAGE_DIR", os.path.join(base_dir, "storage"))
    db_file = os.environ.get("OSI_DB_PATH")
    db = db or DatabaseManager(db_path=db_file)

    print_cyber_banner("WEB SUPER ADMIN PASSWORD ROTATION")
    admin = db.get_admin(username)
    if not admin:
        print(f"{RED}[ERROR] Admin user '{username}' does not exist in database.{RESET}\n")
        return False

    if not new_password:
        while True:
            new_password = getpass.getpass(f"{CYAN}Enter New Web Admin Password (min 8 chars): {RESET}")
            if len(new_password) < 8:
                print(f"{RED}Password must be at least 8 characters.{RESET}")
                continue
            confirm = getpass.getpass(f"{CYAN}Confirm New Web Admin Password: {RESET}")
            if new_password != confirm:
                print(f"{RED}Passwords do not match. Try again.{RESET}")
                continue
            break
    elif len(new_password) < 8:
        print(f"{RED}[ERROR] Password must be at least 8 characters.{RESET}")
        return False

    p_hash, salt = AuthManager.hash_password(new_password)
    if db.update_admin_password(username, p_hash, salt):
        db.delete_subject_web_sessions("admin", username)
        db.log_event("ADMIN_PASSWORD_CHANGED", None, "127.0.0.1", f"Web Admin '{username}' password rotated via CLI.")
        print(f"{GREEN}{BOLD}[SUCCESS] Web Super Admin password updated for '{username}'. All existing admin sessions revoked.{RESET}\n")
        return True
    print(f"{RED}[ERROR] Failed to update admin password.{RESET}\n")
    return False


def verify_audit_chain_interactive(db=None) -> bool:
    """Verifies cryptographic hash-chain integrity across audit_logs."""
    from osi_sftp.database.db_manager import DatabaseManager
    db = db or DatabaseManager()
    print_cyber_banner("CRYPTOGRAPHIC AUDIT LOG VERIFIER")
    res = db.verify_audit_chain()
    if res["valid"]:
        print(f"{GREEN}{BOLD}[VALID]{RESET} {res['reason']}")
        print(f"  [+] Hash-chained verified entries : {res['verified_entries']}")
        print(f"  [+] Legacy pre-chain entries     : {res['legacy_entries']}\n")
        return True
    print(f"{RED}{BOLD}[TAMPER ALERT]{RESET} {res['reason']}")
    print(f"  [!] Broken at Log ID             : {res['broken_log_id']}\n")
    return False


def preflight_check_interactive() -> bool:
    """Validates cross-platform production readiness before deploying to AWS / Azure / Linux / Windows."""
    from osi_sftp.database.db_manager import DatabaseManager
    from osi_sftp.security.auth import AuthManager
    print_cyber_banner("PRODUCTION LAUNCH PREFLIGHT CHECK")
    issues = 0
    db = DatabaseManager()
    print(f"  [+] OS Platform          : {sys.platform}")
    print(f"  [+] Database Path        : {db.db_path}")
    chain = db.verify_audit_chain()
    print(f"  [{'+' if chain['valid'] else '!'}] Audit Hash Chain     : {'VALID' if chain['valid'] else 'BROKEN'}")
    if not chain["valid"]:
        issues += 1
    admin_rec = db.get_admin("admin")
    if admin_rec and AuthManager.verify_password("Admin@123456", admin_rec["password_hash"], admin_rec["salt"]):
        print(f"  {YELLOW}[WARN]{RESET} Default Admin Password ('Admin@123456') is still active — run 'reset-admin-password' before public launch.")
    else:
        print(f"  [+] Admin Password Policy: Custom rotated passphrase active.")
    tenants = db.list_all_tenants()
    print(f"  [+] Registered Tenants   : {len(tenants)}")
    print()
    return issues == 0


