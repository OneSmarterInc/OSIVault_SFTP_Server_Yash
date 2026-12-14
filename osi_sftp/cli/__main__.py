"""
Entry point when running python -m osi_sftp.cli
"""

import sys
import argparse
from osi_sftp.cli.commands import (
    create_superuser_interactive,
    view_files_interactive,
    list_superusers_interactive,
    discover_vault_files,
    create_vault_backup,
    restore_vault_backup,
    reset_admin_password_interactive,
    verify_audit_chain_interactive,
    preflight_check_interactive
)

def main():
    parser = argparse.ArgumentParser(
        prog="manage_vault",
        description="OSI Secure SFTP Vault — Enterprise Superuser Terminal Management & Decryption Console"
    )
    subparsers = parser.add_subparsers(dest="command", help="Sub-commands available")

    # Command: create-superuser
    subparsers.add_parser("create-superuser", help="Enroll a new SFTP Superuser (Max 3 with MFA)")

    # Command: view-files
    view_parser = subparsers.add_parser("view-files", help="Authenticate & view/edit encrypted files in RAM via Notepad")
    view_parser.add_argument("path", nargs="?", default=None, help="Target file or directory path (defaults to storage/vault)")
    view_parser.add_argument("--tenant", dest="tenant", default=None, help="Filter files by tenant ID or username")

    # Command: list-superusers
    subparsers.add_parser("list-superusers", help="List registered SFTP Superusers")

    # Command: list-files
    list_parser = subparsers.add_parser("list-files", help="List all vault files on disk")
    list_parser.add_argument("--tenant", dest="tenant", default=None, help="Filter by tenant ID or username")

    # Command: backup
    backup_parser = subparsers.add_parser("backup", help="Create an atomic enterprise backup (.tar.gz) of the vault")
    backup_parser.add_argument("--dest", dest="dest", default=None, help="Destination directory for the backup archive")

    # Command: restore
    restore_parser = subparsers.add_parser("restore", help="Restore vault from an enterprise backup archive")
    restore_parser.add_argument("archive", help="Path to the .tar.gz backup archive")
    restore_parser.add_argument("--force", action="store_true", help="Force restore without interactive confirmation")

    # Command: reset-admin-password
    reset_pw_parser = subparsers.add_parser("reset-admin-password", help="Rotate the Web Super Admin Console password")
    reset_pw_parser.add_argument("--username", default="admin", help="Admin username (default: admin)")

    # Command: verify-audit
    subparsers.add_parser("verify-audit", help="Verify cryptographic hash-chain integrity of audit logs")

    # Command: preflight
    subparsers.add_parser("preflight", help="Run production hosting preflight diagnostics")

    args = parser.parse_args()

    if args.command == "create-superuser":
        create_superuser_interactive()
    elif args.command == "view-files":
        view_files_interactive(target_path=args.path, tenant_filter=args.tenant)
    elif args.command == "list-superusers":
        list_superusers_interactive()
    elif args.command == "backup":
        create_vault_backup(dest_dir=args.dest)
    elif args.command == "restore":
        restore_vault_backup(archive_path=args.archive, force=args.force)
    elif args.command == "reset-admin-password":
        reset_admin_password_interactive(username=args.username)
    elif args.command == "verify-audit":
        ok = verify_audit_chain_interactive()
        sys.exit(0 if ok else 1)
    elif args.command == "preflight":
        ok = preflight_check_interactive()
        sys.exit(0 if ok else 1)
    elif args.command == "list-files":
        files = discover_vault_files(tenant_filter=args.tenant)
        print(f"\nFound {len(files)} files:")
        for f in files:
            enc_tag = "[ENCRYPTED]" if f["is_encrypted"] else "[PLAINTEXT]"
            print(f"  {enc_tag} {f['tenant_username']}: {f['virtual_path']} ({f['file_size']} bytes)")
        print()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
