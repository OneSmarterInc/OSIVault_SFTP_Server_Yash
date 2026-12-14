#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — SQLite -> PostgreSQL 18 Live Data Migrator
=================================================================
Safely copies all existing records (Superusers, Admins, Tenants, Organizations,
Users, Groups, ACLs, Automations, Scheduled Transfers, Jobs, Share Links,
File Metadata, and Hash-Chained Audit Logs) from SQLite to PostgreSQL without
breaking primary keys, foreign keys, BIGSERIAL sequences, or audit hash chains.

Usage:
    python migrate_sqlite_to_postgres.py
"""

import os
import sys
import sqlite3
import urllib.parse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.database.db_manager import DatabaseManager, _load_config_database_url

TABLE_ORDER = [
    "admin_users",
    "sftp_superusers",
    "tenants",
    "ssh_public_keys",
    "file_metadata",
    "invitations",
    "web_sessions",
    "used_totp_codes",
    "organizations",
    "org_users",
    "org_invitations",
    "org_groups",
    "org_group_members",
    "folder_permissions",
    "partner_channels",
    "automation_rules",
    "org_ssh_public_keys",
    "org_file_metadata",
    "org_workspaces",
    "org_api_keys",
    "org_inboxes",
    "scheduled_transfers",
    "transfer_jobs",
    "share_links",
    "audit_logs",
]

SERIAL_TABLES = {
    "sftp_superusers",
    "ssh_public_keys",
    "file_metadata",
    "folder_permissions",
    "org_ssh_public_keys",
    "org_file_metadata",
    "audit_logs",
}


def migrate(sqlite_path: str, pg_dsn: str, pg_schema: str = "public") -> dict:
    # Initialize full schema on PostgreSQL target first
    pg_db = DatabaseManager(database_url=pg_dsn, pg_schema=pg_schema)

    summary = {"sqlite_path": sqlite_path, "tables": {}, "audit_valid": False}
    if not os.path.isfile(sqlite_path):
        print(f"[!] SQLite file not found at {sqlite_path} — fresh PostgreSQL schema initialized.")
        summary["audit_valid"] = pg_db.verify_audit_chain()["valid"]
        pg_db.close()
        return summary

    sq_conn = sqlite3.connect(sqlite_path)
    sq_conn.row_factory = sqlite3.Row
    try:
        sq_cur = sq_conn.cursor()
        sq_cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        existing_sq_tables = {r[0] for r in sq_cur.fetchall()}

        with pg_db._get_connection() as pg_conn:
            raw_cur = pg_conn._conn.cursor()
            for tbl in TABLE_ORDER:
                if tbl not in existing_sq_tables:
                    continue
                rows = sq_cur.execute(f"SELECT * FROM {tbl}").fetchall()
                if not rows:
                    summary["tables"][tbl] = 0
                    continue

                cols = list(rows[0].keys())
                # Avoid inserting a stale partial audit_logs row over existing PG logs if already populated
                raw_cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                already_cnt = int(raw_cur.fetchone()[0])
                if tbl == "audit_logs" and already_cnt > 0:
                    summary["tables"][tbl] = f"skipped ({already_cnt} already in PG)"
                    continue

                col_sql = ", ".join(cols)
                placeholders = ", ".join(["%s"] * len(cols))
                sql = f"INSERT INTO {tbl} ({col_sql}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"
                raw_cur.executemany(sql, [tuple(r[c] for c in cols) for r in rows])
                summary["tables"][tbl] = len(rows)

                if tbl in SERIAL_TABLES:
                    raw_cur.execute(
                        f"SELECT setval(pg_get_serial_sequence('{tbl}', 'id'), COALESCE((SELECT MAX(id) FROM {tbl}), 1), true)"
                    )
            pg_conn.commit()
    finally:
        sq_conn.close()

    chain = pg_db.verify_audit_chain()
    summary["audit_valid"] = chain["valid"]
    summary["audit_verified_entries"] = chain.get("verified_entries", 0)
    pg_db.close()
    return summary


if __name__ == "__main__":
    sq_default = os.path.join(ROOT_DIR, "storage", "vault_master.db")
    sqlite_file = sys.argv[1] if len(sys.argv) > 1 else sq_default
    dsn = os.environ.get("OSI_DATABASE_URL") or _load_config_database_url()
    if not dsn:
        print("[ERROR] No PostgreSQL DSN found in OSI_DATABASE_URL or config.json")
        sys.exit(1)

    parsed = urllib.parse.urlparse(dsn)
    safe_dsn_display = f"{parsed.scheme}://{parsed.username}:****@{parsed.hostname}:{parsed.port}{parsed.path}"
    print(f"[*] Migrating SQLite -> PostgreSQL: {sqlite_file} -> {safe_dsn_display}")
    res = migrate(sqlite_file, dsn)
    for t, cnt in res["tables"].items():
        if cnt:
            print(f"  [+] {t:<24}: {cnt}")
    print(f"  [{'+' if res['audit_valid'] else '!'}] Audit Hash Chain Intact : {res['audit_valid']} ({res.get('audit_verified_entries', 0)} entries)")
    sys.exit(0 if res["audit_valid"] else 1)
