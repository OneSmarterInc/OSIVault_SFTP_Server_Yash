"""
OSI Secure SFTP Vault — Carrier-Grade Database Manager (SQLite with WAL mode)
Handles multi-tenant accounts, invitations, audit logs, SSH public keys,
granular permissions, IP whitelisting, webhooks, and SHA-256 file metadata.
"""

import os
import time
import json
import hmac
import queue
import hashlib
import secrets
import sqlite3
import datetime
import threading
from contextlib import contextmanager
from typing import Optional, List, Dict, Any

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "storage", "vault_master.db"
)
CONFIG_JSON_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "config.json"
)

DEFAULT_PERMISSIONS = {
    "upload": True,
    "download": True,
    "delete": True,
    "rename": True,
    "mkdir": True
}


def _load_config_database_url() -> str:
    try:
        if os.path.isfile(CONFIG_JSON_PATH):
            with open(CONFIG_JSON_PATH, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            return (cfg.get("storage", {}) or {}).get("database_url", "").strip()
    except Exception:
        pass
    return ""


def _is_pg_dsn(target: Optional[str]) -> bool:
    t = (target or "").strip().lower()
    return t.startswith("postgresql://") or t.startswith("postgres://")


class DatabaseManager:
    def __init__(
        self,
        db_path: Optional[str] = None,
        database_url: Optional[str] = None,
        pg_schema: Optional[str] = None,
    ):
        resolved_target = (database_url or "").strip() or (db_path or "").strip()
        if not resolved_target:
            env_url = os.environ.get("OSI_DATABASE_URL", "").strip()
            env_db = os.environ.get("OSI_DB_PATH", "").strip()
            cfg_url = _load_config_database_url()
            if env_url:
                resolved_target = env_url
            elif env_db:
                resolved_target = env_db
            elif cfg_url:
                resolved_target = cfg_url
            elif os.environ.get("OSI_STORAGE_DIR"):
                resolved_target = os.path.join(os.environ["OSI_STORAGE_DIR"], "vault_master.db")
            else:
                resolved_target = DEFAULT_DB_PATH

        self.is_postgres = _is_pg_dsn(resolved_target)
        self.backend_name = "postgresql" if self.is_postgres else "sqlite"
        self.pg_schema = (pg_schema or os.environ.get("OSI_PG_SCHEMA", "public")).strip() or "public"
        self._audit_lock = threading.RLock()
        self._closed = False

        if self.is_postgres:
            self.database_url = resolved_target
            self.db_path = resolved_target
            pool_sz = max(16, int(os.environ.get("OSI_DB_POOL_SIZE", "64")))
            self._pool = queue.LifoQueue(maxsize=pool_sz)
        else:
            self.database_url = ""
            self.db_path = os.path.abspath(resolved_target)
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            self._pool = queue.LifoQueue(maxsize=32)

        self._init_db()
        from .org_store import OrgStore
        from .share_store import ShareStore
        self.orgs = OrgStore(self)
        self.shares = ShareStore(self)

    def _create_raw_connection(self):
        if self.is_postgres:
            from .pg_adapter import _PgConnWrapper
            return _PgConnWrapper(self.database_url, schema=self.pg_schema)
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-32768;")
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def close(self):
        """Drains and closes all pooled database connections cleanly."""
        self._closed = True
        while True:
            try:
                conn = self._pool.get_nowait()
                conn.close()
            except queue.Empty:
                break

    @contextmanager
    def _get_connection(self):
        if self._closed:
            conn = self._create_raw_connection()
            try:
                with conn:
                    yield conn
            finally:
                conn.close()
            return

        try:
            conn = self._pool.get_nowait()
        except queue.Empty:
            conn = self._create_raw_connection()

        broken = False
        try:
            with conn:
                yield conn
        except Exception:
            broken = True
            raise
        finally:
            if not broken and conn.in_transaction:
                try:
                    conn.rollback()
                except Exception:
                    broken = True
            if self._closed or broken:
                try:
                    conn.close()
                except Exception:
                    pass
            else:
                try:
                    self._pool.put_nowait(conn)
                except queue.Full:
                    conn.close()

    def _ensure_columns(self, cursor, table_name: str, column_defs: Dict[str, str]):
        if self.is_postgres:
            from .pg_adapter import ensure_pg_columns
            ensure_pg_columns(cursor, table_name, column_defs, schema=self.pg_schema)
            return
        cursor.execute(f"PRAGMA table_info({table_name});")
        existing = {c[1] for c in cursor.fetchall()}
        for col, col_type in column_defs.items():
            if col not in existing:
                cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {col} {col_type};")

    def _init_db(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 1. Tenants table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                salt TEXT,
                totp_secret TEXT,
                totp_enabled INTEGER DEFAULT 0,
                quota_bytes INTEGER DEFAULT 5368709120,
                is_active INTEGER DEFAULT 0,
                permissions TEXT DEFAULT '{"upload": true, "download": true, "delete": true, "rename": true, "mkdir": true}',
                allowed_ips TEXT DEFAULT '*',
                webhook_url TEXT DEFAULT '',
                organization_name TEXT DEFAULT '',
                plan_tier TEXT DEFAULT 'starter',
                max_connections INTEGER DEFAULT 0,
                plan_expires_at TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            self._ensure_columns(cursor, "tenants", {
                "permissions": "TEXT DEFAULT '{\"upload\": true, \"download\": true, \"delete\": true, \"rename\": true, \"mkdir\": true}'",
                "allowed_ips": "TEXT DEFAULT '*'",
                "webhook_url": "TEXT DEFAULT ''",
                "organization_name": "TEXT DEFAULT ''",
                "plan_tier": "TEXT DEFAULT 'starter'",
                "max_connections": "INTEGER DEFAULT 0",
                "plan_expires_at": "TEXT DEFAULT ''",
            })

            # 2. SSH Public Keys table (for passwordless / key-based SFTP auth)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS ssh_public_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                key_title TEXT DEFAULT 'Default Key',
                public_key TEXT NOT NULL,
                fingerprint TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
            );
            """)

            # 3. File Metadata table (for SHA-256 integrity, tamper detection, and file manager)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS file_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                virtual_path TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(tenant_id, virtual_path),
                FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
            );
            """)

            # 4. Invitations table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS invitations (
                token TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                quota_bytes INTEGER DEFAULT 5368709120,
                organization_name TEXT DEFAULT '',
                plan_tier TEXT DEFAULT 'starter',
                max_connections INTEGER DEFAULT 0,
                plan_expires_at TEXT DEFAULT '',
                is_used INTEGER DEFAULT 0,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)
            self._ensure_columns(cursor, "invitations", {
                "organization_name": "TEXT DEFAULT ''",
                "plan_tier": "TEXT DEFAULT 'starter'",
                "max_connections": "INTEGER DEFAULT 0",
                "plan_expires_at": "TEXT DEFAULT ''",
            })

            # 5. Audit Logs table (with cryptographic hash chain)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT,
                action TEXT NOT NULL,
                ip_address TEXT,
                details TEXT,
                prev_hash TEXT DEFAULT '',
                entry_hash TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)
            self._ensure_columns(cursor, "audit_logs", {
                "prev_hash": "TEXT DEFAULT ''",
                "entry_hash": "TEXT DEFAULT ''",
            })

            # 6. Super Admin table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS admin_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                totp_secret TEXT DEFAULT '',
                totp_enabled INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)
            self._ensure_columns(cursor, "admin_users", {
                "totp_secret": "TEXT DEFAULT ''",
                "totp_enabled": "INTEGER DEFAULT 0",
            })

            # 7. SFTP Superusers table (Carrier-grade CLI Admin with MFA & strict max 3 policy)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS sftp_superusers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                mobile_number TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 8. Persistent Web Sessions table (Survives restarts & supports multi-worker)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS web_sessions (
                token TEXT PRIMARY KEY,
                session_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 9. Used TOTP Codes table (Replay defense within valid TOTP window)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS used_totp_codes (
                scope_key TEXT NOT NULL,
                code TEXT NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (scope_key, code)
            );
            """)

            # 10. Shared Brute-Force Rate Limit State (Supports horizontal multi-node deployments)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS rate_limit_entries (
                rate_key TEXT PRIMARY KEY,
                failures_json TEXT NOT NULL DEFAULT '[]',
                locked_until REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL DEFAULT 0.0
            );
            """)

            # Performance Indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_filemeta_tenant_path ON file_metadata(tenant_id, virtual_path);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_subject ON web_sessions(session_type, subject_id);")
            conn.commit()

    # --- SFTP Superusers Management (Terminal CLI Superusers) ---
    def count_active_superusers(self) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM sftp_superusers WHERE is_active = 1")
            return cursor.fetchone()[0]

    def create_superuser(
        self,
        username: str,
        email: str,
        mobile_number: str,
        password_hash: str,
        salt: str,
        totp_secret: str,
    ) -> int:
        """Creates a new Superuser. Enforces strict maximum of 3 active superusers."""
        if self.count_active_superusers() >= 3:
            raise ValueError("Maximum limit of 3 active SFTP Superusers reached for this system.")

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO sftp_superusers (username, email, mobile_number, password_hash, salt, totp_secret, is_active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
            """, (username.strip(), email.strip().lower(), mobile_number.strip(), password_hash, salt, totp_secret))
            conn.commit()
            return cursor.lastrowid

    def get_superuser(self, identifier: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            clean_id = identifier.strip().lower()
            cursor.execute("""
                SELECT * FROM sftp_superusers 
                WHERE LOWER(username) = ? OR LOWER(email) = ?
            """, (clean_id, clean_id))
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_superusers(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, email, mobile_number, is_active, created_at, updated_at FROM sftp_superusers ORDER BY created_at ASC")
            return [dict(row) for row in cursor.fetchall()]

    def deactivate_superuser(self, username: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE sftp_superusers SET is_active = 0, updated_at = CURRENT_TIMESTAMP WHERE username = ?", (username.strip(),))
            conn.commit()
            return cursor.rowcount > 0

    def update_superuser_password(self, username: str, password_hash: str, salt: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE sftp_superusers SET password_hash = ?, salt = ?, updated_at = CURRENT_TIMESTAMP WHERE LOWER(username) = LOWER(?)",
                (password_hash, salt, username.strip())
            )
            conn.commit()
            return cursor.rowcount > 0

    # --- Admin Authentication ---
    def get_admin(self, username: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM admin_users WHERE username = ?", (username,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def create_admin_if_not_exists(self, username: str, password_hash: str, salt: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT username FROM admin_users WHERE username = ?", (username,))
            if not cursor.fetchone():
                cursor.execute(
                    "INSERT INTO admin_users (username, password_hash, salt) VALUES (?, ?, ?)",
                    (username, password_hash, salt)
                )
                conn.commit()

    def update_admin_password(self, username: str, password_hash: str, salt: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE admin_users SET password_hash = ?, salt = ? WHERE username = ?",
                (password_hash, salt, username)
            )
            conn.commit()
            return cursor.rowcount > 0

    def set_admin_totp(self, username: str, totp_secret: str, enabled: bool) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE admin_users SET totp_secret = ?, totp_enabled = ? WHERE username = ?",
                (totp_secret if enabled else "", 1 if enabled else 0, username)
            )
            conn.commit()
            return cursor.rowcount > 0

    # --- Persistent Web Sessions & Replay Guard ---
    def create_web_session(self, token: str, session_type: str, subject_id: str, ttl_seconds: int = 43200):
        expires_at = time.time() + ttl_seconds
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM web_sessions WHERE expires_at < ?", (time.time(),))
            cursor.execute("""
                INSERT INTO web_sessions (token, session_type, subject_id, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(token) DO UPDATE SET
                    session_type = excluded.session_type,
                    subject_id = excluded.subject_id,
                    expires_at = excluded.expires_at
            """, (token, session_type, subject_id, expires_at))
            conn.commit()

    def get_web_session(self, token: str, session_type: str) -> Optional[str]:
        if not token:
            return None
        now = time.time()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT subject_id, expires_at FROM web_sessions WHERE token = ? AND session_type = ?",
                (token, session_type)
            )
            row = cursor.fetchone()
            if not row:
                return None
            if float(row["expires_at"]) <= now:
                cursor.execute("DELETE FROM web_sessions WHERE token = ?", (token,))
                conn.commit()
                return None
            return row["subject_id"]

    def delete_web_session(self, token: str):
        if not token:
            return
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM web_sessions WHERE token = ?", (token,))
            conn.commit()

    def delete_subject_web_sessions(self, session_type: str, subject_id: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM web_sessions WHERE session_type = ? AND subject_id = ?",
                (session_type, subject_id)
            )
            conn.commit()

    def consume_totp_code(self, scope_key: str, code: str, ttl_seconds: int = 95) -> bool:
        """
        Records a verified TOTP code to prevent replay within the TOTP drift window.
        Returns True if code was fresh and recorded; False if already consumed (replay).
        """
        now = time.time()
        clean_code = str(code).strip()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM used_totp_codes WHERE expires_at < ?", (now,))
            cursor.execute(
                "SELECT 1 FROM used_totp_codes WHERE scope_key = ? AND code = ?",
                (scope_key, clean_code)
            )
            if cursor.fetchone():
                return False
            cursor.execute(
                "INSERT INTO used_totp_codes (scope_key, code, expires_at) VALUES (?, ?, ?)",
                (scope_key, clean_code, now + ttl_seconds)
            )
            conn.commit()
            return True

    # --- Invitations ---
    def create_invitation(
        self,
        token: str,
        email: str,
        quota_bytes: int,
        expires_at: datetime.datetime,
        organization_name: str = "",
        plan_tier: str = "starter",
        max_connections: int = 0,
        plan_expires_at: str = ""
    ):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO invitations (token, email, quota_bytes, organization_name, plan_tier, max_connections, plan_expires_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token,
                    email.strip().lower(),
                    quota_bytes,
                    (organization_name or "").strip(),
                    (plan_tier or "starter").strip().lower(),
                    int(max_connections or 0),
                    (plan_expires_at or "").strip(),
                    expires_at.isoformat(),
                )
            )
            conn.commit()

    def get_invitation(self, token: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM invitations WHERE token = ?", (token,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def mark_invitation_used(self, token: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE invitations SET is_used = 1 WHERE token = ?", (token,))
            conn.commit()

    # --- Tenants ---
    def create_tenant(
        self,
        tenant_id: str,
        email: str,
        username: str,
        password_hash: str,
        salt: str,
        totp_secret: str,
        quota_bytes: int = 5368709120,
        permissions: Optional[Dict[str, bool]] = None,
        allowed_ips: str = "*",
        webhook_url: str = "",
        organization_name: str = "",
        plan_tier: str = "starter",
        max_connections: int = 0,
        plan_expires_at: str = ""
    ):
        perms_json = json.dumps(permissions if permissions else DEFAULT_PERMISSIONS)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO tenants (id, email, username, password_hash, salt, totp_secret, totp_enabled, quota_bytes, is_active, permissions, allowed_ips, webhook_url, organization_name, plan_tier, max_connections, plan_expires_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, ?, ?, ?, ?, ?)
            """, (
                tenant_id,
                email.strip().lower(),
                username.strip(),
                password_hash,
                salt,
                totp_secret,
                quota_bytes,
                perms_json,
                allowed_ips,
                webhook_url,
                (organization_name or "").strip(),
                (plan_tier or "starter").strip().lower(),
                int(max_connections or 0),
                (plan_expires_at or "").strip()
            ))
            conn.commit()

    def get_tenant_by_username_or_email(self, identifier: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cleaned = identifier.strip().lower()
            cursor.execute("SELECT * FROM tenants WHERE LOWER(username) = ? OR LOWER(email) = ?", (cleaned, cleaned))
            row = cursor.fetchone()
            if not row:
                return None
            data = dict(row)
            try:
                data["permissions"] = json.loads(data.get("permissions") or "{}")
            except Exception:
                data["permissions"] = DEFAULT_PERMISSIONS.copy()
            return data

    def get_tenant_by_id(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,))
            row = cursor.fetchone()
            if not row:
                return None
            data = dict(row)
            try:
                data["permissions"] = json.loads(data.get("permissions") or "{}")
            except Exception:
                data["permissions"] = DEFAULT_PERMISSIONS.copy()
            return data

    def list_all_tenants(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, email, username, totp_enabled, quota_bytes, is_active, permissions, allowed_ips, webhook_url, organization_name, plan_tier, max_connections, plan_expires_at, created_at FROM tenants ORDER BY created_at DESC")
            results = []
            for row in cursor.fetchall():
                item = dict(row)
                try:
                    item["permissions"] = json.loads(item.get("permissions") or "{}")
                except Exception:
                    item["permissions"] = DEFAULT_PERMISSIONS.copy()
                results.append(item)
            return results

    def update_tenant_plan(
        self,
        tenant_id: str,
        organization_name: str,
        plan_tier: str,
        quota_bytes: int,
        max_connections: int = 0,
        plan_expires_at: str = ""
    ):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE tenants
                SET organization_name = ?, plan_tier = ?, quota_bytes = ?, max_connections = ?, plan_expires_at = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (
                (organization_name or "").strip(),
                (plan_tier or "starter").strip().lower(),
                int(quota_bytes),
                int(max_connections or 0),
                (plan_expires_at or "").strip(),
                tenant_id,
            ))
            conn.commit()

    def delete_tenant(self, tenant_id: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM web_sessions WHERE session_type = 'client' AND subject_id = ?", (tenant_id,))
            cursor.execute("DELETE FROM tenants WHERE id = ?", (tenant_id,))
            conn.commit()
            return cursor.rowcount > 0

    def update_tenant_status(self, tenant_id: str, is_active: bool):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE tenants SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (1 if is_active else 0, tenant_id))
            conn.commit()

    def update_tenant_quota(self, tenant_id: str, quota_bytes: int):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE tenants SET quota_bytes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (quota_bytes, tenant_id))
            conn.commit()

    def update_tenant_security(self, tenant_id: str, permissions: Dict[str, bool], allowed_ips: str, webhook_url: str):
        perms_json = json.dumps(permissions)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE tenants 
                SET permissions = ?, allowed_ips = ?, webhook_url = ?, updated_at = CURRENT_TIMESTAMP 
                WHERE id = ?
            """, (perms_json, allowed_ips.strip(), webhook_url.strip(), tenant_id))
            conn.commit()

    # --- SSH Public Keys Management ---
    def add_ssh_public_key(self, tenant_id: str, key_title: str, public_key: str, fingerprint: str) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO ssh_public_keys (tenant_id, key_title, public_key, fingerprint) VALUES (?, ?, ?, ?)",
                (tenant_id, key_title.strip(), public_key.strip(), fingerprint.strip())
            )
            conn.commit()
            return cursor.lastrowid

    def list_ssh_public_keys(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, key_title, public_key, fingerprint, created_at FROM ssh_public_keys WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,))
            return [dict(row) for row in cursor.fetchall()]

    def delete_ssh_public_key(self, key_id: int, tenant_id: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM ssh_public_keys WHERE id = ? AND tenant_id = ?", (key_id, tenant_id))
            conn.commit()
            return cursor.rowcount > 0

    # --- File Metadata & SHA-256 Checksums ---
    def save_file_metadata(self, tenant_id: str, virtual_path: str, file_size_bytes: int, sha256_hash: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO file_metadata (tenant_id, virtual_path, file_size_bytes, sha256_hash, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(tenant_id, virtual_path) DO UPDATE SET
                    file_size_bytes = excluded.file_size_bytes,
                    sha256_hash = excluded.sha256_hash,
                    updated_at = CURRENT_TIMESTAMP
            """, (tenant_id, virtual_path, file_size_bytes, sha256_hash))
            conn.commit()

    def get_file_metadata(self, tenant_id: str, virtual_path: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM file_metadata WHERE tenant_id = ? AND virtual_path = ?", (tenant_id, virtual_path))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_all_file_metadata_map(self, tenant_id: str, dir_prefix: str = "/") -> Dict[str, Dict[str, Any]]:
        """Batch-fetches file metadata under dir_prefix in a single SQLite query (eliminates N+1 in scandir)."""
        norm_dir = dir_prefix.rstrip("/")
        like_pattern = "/%" if not norm_dir else f"{norm_dir}/%"
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT virtual_path, file_size_bytes, sha256_hash, created_at, updated_at FROM file_metadata WHERE tenant_id = ? AND virtual_path LIKE ?",
                (tenant_id, like_pattern)
            )
            return {row["virtual_path"]: dict(row) for row in cursor.fetchall()}

    def list_files_metadata(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT virtual_path, file_size_bytes, sha256_hash, created_at, updated_at FROM file_metadata WHERE tenant_id = ? ORDER BY virtual_path ASC", (tenant_id,))
            return [dict(row) for row in cursor.fetchall()]

    def delete_file_metadata(self, tenant_id: str, virtual_path: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM file_metadata WHERE tenant_id = ? AND virtual_path = ?", (tenant_id, virtual_path))
            conn.commit()

    def rename_directory_metadata(self, tenant_id: str, old_dir_vpath: str, new_dir_vpath: str):
        """Updates virtual_path for all files residing inside a renamed directory."""
        old_prefix = old_dir_vpath.rstrip("/")
        new_prefix = new_dir_vpath.rstrip("/")
        if not old_prefix:
            return
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, virtual_path FROM file_metadata WHERE tenant_id = ? AND (virtual_path = ? OR virtual_path LIKE ?)",
                (tenant_id, old_prefix, f"{old_prefix}/%")
            )
            rows = cursor.fetchall()
            for r in rows:
                old_vp = r["virtual_path"]
                suffix = old_vp[len(old_prefix):]
                new_vp = new_prefix + suffix
                cursor.execute(
                    "UPDATE file_metadata SET virtual_path = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (new_vp, r["id"])
                )
            conn.commit()

    def delete_directory_metadata(self, tenant_id: str, dir_vpath: str):
        prefix = dir_vpath.rstrip("/")
        if not prefix:
            return
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM file_metadata WHERE tenant_id = ? AND (virtual_path = ? OR virtual_path LIKE ?)",
                (tenant_id, prefix, f"{prefix}/%")
            )
            conn.commit()

    # --- Audit Logging (Cryptographic Tamper-Evident Hash Chain) ---
    @staticmethod
    def _compute_audit_hash(
        prev_hash: str,
        tenant_id: Optional[str],
        action: str,
        ip_address: Optional[str],
        details: Optional[str],
        created_at: str
    ) -> str:
        payload = f"{prev_hash}|{tenant_id or ''}|{action}|{ip_address or ''}|{details or ''}|{created_at}".encode("utf-8")
        hmac_key = os.environ.get("OSI_AUDIT_HMAC_KEY", "").strip()
        if hmac_key:
            return hmac.new(hmac_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    def log_event(
        self,
        action: str,
        tenant_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[str] = None,
        org_id: Optional[str] = None,
    ):
        created_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._audit_lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if self.is_postgres:
                    cursor.execute("LOCK TABLE audit_logs IN EXCLUSIVE MODE;")
                else:
                    cursor.execute("BEGIN IMMEDIATE;")
                cursor.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                last = cursor.fetchone()
                prev_hash = (last["entry_hash"] if (last and last["entry_hash"]) else "GENESIS")
                entry_hash = self._compute_audit_hash(prev_hash, tenant_id, action, ip_address, details, created_at)
                cursor.execute(
                    "INSERT INTO audit_logs (tenant_id, org_id, action, ip_address, details, prev_hash, entry_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (tenant_id, org_id or "", action, ip_address, details, prev_hash, entry_hash, created_at)
                )
                conn.commit()

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Verifies integrity of hash-chained audit_logs entries in ascending sequence."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, tenant_id, action, ip_address, details, prev_hash, entry_hash, created_at FROM audit_logs ORDER BY id ASC"
            )
            rows = cursor.fetchall()

        verified_entries = 0
        legacy_entries = 0
        expected_prev = "GENESIS"
        chain_started = False

        for r in rows:
            entry_hash = r["entry_hash"] or ""
            prev_hash = r["prev_hash"] or ""
            if not entry_hash:
                if chain_started:
                    return {
                        "valid": False,
                        "verified_entries": verified_entries,
                        "legacy_entries": legacy_entries,
                        "broken_log_id": r["id"],
                        "reason": "Missing entry hash inside active hash chain."
                    }
                legacy_entries += 1
                continue

            chain_started = True
            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "verified_entries": verified_entries,
                    "legacy_entries": legacy_entries,
                    "broken_log_id": r["id"],
                    "reason": "Audit chain linkage mismatch (possible deleted or reordered record)."
                }
            recomputed = self._compute_audit_hash(
                prev_hash, r["tenant_id"], r["action"], r["ip_address"], r["details"], str(r["created_at"])
            )
            if not secrets.compare_digest(recomputed, entry_hash):
                return {
                    "valid": False,
                    "verified_entries": verified_entries,
                    "legacy_entries": legacy_entries,
                    "broken_log_id": r["id"],
                    "reason": "Audit record cryptographic digest mismatch (record altered)."
                }
            expected_prev = entry_hash
            verified_entries += 1

        return {
            "valid": True,
            "verified_entries": verified_entries,
            "legacy_entries": legacy_entries,
            "broken_log_id": None,
            "reason": "Cryptographic audit chain intact."
        }

    def get_recent_audit_logs(self, limit: int = 100, action_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if action_filter:
                cursor.execute("""
                    SELECT l.id, l.tenant_id, l.action, l.ip_address, l.details, l.created_at, t.username, t.email
                    FROM audit_logs l
                    LEFT JOIN tenants t ON l.tenant_id = t.id
                    WHERE l.action = ?
                    ORDER BY l.created_at DESC, l.id DESC LIMIT ?
                """, (action_filter, limit))
            else:
                cursor.execute("""
                    SELECT l.id, l.tenant_id, l.action, l.ip_address, l.details, l.created_at, t.username, t.email
                    FROM audit_logs l
                    LEFT JOIN tenants t ON l.tenant_id = t.id
                    ORDER BY l.created_at DESC, l.id DESC LIMIT ?
                """, (limit,))
            return [dict(row) for row in cursor.fetchall()]

    # --- Shared Rate Limiter Persistence ---
    def get_rate_limit_entry(self, rate_key: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM rate_limit_entries WHERE rate_key = ?", (rate_key,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def upsert_rate_limit_entry(self, rate_key: str, failures: List[float], locked_until: float, now_ts: float):
        payload = json.dumps(failures[-50:])
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO rate_limit_entries (rate_key, failures_json, locked_until, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(rate_key) DO UPDATE SET
                    failures_json = excluded.failures_json,
                    locked_until = excluded.locked_until,
                    updated_at = excluded.updated_at
            """, (rate_key, payload, float(locked_until), float(now_ts)))
            conn.commit()

    def delete_rate_limit_entry(self, rate_key: str):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM rate_limit_entries WHERE rate_key = ?", (rate_key,))
            conn.commit()

    # --- Database Backup & Disaster Recovery ---
    def backup_database(self, dest_path: str) -> str:
        """
        Creates an atomic, consistent online snapshot of the database.
        Uses native SQLite online backup when backed by SQLite, or exports a
        portable SQLite snapshot across all tables when backed by PostgreSQL.
        """
        os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
        if not self.is_postgres:
            with self._get_connection() as src_conn:
                dest_conn = sqlite3.connect(dest_path)
                try:
                    src_conn.backup(dest_conn)
                finally:
                    dest_conn.close()
            return dest_path

        # PostgreSQL -> Portable SQLite Snapshot Export
        dest_db = DatabaseManager(db_path=dest_path)
        table_order = [
            "tenants", "ssh_public_keys", "file_metadata", "invitations",
            "audit_logs", "admin_users", "sftp_superusers", "web_sessions",
            "used_totp_codes", "organizations", "org_users", "org_invitations",
            "org_groups", "org_group_members", "folder_permissions", "partner_channels",
            "automation_rules", "org_ssh_public_keys", "org_file_metadata",
            "org_workspaces", "org_api_keys", "org_inboxes", "scheduled_transfers",
            "transfer_jobs", "share_links", "rate_limit_entries",
        ]
        try:
            with self._get_connection() as pg_conn, dest_db._get_connection() as sq_conn:
                pg_cur = pg_conn.cursor()
                sq_cur = sq_conn.cursor()
                for tbl in table_order:
                    pg_cur.execute(f"SELECT * FROM {tbl}")
                    rows = pg_cur.fetchall()
                    if not rows:
                        continue
                    cols = list(rows[0].keys())
                    placeholders = ", ".join(["?"] * len(cols))
                    col_sql = ", ".join(cols)
                    sq_cur.executemany(
                        f"INSERT OR REPLACE INTO {tbl} ({col_sql}) VALUES ({placeholders})",
                        [tuple(r[c] for c in cols) for r in rows],
                    )
                sq_conn.commit()
        finally:
            dest_db.close()
        return dest_path
