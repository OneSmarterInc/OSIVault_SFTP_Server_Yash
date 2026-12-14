"""
OSI Secure SFTP Vault — 3-Tier Multi-Organization Store (Files.com-Grade)
Manages:
  1. Organizations (up to thousands of isolated tenant sites with custom slugs & quotas)
  2. Organization Users (per-org namespaced users, roles, home_dir jails, zero cross-org conflicts)
  3. Org Invitations (self-service onboarding tokens scoped to an Organization)
  4. Groups & Group Memberships (scalable RBAC across 200+ users per org)
  5. Folder-Level Permissions / ACLs (per-folder list/read/write/delete/mkdir/rename)
  6. Platform-Approved Partner Channels (safe B2B cross-org bridges)
  7. Built-in Automation Rules (event-driven file validation & routing)
"""

import re
import json
import uuid
import hashlib
import secrets
import datetime
import posixpath
from typing import Optional, Dict, Any, List


DEFAULT_PERMISSIONS = {
    "upload": True,
    "download": True,
    "delete": True,
    "rename": True,
    "mkdir": True,
}


def sanitize_org_slug(slug: str) -> str:
    """Normalizes organization slug to lowercase [a-z0-9_-]."""
    clean = re.sub(r"[^a-z0-9_-]+", "_", (slug or "").strip().lower()).strip("_-")
    if len(clean) < 2:
        raise ValueError("Organization slug must be at least 2 alphanumeric characters.")
    return clean[:64]


def normalize_folder_path(path: str) -> str:
    """Normalizes virtual folder path to clean POSIX format starting with '/'."""
    if not path:
        return "/"
    clean = path.replace("\\", "/").strip()
    norm = posixpath.normpath(clean)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm if norm != "/." else "/"


class OrgStore:
    """Modular store plugged into DatabaseManager for 3-tier multi-org operations."""

    def __init__(self, db_manager):
        self.db = db_manager
        self._init_tables()

    def _init_tables(self):
        with self.db._get_connection() as conn:
            c = conn.cursor()

            # 1. Organizations (Sites)
            c.execute("""
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                plan_tier TEXT DEFAULT 'enterprise',
                quota_bytes INTEGER DEFAULT 53687091200,
                max_users INTEGER DEFAULT 200,
                max_connections INTEGER DEFAULT 0,
                plan_expires_at TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                allowed_ips TEXT DEFAULT '*',
                webhook_url TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 2. Organization Users (Namespaced per org_id -> zero cross-org conflicts)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_users (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                password_hash TEXT DEFAULT '',
                salt TEXT DEFAULT '',
                totp_secret TEXT DEFAULT '',
                totp_enabled INTEGER DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'member',
                home_dir TEXT NOT NULL DEFAULT '/',
                quota_bytes INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1,
                permissions TEXT DEFAULT '{"upload": true, "download": true, "delete": true, "rename": true, "mkdir": true}',
                allowed_ips TEXT DEFAULT '*',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, username),
                UNIQUE(org_id, email),
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 3. Organization-scoped Invitations
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_invitations (
                token TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                home_dir TEXT NOT NULL DEFAULT '/',
                is_used INTEGER DEFAULT 0,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 4. Organization Groups
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_groups (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, name),
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            c.execute("""
            CREATE TABLE IF NOT EXISTS org_group_members (
                group_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (group_id, user_id),
                FOREIGN KEY (group_id) REFERENCES org_groups(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES org_users(id) ON DELETE CASCADE
            );
            """)

            # 5. Folder-Level Permissions (Files.com Folder ACLs)
            c.execute("""
            CREATE TABLE IF NOT EXISTS folder_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id TEXT NOT NULL,
                folder_path TEXT NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                can_list INTEGER DEFAULT 1,
                can_read INTEGER DEFAULT 1,
                can_write INTEGER DEFAULT 0,
                can_delete INTEGER DEFAULT 0,
                can_mkdir INTEGER DEFAULT 0,
                can_rename INTEGER DEFAULT 0,
                recursive INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, folder_path, subject_type, subject_id),
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 6. Platform-Approved Cross-Org Partner Channels
            c.execute("""
            CREATE TABLE IF NOT EXISTS partner_channels (
                id TEXT PRIMARY KEY,
                source_org_id TEXT NOT NULL,
                target_org_id TEXT NOT NULL,
                label TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(source_org_id, target_org_id),
                FOREIGN KEY (source_org_id) REFERENCES organizations(id) ON DELETE CASCADE,
                FOREIGN KEY (target_org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 7. Built-in Automation Rules
            c.execute("""
            CREATE TABLE IF NOT EXISTS automation_rules (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL,
                trigger_event TEXT NOT NULL DEFAULT 'FILE_UPLOADED',
                source_pattern TEXT NOT NULL DEFAULT '/*',
                check_non_empty INTEGER DEFAULT 1,
                allowed_extensions TEXT DEFAULT '',
                action_type TEXT NOT NULL DEFAULT 'COPY',
                target_org_id TEXT DEFAULT '',
                target_folder TEXT NOT NULL DEFAULT '/processed',
                is_active INTEGER DEFAULT 1,
                run_count INTEGER DEFAULT 0,
                last_run_at TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 8. Org User SSH Public Keys (strict FK to org_users)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_ssh_public_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                key_title TEXT DEFAULT 'Default Key',
                public_key TEXT NOT NULL,
                fingerprint TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES org_users(id) ON DELETE CASCADE
            );
            """)

            # 9. Org File Metadata (strict FK to organizations)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_file_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id TEXT NOT NULL,
                virtual_path TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, virtual_path),
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 10. Files.com Workspaces (Sub-departments inside large 3,000-user Organizations)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_workspaces (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL,
                root_folder TEXT NOT NULL DEFAULT '/',
                description TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, name),
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 11. Files.com Programmatic Organization REST API Keys (SHA-256 hashed)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_api_keys (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                scopes TEXT NOT NULL DEFAULT 'admin',
                expires_at TEXT DEFAULT '',
                last_used_at TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES org_users(id) ON DELETE CASCADE
            );
            """)

            # 12. Files.com External Inboxes (Encrypted Public Upload Portals)
            c.execute("""
            CREATE TABLE IF NOT EXISTS org_inboxes (
                token TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                created_by_id TEXT NOT NULL,
                title TEXT NOT NULL,
                target_folder TEXT NOT NULL DEFAULT '/inbox',
                password_hash TEXT DEFAULT '',
                salt TEXT DEFAULT '',
                allowed_extensions TEXT DEFAULT '',
                max_file_mb INTEGER DEFAULT 100,
                expires_at TIMESTAMP NOT NULL,
                max_uploads INTEGER DEFAULT 0,
                upload_count INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 13. Scheduled Transfers (Files.com-Grade Recurring Cron / Interval / One-Shot Dispatch)
            c.execute("""
            CREATE TABLE IF NOT EXISTS scheduled_transfers (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL,
                source_pattern TEXT NOT NULL DEFAULT '/*',
                action_type TEXT NOT NULL DEFAULT 'FANOUT_TO_GROUP',
                target_folder TEXT NOT NULL DEFAULT '/dispatches/{username}',
                target_org_id TEXT DEFAULT '',
                target_group_id TEXT DEFAULT '',
                allowed_extensions TEXT DEFAULT '',
                check_non_empty INTEGER DEFAULT 1,
                schedule_expr TEXT NOT NULL,
                max_concurrency INTEGER DEFAULT 32,
                is_active INTEGER DEFAULT 1,
                next_run_at TEXT NOT NULL,
                last_run_at TEXT DEFAULT '',
                last_status TEXT DEFAULT '',
                run_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # 14. Persistent Batch Transfer Job Queue (Rate-Controlled Dispatch & Retries)
            c.execute("""
            CREATE TABLE IF NOT EXISTS transfer_jobs (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                schedule_id TEXT DEFAULT '',
                job_type TEXT NOT NULL DEFAULT 'SCHEDULED_DISPATCH',
                status TEXT NOT NULL DEFAULT 'PENDING',
                total_items INTEGER DEFAULT 0,
                completed_items INTEGER DEFAULT 0,
                failed_items INTEGER DEFAULT 0,
                attempts INTEGER DEFAULT 0,
                max_attempts INTEGER DEFAULT 3,
                payload_json TEXT NOT NULL,
                error_summary TEXT DEFAULT '',
                started_at TEXT DEFAULT '',
                finished_at TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
            );
            """)

            # Ensure custom_domain on organizations & org_id on audit_logs
            self.db._ensure_columns(c, "organizations", {"custom_domain": "TEXT DEFAULT ''"})
            self.db._ensure_columns(c, "audit_logs", {"org_id": "TEXT DEFAULT ''"})

            # High-scale Case-Insensitive Unique & Lookup Indexes (4,000+ Orgs x 3,000+ Users = 12M+ Users)
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_orgs_slug_ci ON organizations(lower(slug));")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_orgs_custom_domain_ci ON organizations(lower(custom_domain)) WHERE custom_domain != '';")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_org_users_uname_ci ON org_users(org_id, lower(username));")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_org_users_email_ci ON org_users(org_id, lower(email));")
            c.execute("CREATE INDEX IF NOT EXISTS idx_org_users_org_created ON org_users(org_id, created_at DESC);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_folder_perms_org_path ON folder_permissions(org_id, folder_path);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_automations_org ON automation_rules(org_id, is_active);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_audit_org_created ON audit_logs(org_id, created_at DESC);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_org_filemeta_org ON org_file_metadata(org_id, virtual_path);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_org_apikeys_org ON org_api_keys(org_id, is_active);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_org_inboxes_org ON org_inboxes(org_id, is_active);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_sched_due ON scheduled_transfers(is_active, next_run_at);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_sched_org ON scheduled_transfers(org_id, created_at DESC);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_jobs_status ON transfer_jobs(status, created_at ASC);")
            c.execute("CREATE INDEX IF NOT EXISTS idx_jobs_org ON transfer_jobs(org_id, created_at DESC);")
            conn.commit()

    # --- Organizations ---
    def create_organization(
        self,
        slug: str,
        name: str,
        plan_tier: str = "enterprise",
        quota_bytes: int = 53687091200,
        max_users: int = 2500,
        max_connections: int = 0,
        plan_expires_at: str = "",
        allowed_ips: str = "*",
        webhook_url: str = "",
        custom_domain: str = "",
    ) -> Dict[str, Any]:
        clean_slug = sanitize_org_slug(slug)
        clean_domain = (custom_domain or "").strip().lower().split(":")[0]
        org_id = f"org_{uuid.uuid4().hex[:12]}"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO organizations (
                    id, slug, name, plan_tier, quota_bytes, max_users,
                    max_connections, plan_expires_at, is_active, allowed_ips, webhook_url, custom_domain
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """, (
                org_id, clean_slug, name.strip(), plan_tier, int(quota_bytes),
                int(max_users), int(max_connections), plan_expires_at.strip(),
                allowed_ips.strip() or "*", webhook_url.strip(), clean_domain
            ))
            conn.commit()
        return self.get_organization_by_id(org_id)

    def get_organization_by_id(self, org_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM organizations WHERE id = ?", (org_id,))
            row = c.fetchone()
            return dict(row) if row else None

    def get_organization_by_slug(self, slug: str) -> Optional[Dict[str, Any]]:
        if not slug:
            return None
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM organizations WHERE lower(slug) = ?", (slug.strip().lower(),))
            row = c.fetchone()
            return dict(row) if row else None

    def get_organization_by_domain(self, host: str) -> Optional[Dict[str, Any]]:
        """Resolves an Organization by Custom Domain (e.g. files.apollo.com) in O(log N)."""
        clean_host = (host or "").strip().lower().split(":")[0]
        if not clean_host or clean_host in ("localhost", "127.0.0.1", "0.0.0.0", "testserver"):
            return None
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM organizations WHERE custom_domain != '' AND lower(custom_domain) = ?",
                (clean_host,),
            )
            row = c.fetchone()
            return dict(row) if row else None

    def count_organizations(self, search: str = "") -> int:
        q = (search or "").strip().lower()
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if q:
                pat = f"%{q}%"
                c.execute(
                    "SELECT COUNT(*) FROM organizations WHERE lower(slug) LIKE ? OR lower(name) LIKE ? OR lower(custom_domain) LIKE ?",
                    (pat, pat, pat),
                )
            else:
                c.execute("SELECT COUNT(*) FROM organizations")
            return int(c.fetchone()[0])

    def list_organizations(
        self,
        search: str = "",
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        High-scale paginated Organization listing (handles 4,000+ Orgs x 3,000+ Users).
        Slices organizations FIRST, then executes indexed per-page user counts so 8M+ org_users are never full-scanned.
        """
        q = (search or "").strip().lower()
        params: List[Any] = []
        where = ""
        if q:
            pat = f"%{q}%"
            where = "WHERE lower(slug) LIKE ? OR lower(name) LIKE ? OR lower(custom_domain) LIKE ?"
            params.extend([pat, pat, pat])

        sql = f"SELECT * FROM organizations {where} ORDER BY created_at DESC, id DESC"
        if limit is not None and int(limit) > 0:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), max(0, int(offset))])

        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(sql, params)
            orgs = [dict(r) for r in c.fetchall()]
            if not orgs:
                return []
            if len(orgs) <= 500:
                placeholders = ",".join("?" for _ in orgs)
                c.execute(
                    f"SELECT org_id, COUNT(*) AS cnt FROM org_users WHERE org_id IN ({placeholders}) GROUP BY org_id",
                    [o["id"] for o in orgs],
                )
            else:
                c.execute("SELECT org_id, COUNT(*) AS cnt FROM org_users GROUP BY org_id")
            counts = {r["org_id"]: int(r["cnt"]) for r in c.fetchall()}
            for o in orgs:
                o["user_count"] = counts.get(o["id"], 0)
            return orgs


    def toggle_organization(self, org_id: str, is_active: bool):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "UPDATE organizations SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (1 if is_active else 0, org_id),
            )
            conn.commit()

    def update_organization_settings(
        self,
        org_id: str,
        quota_bytes: Optional[int] = None,
        max_users: Optional[int] = None,
        max_connections: Optional[int] = None,
        plan_tier: Optional[str] = None,
        plan_expires_at: Optional[str] = None,
        allowed_ips: Optional[str] = None,
        webhook_url: Optional[str] = None,
        custom_domain: Optional[str] = None,
    ):
        fields = []
        params: List[Any] = []
        mapping = {
            "quota_bytes": quota_bytes,
            "max_users": max_users,
            "max_connections": max_connections,
            "plan_tier": plan_tier,
            "plan_expires_at": plan_expires_at,
            "allowed_ips": allowed_ips,
            "webhook_url": webhook_url,
            "custom_domain": (custom_domain.strip().lower().split(":")[0] if custom_domain is not None else None),
        }
        for col, val in mapping.items():
            if val is not None:
                fields.append(f"{col} = ?")
                params.append(val)
        if not fields:
            return
        fields.append("updated_at = CURRENT_TIMESTAMP")
        params.append(org_id)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(f"UPDATE organizations SET {', '.join(fields)} WHERE id = ?", params)
            conn.commit()

    def delete_organization(self, org_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM organizations WHERE id = ?", (org_id,))
            conn.commit()

    # --- Organization Users (2,000-3,000+ Clients per Org) ---
    def count_org_users(self, org_id: str, search: str = "") -> int:
        q = (search or "").strip().lower()
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if q:
                pat = f"%{q}%"
                c.execute(
                    "SELECT COUNT(*) FROM org_users WHERE org_id = ? AND (lower(username) LIKE ? OR lower(email) LIKE ? OR lower(role) LIKE ?)",
                    (org_id, pat, pat, pat),
                )
            else:
                c.execute("SELECT COUNT(*) FROM org_users WHERE org_id = ?", (org_id,))
            return int(c.fetchone()[0])

    @staticmethod
    def _parse_user_row(row) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["permissions"] = json.loads(d.get("permissions") or "{}")
        except Exception:
            d["permissions"] = dict(DEFAULT_PERMISSIONS)
        return d

    def create_org_user(
        self,
        org_id: str,
        username: str,
        email: str,
        password_hash: str,
        salt: str,
        role: str = "member",
        home_dir: str = "/",
        totp_secret: str = "",
        totp_enabled: bool = False,
        permissions: Optional[Dict[str, bool]] = None,
        allowed_ips: str = "*",
        quota_bytes: int = 0,
    ) -> Dict[str, Any]:
        org = self.get_organization_by_id(org_id)
        if not org:
            raise ValueError("Organization not found.")
        max_users = int(org.get("max_users") or 0)
        if max_users > 0 and self.count_org_users(org_id) >= max_users:
            raise ValueError(f"Organization user limit ({max_users}) reached.")

        if role not in ("org_admin", "member", "partner", "automation"):
            raise ValueError("Invalid user role.")

        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        clean_home = normalize_folder_path(home_dir)
        perms_json = json.dumps(permissions if permissions is not None else DEFAULT_PERMISSIONS)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_users (
                    id, org_id, username, email, password_hash, salt,
                    totp_secret, totp_enabled, role, home_dir, quota_bytes,
                    is_active, permissions, allowed_ips
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """, (
                user_id, org_id, username.strip(), email.strip().lower(),
                password_hash, salt, totp_secret, 1 if totp_enabled else 0,
                role, clean_home, int(quota_bytes), perms_json, allowed_ips.strip() or "*"
            ))
            conn.commit()
        return self.get_org_user_by_id(user_id)

    def get_org_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM org_users WHERE id = ?", (user_id,))
            row = c.fetchone()
            return self._parse_user_row(row) if row else None

    def get_org_user(self, org_id: str, identifier: str) -> Optional[Dict[str, Any]]:
        ident = (identifier or "").strip()
        if not ident:
            return None
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM org_users WHERE org_id = ? AND (lower(username) = ? OR lower(email) = ?)",
                (org_id, ident.lower(), ident.lower()),
            )
            row = c.fetchone()
            return self._parse_user_row(row) if row else None

    def list_org_users(
        self,
        org_id: str,
        search: str = "",
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        q = (search or "").strip().lower()
        params: List[Any] = [org_id]
        sql = "SELECT * FROM org_users WHERE org_id = ?"
        if q:
            pat = f"%{q}%"
            sql += " AND (lower(username) LIKE ? OR lower(email) LIKE ? OR lower(role) LIKE ?)"
            params.extend([pat, pat, pat])
        sql += " ORDER BY created_at DESC, id DESC"
        if limit is not None and int(limit) > 0:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), max(0, int(offset))])
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(sql, params)
            return [self._parse_user_row(r) for r in c.fetchall()]

    def toggle_org_user(self, org_id: str, user_id: str, is_active: bool):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "UPDATE org_users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND org_id = ?",
                (1 if is_active else 0, user_id, org_id),
            )
            conn.commit()

    def update_org_user_security(
        self,
        org_id: str,
        user_id: str,
        role: Optional[str] = None,
        home_dir: Optional[str] = None,
        allowed_ips: Optional[str] = None,
        permissions: Optional[Dict[str, bool]] = None,
    ):
        fields = []
        params: List[Any] = []
        if role is not None:
            if role not in ("org_admin", "member", "partner", "automation"):
                raise ValueError("Invalid role.")
            fields.append("role = ?")
            params.append(role)
        if home_dir is not None:
            fields.append("home_dir = ?")
            params.append(normalize_folder_path(home_dir))
        if allowed_ips is not None:
            fields.append("allowed_ips = ?")
            params.append(allowed_ips.strip() or "*")
        if permissions is not None:
            fields.append("permissions = ?")
            params.append(json.dumps(permissions))
        if not fields:
            return
        fields.append("updated_at = CURRENT_TIMESTAMP")
        params.extend([user_id, org_id])
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(f"UPDATE org_users SET {', '.join(fields)} WHERE id = ? AND org_id = ?", params)
            conn.commit()

    def delete_org_user(self, org_id: str, user_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM org_users WHERE id = ? AND org_id = ?", (user_id, org_id))
            conn.commit()

    # --- Org Invitations ---
    def create_org_invitation(
        self,
        org_id: str,
        email: str,
        role: str = "member",
        home_dir: str = "/",
        expiry_hours: int = 48,
    ) -> str:
        token = secrets.token_urlsafe(32)
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=expiry_hours)
        ).strftime("%Y-%m-%d %H:%M:%S")
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_invitations (token, org_id, email, role, home_dir, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (token, org_id, email.strip().lower(), role, normalize_folder_path(home_dir), expires_at))
            conn.commit()
        return token

    def get_valid_org_invitation(self, token: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                SELECT i.*, o.slug AS org_slug, o.name AS org_name
                FROM org_invitations i
                JOIN organizations o ON o.id = i.org_id
                WHERE i.token = ? AND i.is_used = 0
            """, (token,))
            row = c.fetchone()
            if not row:
                return None
            inv = dict(row)
            now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            if str(inv["expires_at"]) < now:
                return None
            return inv

    def mark_org_invitation_used(self, token: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("UPDATE org_invitations SET is_used = 1 WHERE token = ?", (token,))
            conn.commit()

    # --- Groups & Members ---
    def create_group(self, org_id: str, name: str, description: str = "") -> Dict[str, Any]:
        gid = f"grp_{uuid.uuid4().hex[:12]}"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "INSERT INTO org_groups (id, org_id, name, description) VALUES (?, ?, ?, ?)",
                (gid, org_id, name.strip(), description.strip()),
            )
            conn.commit()
        return {"id": gid, "org_id": org_id, "name": name.strip(), "description": description.strip()}

    def list_groups(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                SELECT g.*,
                       (SELECT COUNT(*) FROM org_group_members m WHERE m.group_id = g.id) AS member_count
                FROM org_groups g WHERE g.org_id = ? ORDER BY g.name ASC
            """, (org_id,))
            return [dict(r) for r in c.fetchall()]


    def add_user_to_group(self, org_id: str, group_id: str, user_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT 1 FROM org_groups WHERE id = ? AND org_id = ?", (group_id, org_id))
            if not c.fetchone():
                raise ValueError("Group not found in organization.")
            c.execute("SELECT 1 FROM org_users WHERE id = ? AND org_id = ?", (user_id, org_id))
            if not c.fetchone():
                raise ValueError("User not found in organization.")
            c.execute(
                "INSERT INTO org_group_members (group_id, user_id) VALUES (?, ?) ON CONFLICT(group_id, user_id) DO NOTHING",
                (group_id, user_id),
            )
            conn.commit()

    def remove_user_from_group(self, group_id: str, user_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM org_group_members WHERE group_id = ? AND user_id = ?", (group_id, user_id))
            conn.commit()

    def get_user_group_ids(self, user_id: str) -> List[str]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT group_id FROM org_group_members WHERE user_id = ?", (user_id,))
            return [r[0] for r in c.fetchall()]

    # --- Folder Permissions (ACLs) ---
    def set_folder_permission(
        self,
        org_id: str,
        folder_path: str,
        subject_type: str,
        subject_id: str,
        can_list: bool = True,
        can_read: bool = True,
        can_write: bool = False,
        can_delete: bool = False,
        can_mkdir: bool = False,
        can_rename: bool = False,
        recursive: bool = True,
    ):
        if subject_type not in ("user", "group"):
            raise ValueError("subject_type must be 'user' or 'group'")
        norm_path = normalize_folder_path(folder_path)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO folder_permissions (
                    org_id, folder_path, subject_type, subject_id,
                    can_list, can_read, can_write, can_delete, can_mkdir, can_rename, recursive
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(org_id, folder_path, subject_type, subject_id) DO UPDATE SET
                    can_list = excluded.can_list,
                    can_read = excluded.can_read,
                    can_write = excluded.can_write,
                    can_delete = excluded.can_delete,
                    can_mkdir = excluded.can_mkdir,
                    can_rename = excluded.can_rename,
                    recursive = excluded.recursive
            """, (
                org_id, norm_path, subject_type, subject_id,
                int(bool(can_list)), int(bool(can_read)), int(bool(can_write)),
                int(bool(can_delete)), int(bool(can_mkdir)), int(bool(can_rename)),
                int(bool(recursive)),
            ))
            conn.commit()

    def list_folder_permissions(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM folder_permissions WHERE org_id = ? ORDER BY folder_path ASC",
                (org_id,),
            )
            return [dict(r) for r in c.fetchall()]


    def delete_folder_permission(self, org_id: str, perm_id: int):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM folder_permissions WHERE id = ? AND org_id = ?", (perm_id, org_id))
            conn.commit()

    # --- Partner Channels (Platform Superuser-Approved Cross-Org Bridges) ---
    def create_partner_channel(self, source_org_id: str, target_org_id: str, label: str = "") -> Dict[str, Any]:
        if source_org_id == target_org_id:
            raise ValueError("Source and target organizations must differ.")
        cid = f"pch_{uuid.uuid4().hex[:12]}"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO partner_channels (id, source_org_id, target_org_id, label, is_active)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(source_org_id, target_org_id) DO UPDATE SET is_active = 1, label = excluded.label
            """, (cid, source_org_id, target_org_id, label.strip()))
            conn.commit()
        return self.get_partner_channel(source_org_id, target_org_id)

    def get_partner_channel(self, source_org_id: str, target_org_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM partner_channels WHERE source_org_id = ? AND target_org_id = ?",
                (source_org_id, target_org_id),
            )
            row = c.fetchone()
            return dict(row) if row else None

    def is_partner_channel_approved(self, source_org_id: str, target_org_id: str) -> bool:
        ch = self.get_partner_channel(source_org_id, target_org_id)
        return bool(ch and ch.get("is_active"))

    def list_partner_channels(self, org_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if org_id:
                c.execute("""
                    SELECT p.*, s.slug AS source_slug, s.name AS source_name,
                           t.slug AS target_slug, t.name AS target_name
                    FROM partner_channels p
                    JOIN organizations s ON s.id = p.source_org_id
                    JOIN organizations t ON t.id = p.target_org_id
                    WHERE p.source_org_id = ? OR p.target_org_id = ?
                    ORDER BY p.created_at DESC
                """, (org_id, org_id))
            else:
                c.execute("""
                    SELECT p.*, s.slug AS source_slug, s.name AS source_name,
                           t.slug AS target_slug, t.name AS target_name
                    FROM partner_channels p
                    JOIN organizations s ON s.id = p.source_org_id
                    JOIN organizations t ON t.id = p.target_org_id
                    ORDER BY p.created_at DESC
                """)
            return [dict(r) for r in c.fetchall()]


    def toggle_partner_channel(self, channel_id: str, is_active: bool):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("UPDATE partner_channels SET is_active = ? WHERE id = ?", (1 if is_active else 0, channel_id))
            conn.commit()

    # --- Built-in Automation Rules ---
    def create_automation_rule(
        self,
        org_id: str,
        name: str,
        source_pattern: str = "/*",
        action_type: str = "COPY",
        target_folder: str = "/processed",
        target_org_id: str = "",
        check_non_empty: bool = True,
        allowed_extensions: str = "",
        trigger_event: str = "FILE_UPLOADED",
    ) -> Dict[str, Any]:
        if action_type not in ("COPY", "MOVE", "CROSS_ORG_TRANSFER"):
            raise ValueError("action_type must be COPY, MOVE, or CROSS_ORG_TRANSFER")
        if action_type == "CROSS_ORG_TRANSFER":
            if not target_org_id or not self.is_partner_channel_approved(org_id, target_org_id):
                raise PermissionError("Cross-org transfer requires an approved Partner Channel from Platform Super Admin.")
        aid = f"auto_{uuid.uuid4().hex[:12]}"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO automation_rules (
                    id, org_id, name, trigger_event, source_pattern,
                    check_non_empty, allowed_extensions, action_type,
                    target_org_id, target_folder, is_active
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (
                aid, org_id, name.strip(), trigger_event, source_pattern.strip() or "/*",
                1 if check_non_empty else 0, allowed_extensions.strip().lower(),
                action_type, target_org_id.strip(), normalize_folder_path(target_folder),
            ))
            conn.commit()
        return self.get_automation_rule(aid)

    def get_automation_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM automation_rules WHERE id = ?", (rule_id,))
            row = c.fetchone()
            return dict(row) if row else None

    def list_automation_rules(self, org_id: str, active_only: bool = False) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if active_only:
                c.execute(
                    "SELECT * FROM automation_rules WHERE org_id = ? AND is_active = 1 ORDER BY created_at ASC",
                    (org_id,),
                )
            else:
                c.execute(
                    "SELECT * FROM automation_rules WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                )
            return [dict(r) for r in c.fetchall()]


    def toggle_automation_rule(self, org_id: str, rule_id: str, is_active: bool):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "UPDATE automation_rules SET is_active = ? WHERE id = ? AND org_id = ?",
                (1 if is_active else 0, rule_id, org_id),
            )
            conn.commit()

    def delete_automation_rule(self, org_id: str, rule_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM automation_rules WHERE id = ? AND org_id = ?", (rule_id, org_id))
            conn.commit()

    def record_automation_run(self, rule_id: str):
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "UPDATE automation_rules SET run_count = run_count + 1, last_run_at = ? WHERE id = ?",
                (now, rule_id),
            )
            conn.commit()

    # --- Org-Scoped Audit Logs ---
    def get_org_audit_logs(
        self,
        org_id: str,
        limit: int = 100,
        action_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if action_filter:
                c.execute("""
                    SELECT id, tenant_id, org_id, action, ip_address, details, created_at
                    FROM audit_logs
                    WHERE (org_id = ? OR tenant_id = ?) AND action = ?
                    ORDER BY created_at DESC, id DESC LIMIT ?
                """, (org_id, org_id, action_filter, limit))
            else:
                c.execute("""
                    SELECT id, tenant_id, org_id, action, ip_address, details, created_at
                    FROM audit_logs
                    WHERE org_id = ? OR tenant_id = ?
                    ORDER BY created_at DESC, id DESC LIMIT ?
                """, (org_id, org_id, limit))
            return [dict(r) for r in c.fetchall()]



    # --- Org User SSH Public Keys ---
    def add_org_ssh_public_key(self, org_id: str, user_id: str, key_title: str, public_key: str, fingerprint: str) -> int:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_ssh_public_keys (org_id, user_id, key_title, public_key, fingerprint)
                VALUES (?, ?, ?, ?, ?)
            """, (org_id, user_id, key_title.strip() or "SSH Key", public_key.strip(), fingerprint))
            conn.commit()
            return c.lastrowid

    def list_org_ssh_public_keys(self, user_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT id, org_id, user_id, key_title, public_key, fingerprint, created_at FROM org_ssh_public_keys WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            )
            return [dict(r) for r in c.fetchall()]

    def delete_org_ssh_public_key(self, key_id: int, user_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM org_ssh_public_keys WHERE id = ? AND user_id = ?", (key_id, user_id))
            conn.commit()

    # --- Org File Metadata ---
    def save_org_file_metadata(self, org_id: str, virtual_path: str, file_size_bytes: int, sha256_hash: str):
        norm = normalize_folder_path(virtual_path)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_file_metadata (org_id, virtual_path, file_size_bytes, sha256_hash)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(org_id, virtual_path) DO UPDATE SET
                    file_size_bytes = excluded.file_size_bytes,
                    sha256_hash = excluded.sha256_hash,
                    updated_at = CURRENT_TIMESTAMP
            """, (org_id, norm, int(file_size_bytes), sha256_hash))
            conn.commit()

    def get_org_file_metadata(self, org_id: str, virtual_path: str) -> Optional[Dict[str, Any]]:
        norm = normalize_folder_path(virtual_path)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM org_file_metadata WHERE org_id = ? AND virtual_path = ?",
                (org_id, norm),
            )
            row = c.fetchone()
            return dict(row) if row else None

    def delete_org_file_metadata(self, org_id: str, virtual_path: str):
        norm = normalize_folder_path(virtual_path)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM org_file_metadata WHERE org_id = ? AND virtual_path = ?", (org_id, norm))
            conn.commit()

    def list_org_files_metadata(self, org_id: str) -> Dict[str, Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM org_file_metadata WHERE org_id = ?", (org_id,))
            return {r["virtual_path"]: dict(r) for r in c.fetchall()}


    def get_org_used_bytes(self, org_id: str) -> int:
        """O(1) / B-tree indexed storage usage aggregate (replaces slow os.walk on multi-million file vaults)."""
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT COALESCE(SUM(file_size_bytes), 0) FROM org_file_metadata WHERE org_id = ?", (org_id,))
            return int(c.fetchone()[0])

    def get_org_directory_metadata_map(self, org_id: str, folder_org_vpath: str) -> Dict[str, Dict[str, Any]]:
        """
        B-tree prefix-range query returning metadata ONLY for entries under folder_org_vpath.
        Prevents loading 500,000+ org files into RAM on every SFTP scandir().
        """
        norm = normalize_folder_path(folder_org_vpath)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if norm == "/":
                c.execute(
                    "SELECT * FROM org_file_metadata WHERE org_id = ? AND virtual_path NOT LIKE '/%/%'",
                    (org_id,),
                )
            else:
                prefix = norm.rstrip("/") + "/"
                # ASCII '/' + 1 is '0' -> strict B-tree range [prefix, norm + '0')
                upper = norm.rstrip("/") + "0"
                c.execute(
                    "SELECT * FROM org_file_metadata WHERE org_id = ? AND virtual_path >= ? AND virtual_path < ?",
                    (org_id, prefix, upper),
                )
            return {r["virtual_path"]: dict(r) for r in c.fetchall()}

    # --- Files.com Workspaces ---
    def create_workspace(self, org_id: str, name: str, root_folder: str = "/", description: str = "") -> Dict[str, Any]:
        wid = f"ws_{uuid.uuid4().hex[:12]}"
        clean_root = normalize_folder_path(root_folder)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "INSERT INTO org_workspaces (id, org_id, name, root_folder, description) VALUES (?, ?, ?, ?, ?)",
                (wid, org_id, name.strip(), clean_root, description.strip()),
            )
            conn.commit()
        return {"id": wid, "org_id": org_id, "name": name.strip(), "root_folder": clean_root, "description": description.strip()}

    def list_workspaces(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM org_workspaces WHERE org_id = ? ORDER BY name ASC", (org_id,))
            return [dict(r) for r in c.fetchall()]

    def delete_workspace(self, org_id: str, workspace_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM org_workspaces WHERE id = ? AND org_id = ?", (workspace_id, org_id))
            conn.commit()

    # --- Files.com Programmatic Org REST API Keys ---
    def create_api_key(
        self,
        org_id: str,
        user_id: str,
        name: str,
        scopes: str = "admin",
        expiry_days: int = 0,
    ) -> Dict[str, Any]:
        """Generates a one-time plaintext API key 'osi_ak_<prefix>_<secret>' and stores only its SHA-256 digest."""
        kid = f"ak_{uuid.uuid4().hex[:12]}"
        prefix = secrets.token_hex(4)
        raw_secret = f"osi_ak_{prefix}_{secrets.token_urlsafe(32)}"
        key_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        expires_at = ""
        if expiry_days and int(expiry_days) > 0:
            expires_at = (
                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=int(expiry_days))
            ).strftime("%Y-%m-%d %H:%M:%S")

        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_api_keys (id, org_id, user_id, name, key_prefix, key_hash, scopes, expires_at, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (kid, org_id, user_id, name.strip() or "API Key", f"osi_ak_{prefix}", key_hash, scopes, expires_at))
            conn.commit()
        return {
            "id": kid,
            "org_id": org_id,
            "name": name.strip() or "API Key",
            "key_prefix": f"osi_ak_{prefix}",
            "api_key": raw_secret,
            "scopes": scopes,
            "expires_at": expires_at,
        }

    def authenticate_api_key(self, raw_key: str) -> Optional[Dict[str, Any]]:
        """Validates an X-OSI-API-Key / Bearer osi_ak_... token in O(log N) via unique SHA-256 index."""
        clean = (raw_key or "").strip()
        if not clean.startswith("osi_ak_"):
            return None
        key_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM org_api_keys WHERE key_hash = ? AND is_active = 1", (key_hash,))
            row = c.fetchone()
            if not row:
                return None
            rec = dict(row)
            if rec.get("expires_at") and str(rec["expires_at"]) < now:
                return None
            c.execute("UPDATE org_api_keys SET last_used_at = ? WHERE id = ?", (now, rec["id"]))
            conn.commit()
            return rec

    def list_api_keys(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT id, org_id, user_id, name, key_prefix, scopes, expires_at, last_used_at, is_active, created_at FROM org_api_keys WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            )
            return [dict(r) for r in c.fetchall()]

    def revoke_api_key(self, org_id: str, key_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("UPDATE org_api_keys SET is_active = 0 WHERE id = ? AND org_id = ?", (key_id, org_id))
            conn.commit()

    # --- Files.com External Inboxes (Public Encrypted Upload Drop-Boxes) ---
    def create_inbox(
        self,
        org_id: str,
        created_by_id: str,
        title: str,
        target_folder: str = "/inbox",
        password_hash: str = "",
        salt: str = "",
        allowed_extensions: str = "",
        max_file_mb: int = 100,
        expiry_hours: int = 72,
        max_uploads: int = 0,
    ) -> Dict[str, Any]:
        token = secrets.token_urlsafe(24)
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=max(1, int(expiry_hours)))
        ).strftime("%Y-%m-%d %H:%M:%S")
        norm_folder = normalize_folder_path(target_folder)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO org_inboxes (
                    token, org_id, created_by_id, title, target_folder,
                    password_hash, salt, allowed_extensions, max_file_mb,
                    expires_at, max_uploads, is_active
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (
                token, org_id, created_by_id, title.strip() or "Secure File Inbox",
                norm_folder, password_hash, salt, allowed_extensions.strip().lower(),
                max(1, int(max_file_mb)), expires_at, max(0, int(max_uploads)),
            ))
            conn.commit()
        return self.get_inbox(token)

    def get_inbox(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM org_inboxes WHERE token = ?", (token,))
            row = c.fetchone()
            return dict(row) if row else None

    def get_active_inbox(self, token: str) -> Optional[Dict[str, Any]]:
        ib = self.get_inbox(token)
        if not ib or not ib.get("is_active"):
            return None
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if str(ib["expires_at"]) < now:
            return None
        max_up = int(ib.get("max_uploads") or 0)
        if max_up > 0 and int(ib.get("upload_count") or 0) >= max_up:
            return None
        org = self.get_organization_by_id(ib["org_id"])
        if not org or not org.get("is_active"):
            return None
        ib["org_slug"] = org["slug"]
        ib["org_name"] = org["name"]
        ib["org_quota_bytes"] = int(org.get("quota_bytes") or 0)
        return ib

    def increment_inbox_upload(self, token: str) -> bool:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                UPDATE org_inboxes
                SET upload_count = upload_count + 1
                WHERE token = ? AND is_active = 1
                  AND (max_uploads = 0 OR upload_count < max_uploads)
            """, (token,))
            conn.commit()
            return c.rowcount > 0

    def list_inboxes(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT token, org_id, created_by_id, title, target_folder, allowed_extensions, max_file_mb, expires_at, max_uploads, upload_count, is_active, created_at, (password_hash != '') AS has_password FROM org_inboxes WHERE org_id = ? ORDER BY created_at DESC",
                (org_id,),
            )
            return [dict(r) for r in c.fetchall()]

    def revoke_inbox(self, org_id: str, token: str) -> bool:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("UPDATE org_inboxes SET is_active = 0 WHERE token = ? AND org_id = ?", (token, org_id))
            conn.commit()
            return c.rowcount > 0


    def delete_org_directory_metadata(self, org_id: str, folder_org_vpath: str):
        norm = normalize_folder_path(folder_org_vpath)
        prefix = "/" if norm == "/" else norm.rstrip("/") + "/"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if norm == "/":
                c.execute("DELETE FROM org_file_metadata WHERE org_id = ?", (org_id,))
            else:
                c.execute(
                    "DELETE FROM org_file_metadata WHERE org_id = ? AND (virtual_path = ? OR virtual_path LIKE ?)",
                    (org_id, norm, prefix + "%"),
                )
            conn.commit()

    def rename_org_directory_metadata(self, org_id: str, old_dir_vpath: str, new_dir_vpath: str):
        old_norm = normalize_folder_path(old_dir_vpath).rstrip("/")
        new_norm = normalize_folder_path(new_dir_vpath).rstrip("/")
        if not old_norm or old_norm == new_norm:
            return
        old_prefix = old_norm + "/"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT id, virtual_path FROM org_file_metadata WHERE org_id = ? AND (virtual_path = ? OR virtual_path LIKE ?)",
                (org_id, old_norm, old_prefix + "%"),
            )
            rows = c.fetchall()
            for r in rows:
                vp = r["virtual_path"]
                updated_vp = new_norm if vp == old_norm else (new_norm + vp[len(old_norm):])
                c.execute(
                    "UPDATE org_file_metadata SET virtual_path = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (updated_vp, r["id"]),
                )
            conn.commit()


    def list_group_members_detailed(self, org_id: str, group_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists group-to-user memberships scoped strictly to org_id."""
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if group_id:
                c.execute("""
                    SELECT m.group_id, g.name AS group_name, u.id AS user_id, u.username, u.email, u.role
                    FROM org_group_members m
                    JOIN org_groups g ON g.id = m.group_id
                    JOIN org_users u ON u.id = m.user_id
                    WHERE g.org_id = ? AND m.group_id = ?
                    ORDER BY u.username ASC
                """, (org_id, group_id))
            else:
                c.execute("""
                    SELECT m.group_id, g.name AS group_name, u.id AS user_id, u.username, u.email, u.role
                    FROM org_group_members m
                    JOIN org_groups g ON g.id = m.group_id
                    JOIN org_users u ON u.id = m.user_id
                    WHERE g.org_id = ?
                    ORDER BY g.name ASC, u.username ASC
                """, (org_id,))
            return [dict(r) for r in c.fetchall()]

    # --- Batch Metadata & Fan-Out Helpers (2,000+ Client Scale) ---
    def bulk_save_org_file_metadata(self, entries: List[tuple]):
        """Batch-upserts [(org_id, virtual_path, file_size_bytes, sha256_hash), ...] in a single transaction."""
        if not entries:
            return
        normalized = [
            (org_id, normalize_folder_path(vp), int(sz), sha)
            for org_id, vp, sz, sha in entries
        ]
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.executemany("""
                INSERT INTO org_file_metadata (org_id, virtual_path, file_size_bytes, sha256_hash)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(org_id, virtual_path) DO UPDATE SET
                    file_size_bytes = excluded.file_size_bytes,
                    sha256_hash = excluded.sha256_hash,
                    updated_at = CURRENT_TIMESTAMP
            """, normalized)
            conn.commit()

    def list_active_org_users_for_fanout(self, org_id: str, include_admins: bool = False) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if include_admins:
                c.execute(
                    "SELECT id, username, home_dir, role FROM org_users WHERE org_id = ? AND is_active = 1 ORDER BY username ASC",
                    (org_id,),
                )
            else:
                c.execute(
                    "SELECT id, username, home_dir, role FROM org_users WHERE org_id = ? AND is_active = 1 AND role != 'org_admin' ORDER BY username ASC",
                    (org_id,),
                )
            return [dict(r) for r in c.fetchall()]

    def list_active_group_users_for_fanout(self, org_id: str, group_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                SELECT u.id, u.username, u.home_dir, u.role
                FROM org_group_members m
                JOIN org_groups g ON g.id = m.group_id
                JOIN org_users u ON u.id = m.user_id
                WHERE g.org_id = ? AND g.id = ? AND u.is_active = 1
                ORDER BY u.username ASC
            """, (org_id, group_id))
            return [dict(r) for r in c.fetchall()]

    # --- Files.com Scheduled Transfers & Persistent Batch Job Queue ---
    def create_scheduled_transfer(
        self,
        org_id: str,
        name: str,
        source_pattern: str,
        action_type: str,
        target_folder: str,
        schedule_expr: str,
        next_run_at: str,
        target_org_id: str = "",
        target_group_id: str = "",
        allowed_extensions: str = "",
        check_non_empty: bool = True,
        max_concurrency: int = 32,
    ) -> Dict[str, Any]:
        valid_actions = ("COPY", "MOVE", "CROSS_ORG_TRANSFER", "FANOUT_TO_USERS", "FANOUT_TO_GROUP")
        if action_type not in valid_actions:
            raise ValueError(f"action_type must be one of {', '.join(valid_actions)}")
        if action_type == "CROSS_ORG_TRANSFER":
            if not target_org_id or not self.is_partner_channel_approved(org_id, target_org_id):
                raise PermissionError("Cross-org scheduled transfer requires an approved Partner Channel from Super Admin.")
        if action_type == "FANOUT_TO_GROUP":
            grp = self.get_group(org_id, target_group_id)
            if not grp:
                raise ValueError("Selected target group does not belong to this organization.")

        sid = f"sch_{uuid.uuid4().hex[:12]}"
        safe_conc = max(1, min(64, int(max_concurrency or 32)))
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO scheduled_transfers (
                    id, org_id, name, source_pattern, action_type, target_folder,
                    target_org_id, target_group_id, allowed_extensions, check_non_empty,
                    schedule_expr, max_concurrency, is_active, next_run_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """, (
                sid,
                org_id,
                name.strip(),
                normalize_folder_path(source_pattern or "/*"),
                action_type,
                (target_folder or "/dispatches/{username}").strip() or "/dispatches/{username}",
                (target_org_id or "").strip(),
                (target_group_id or "").strip(),
                allowed_extensions.strip().lower(),
                1 if check_non_empty else 0,
                schedule_expr.strip(),
                safe_conc,
                next_run_at,
            ))
            conn.commit()
        return self.get_scheduled_transfer(org_id, sid)

    def get_scheduled_transfer(self, org_id: str, schedule_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM scheduled_transfers WHERE id = ? AND org_id = ?", (schedule_id, org_id))
            row = c.fetchone()
            return dict(row) if row else None

    def list_scheduled_transfers(self, org_id: str) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM scheduled_transfers WHERE org_id = ? ORDER BY created_at DESC, id DESC",
                (org_id,),
            )
            return [dict(r) for r in c.fetchall()]

    def toggle_scheduled_transfer(self, org_id: str, schedule_id: str, is_active: bool, next_run_at: Optional[str] = None):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if next_run_at is not None and is_active:
                c.execute(
                    "UPDATE scheduled_transfers SET is_active = ?, next_run_at = ? WHERE id = ? AND org_id = ?",
                    (1, next_run_at, schedule_id, org_id),
                )
            else:
                c.execute(
                    "UPDATE scheduled_transfers SET is_active = ? WHERE id = ? AND org_id = ?",
                    (1 if is_active else 0, schedule_id, org_id),
                )
            conn.commit()

    def delete_scheduled_transfer(self, org_id: str, schedule_id: str):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("DELETE FROM scheduled_transfers WHERE id = ? AND org_id = ?", (schedule_id, org_id))
            conn.commit()

    def claim_due_scheduled_transfers(self, now_str: str, compute_next_fn) -> List[Dict[str, Any]]:
        """
        Atomically claims all due scheduled_transfers (next_run_at <= now_str), advances their
        next_run_at (or deactivates one-shot schedules), and enqueues PENDING transfer_jobs rows.
        """
        created_jobs: List[Dict[str, Any]] = []
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if self.db.is_postgres:
                c.execute(
                    "SELECT * FROM scheduled_transfers WHERE is_active = 1 AND next_run_at <= ? ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED",
                    (now_str,),
                )
            else:
                c.execute("BEGIN IMMEDIATE;")
                c.execute(
                    "SELECT * FROM scheduled_transfers WHERE is_active = 1 AND next_run_at <= ? ORDER BY next_run_at ASC",
                    (now_str,),
                )
            due_rows = [dict(r) for r in c.fetchall()]
            for sch in due_rows:
                expr = (sch.get("schedule_expr") or "").strip()
                is_once = expr.lower().startswith("once:")
                if is_once:
                    c.execute(
                        "UPDATE scheduled_transfers SET is_active = 0, last_run_at = ?, run_count = run_count + 1 WHERE id = ?",
                        (now_str, sch["id"]),
                    )
                else:
                    nxt = compute_next_fn(expr, now_str)
                    c.execute(
                        "UPDATE scheduled_transfers SET next_run_at = ?, last_run_at = ?, run_count = run_count + 1 WHERE id = ?",
                        (nxt, now_str, sch["id"]),
                    )
                jid = f"job_{uuid.uuid4().hex[:12]}"
                payload = json.dumps({
                    "schedule_name": sch["name"],
                    "source_pattern": sch["source_pattern"],
                    "action_type": sch["action_type"],
                    "target_folder": sch["target_folder"],
                    "target_org_id": sch.get("target_org_id") or "",
                    "target_group_id": sch.get("target_group_id") or "",
                    "allowed_extensions": sch.get("allowed_extensions") or "",
                    "check_non_empty": bool(sch.get("check_non_empty", 1)),
                    "max_concurrency": int(sch.get("max_concurrency") or 32),
                })
                c.execute("""
                    INSERT INTO transfer_jobs (
                        id, org_id, schedule_id, job_type, status, payload_json
                    ) VALUES (?, ?, ?, 'SCHEDULED_DISPATCH', 'PENDING', ?)
                """, (jid, sch["org_id"], sch["id"], payload))
                created_jobs.append({"id": jid, "org_id": sch["org_id"], "schedule_id": sch["id"]})
            conn.commit()
        return created_jobs

    def create_transfer_job(self, org_id: str, schedule_id: str, job_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        jid = f"job_{uuid.uuid4().hex[:12]}"
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO transfer_jobs (id, org_id, schedule_id, job_type, status, payload_json)
                VALUES (?, ?, ?, ?, 'PENDING', ?)
            """, (jid, org_id, schedule_id or "", job_type, json.dumps(payload)))
            conn.commit()
        return self.get_transfer_job(jid)

    def get_transfer_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM transfer_jobs WHERE id = ?", (job_id,))
            row = c.fetchone()
            return dict(row) if row else None

    def list_transfer_jobs(self, org_id: str, limit: int = 40) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute(
                "SELECT * FROM transfer_jobs WHERE org_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                (org_id, int(limit)),
            )
            return [dict(r) for r in c.fetchall()]

    def claim_pending_transfer_jobs(self, limit: int = 10) -> List[Dict[str, Any]]:
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        claimed: List[Dict[str, Any]] = []
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if self.db.is_postgres:
                c.execute(
                    "SELECT * FROM transfer_jobs WHERE status = 'PENDING' ORDER BY created_at ASC LIMIT ? FOR UPDATE SKIP LOCKED",
                    (int(limit),),
                )
            else:
                c.execute("BEGIN IMMEDIATE;")
                c.execute(
                    "SELECT * FROM transfer_jobs WHERE status = 'PENDING' ORDER BY created_at ASC LIMIT ?",
                    (int(limit),),
                )
            rows = [dict(r) for r in c.fetchall()]
            for r in rows:
                c.execute(
                    "UPDATE transfer_jobs SET status = 'RUNNING', attempts = attempts + 1, started_at = ? WHERE id = ?",
                    (now_str, r["id"]),
                )
                r["status"] = "RUNNING"
                r["attempts"] = int(r.get("attempts") or 0) + 1
                claimed.append(r)
            conn.commit()
        return claimed

    def finish_transfer_job(
        self,
        job_id: str,
        status: str,
        total_items: int,
        completed_items: int,
        failed_items: int,
        error_summary: str = "",
        schedule_id: str = "",
    ):
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                UPDATE transfer_jobs
                SET status = ?, total_items = ?, completed_items = ?, failed_items = ?,
                    error_summary = ?, finished_at = ?
                WHERE id = ?
            """, (status, int(total_items), int(completed_items), int(failed_items), error_summary[:1000], now_str, job_id))
            if schedule_id:
                c.execute(
                    "UPDATE scheduled_transfers SET last_status = ?, last_run_at = ? WHERE id = ?",
                    (status, now_str, schedule_id),
                )
            conn.commit()
