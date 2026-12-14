"""
OSI Secure SFTP Vault — External Share Links Store (Files.com Bundles/Shares)
Manages password-protected, expiry-bound, download-capped external file share links.
"""

import secrets
import datetime
from typing import Optional, Dict, Any, List
from .org_store import normalize_folder_path


class ShareStore:
    def __init__(self, db_manager):
        self.db = db_manager
        self._init_table()

    def _init_table(self):
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
            CREATE TABLE IF NOT EXISTS share_links (
                token TEXT PRIMARY KEY,
                scope_id TEXT NOT NULL,
                org_id TEXT DEFAULT '',
                created_by_id TEXT NOT NULL,
                created_by_name TEXT NOT NULL,
                virtual_path TEXT NOT NULL,
                password_hash TEXT DEFAULT '',
                salt TEXT DEFAULT '',
                expires_at TIMESTAMP NOT NULL,
                max_downloads INTEGER DEFAULT 0,
                download_count INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)
            c.execute("CREATE INDEX IF NOT EXISTS idx_share_scope ON share_links(scope_id, is_active);")
            conn.commit()

    def create_share_link(
        self,
        scope_id: str,
        org_id: str,
        created_by_id: str,
        created_by_name: str,
        virtual_path: str,
        password_hash: str = "",
        salt: str = "",
        expiry_hours: int = 24,
        max_downloads: int = 0,
    ) -> Dict[str, Any]:
        token = secrets.token_urlsafe(24)
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=max(1, int(expiry_hours)))
        ).strftime("%Y-%m-%d %H:%M:%S")
        norm_path = normalize_folder_path(virtual_path)
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO share_links (
                    token, scope_id, org_id, created_by_id, created_by_name,
                    virtual_path, password_hash, salt, expires_at, max_downloads, is_active
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (
                token, scope_id, org_id or "", created_by_id, created_by_name,
                norm_path, password_hash, salt, expires_at, max(0, int(max_downloads)),
            ))
            conn.commit()
        return self.get_share_link(token)

    def get_share_link(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM share_links WHERE token = ?", (token,))
            row = c.fetchone()
            return dict(row) if row else None

    def get_active_share_link(self, token: str) -> Optional[Dict[str, Any]]:
        link = self.get_share_link(token)
        if not link or not link.get("is_active"):
            return None
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if str(link["expires_at"]) < now:
            return None
        max_dl = int(link.get("max_downloads") or 0)
        if max_dl > 0 and int(link.get("download_count") or 0) >= max_dl:
            return None
        return link

    def increment_download(self, token: str) -> bool:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            c.execute("""
                UPDATE share_links
                SET download_count = download_count + 1
                WHERE token = ? AND is_active = 1
                  AND (max_downloads = 0 OR download_count < max_downloads)
            """, (token,))
            conn.commit()
            return c.rowcount > 0

    def list_share_links(self, scope_id: str, created_by_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if created_by_id:
                c.execute(
                    "SELECT token, scope_id, org_id, created_by_id, created_by_name, virtual_path, expires_at, max_downloads, download_count, is_active, created_at, (password_hash != '') AS has_password FROM share_links WHERE scope_id = ? AND created_by_id = ? ORDER BY created_at DESC",
                    (scope_id, created_by_id),
                )
            else:
                c.execute(
                    "SELECT token, scope_id, org_id, created_by_id, created_by_name, virtual_path, expires_at, max_downloads, download_count, is_active, created_at, (password_hash != '') AS has_password FROM share_links WHERE scope_id = ? ORDER BY created_at DESC",
                    (scope_id,),
                )
            return [dict(r) for r in c.fetchall()]

    def revoke_share_link(self, scope_id: str, token: str, created_by_id: Optional[str] = None) -> bool:
        with self.db._get_connection() as conn:
            c = conn.cursor()
            if created_by_id:
                c.execute(
                    "UPDATE share_links SET is_active = 0 WHERE token = ? AND scope_id = ? AND created_by_id = ?",
                    (token, scope_id, created_by_id),
                )
            else:
                c.execute(
                    "UPDATE share_links SET is_active = 0 WHERE token = ? AND scope_id = ?",
                    (token, scope_id),
                )
            conn.commit()
            return c.rowcount > 0
