"""
OSI Secure SFTP Vault — SSH Server & High-Concurrency Daemon
Implements AsyncSSH SSHServer with:
  1. Password + RFC 6238 TOTP authentication (Interactive & Inline)
  2. SSH Public Key Authentication (Passwordless / Key-based)
  3. Strict IP Whitelisting & CIDR Access Filtering
  4. Real-time Brute-Force Defense & Automated Rate Limiting
  5. Live Active Session Telemetry
  6. Brute-force auditing and IP logging
  7. Pluggable SFTPServer orchestration
"""

import os
import time
import uuid
import asyncio
import asyncssh
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, Sequence, Dict, Any, List, Tuple
from ..database.db_manager import DatabaseManager
from ..security.crypto import VaultCryptoEngine
from ..security.auth import AuthManager
from ..security.rate_limiter import RateLimiter
from .key_manager import SSHKeyManager
from .sftp_handler import VaultSFTPServer
from .plans import is_plan_expired
from .identity import resolve_identity, check_identity_ip_allowed, list_identity_ssh_keys
from .scheduler import ScheduledTransferManager
from ..storage import StorageBackend, VaultStorageSync, get_storage_backend

# Ensure OpenSSH statvfs & posix-rename extensions are advertised to FileZilla, WinSCP, and OpenSSH
if hasattr(asyncssh.sftp, "SFTPServerHandler"):
    exts = asyncssh.sftp.SFTPServerHandler._extensions
    if (b'statvfs@openssh.com', b'2') not in exts:
        exts.append((b'statvfs@openssh.com', b'2'))
    if (b'fstatvfs@openssh.com', b'2') not in exts:
        exts.append((b'fstatvfs@openssh.com', b'2'))
    if (b'posix-rename@openssh.com', b'1') not in exts:
        exts.append((b'posix-rename@openssh.com', b'1'))

class VaultSSHServer(asyncssh.SSHServer):
    def __init__(
        self,
        db_manager: DatabaseManager,
        crypto_engine: VaultCryptoEngine,
        vault_root: str,
        session_tracker: Dict[str, Any],
        rate_limiter: RateLimiter,
        ip_flood_limiter: Optional[RateLimiter] = None,
    ):
        self.db = db_manager
        self.crypto = crypto_engine
        self.vault_root = vault_root
        self.session_tracker = session_tracker
        self.rate_limiter = rate_limiter
        self.ip_flood_limiter = ip_flood_limiter
        self.conn = None
        self.peer_ip = "127.0.0.1"
        self.session_id = str(uuid.uuid4())
        self.authenticated_user = None
        self._key_offers = 0

    def connection_made(self, conn: asyncssh.SSHServerConnection):
        self.conn = conn
        peer = conn.get_extra_info("peername")
        self.peer_ip = peer[0] if peer else "127.0.0.1"

    def connection_lost(self, exc: Optional[Exception]):
        if self.session_id in self.session_tracker:
            del self.session_tracker[self.session_id]

    def _check_ip_allowed(self, tenant: Dict[str, Any]) -> bool:
        if not check_identity_ip_allowed(tenant, self.peer_ip):
            self.db.log_event(
                "IP_BLOCKED",
                tenant["id"],
                self.peer_ip,
                f"Connection rejected: IP '{self.peer_ip}' not in allowed rule '{tenant.get('allowed_ips', '*')}'",
                org_id=tenant.get("org_id"),
            )
            return False
        return True

    def _check_account_access(self, tenant: Dict[str, Any]) -> bool:
        """Checks plan expiry, IP whitelist, and per-tenant/org concurrency limits uniformly across auth modes."""
        org_id = tenant.get("org_id") or ""
        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        if is_plan_expired(tenant.get("plan_expires_at")):
            self.db.log_event("PLAN_EXPIRED", tenant["id"], self.peer_ip, "Login rejected: subscription plan expired.", org_id=org_id)
            return False
        if not self._check_ip_allowed(tenant):
            return False
        max_conns = int(tenant.get("max_connections") or 0)
        if max_conns > 0:
            active_for_scope = sum(
                1 for s in list(self.session_tracker.values())
                if (s.get("vault_scope_id") or s.get("tenant_id")) == scope_id
            )
            if active_for_scope >= max_conns:
                self.db.log_event(
                    "CONNECTION_LIMIT_REACHED",
                    tenant["id"],
                    self.peer_ip,
                    f"Concurrent SFTP channel limit ({max_conns}) reached for '{tenant.get('username')}'.",
                    org_id=org_id,
                )
                return False
        return True

    def _record_session(self, username: str, tenant: Dict[str, Any], auth_method: str):
        self.authenticated_user = username
        self.session_tracker[self.session_id] = {
            "session_id": self.session_id,
            "username": username,
            "tenant_id": tenant["id"],
            "vault_scope_id": tenant.get("vault_scope_id") or tenant["id"],
            "org_id": tenant.get("org_id") or "",
            "org_slug": tenant.get("org_slug") or "",
            "ip_address": self.peer_ip,
            "auth_method": auth_method,
            "connected_at": time.time(),
            "formatted_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "_conn": self.conn,
        }

    def _rate_key(self, username: str) -> str:
        return RateLimiter.make_account_key(self.peer_ip, username)

    def _is_rate_locked(self, username: str) -> Tuple[bool, int]:
        locked, rem = self.rate_limiter.is_locked(self.peer_ip)
        if locked:
            return True, rem
        if self.ip_flood_limiter is not None:
            f_locked, f_rem = self.ip_flood_limiter.is_locked(self.peer_ip)
            if f_locked:
                return True, f_rem
        return self.rate_limiter.is_locked(self._rate_key(username))

    def _record_auth_failure(self, username: str):
        self.rate_limiter.record_failure(self._rate_key(username))
        if self.ip_flood_limiter is not None:
            self.ip_flood_limiter.record_failure(self.peer_ip)

    def _record_auth_success(self, username: str):
        self.rate_limiter.record_success(self._rate_key(username))

    def begin_auth(self, username: str) -> bool:
        # 1. Check NAT-safe Account + IP Flood Rate Limiting Lockout
        is_locked, remaining = self._is_rate_locked(username)
        if is_locked:
            self.db.log_event("BRUTE_FORCE_BLOCKED", None, self.peer_ip, f"Auth blocked due to excessive failures for '{username}'. {remaining}s remaining.")
            raise asyncssh.PermissionDenied(f"Access Denied: Account/IP temporarily locked out ({remaining}s remaining).")

        # 2. Check identity exists, is active, and IP is whitelisted
        tenant = resolve_identity(self.db, username)
        if not tenant or not tenant.get("is_active"):
            return True  # Proceed to fail cleanly in auth validation to prevent user enumeration
        
        if not self._check_ip_allowed(tenant):
            raise asyncssh.PermissionDenied("Access Denied: Your IP is not authorized to connect to this vault.")
            
        return True

    # --- SSH Public Key Authentication ---
    def public_key_auth_supported(self) -> bool:
        return True

    def _record_key_failure_safely(self, username: str = ""):
        """
        Real SSH clients auto-offer 2-6 local agent/ssh keys before password fallback.
        Count at most 1 failure for the first 6 key probes per connection, then count every probe > 6.
        """
        self._key_offers += 1
        if self._key_offers == 1 or self._key_offers > 6:
            self._record_auth_failure(username)

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        is_locked, remaining = self._is_rate_locked(username)
        if is_locked:
            self.db.log_event("BRUTE_FORCE_BLOCKED", None, self.peer_ip, f"Key auth rejected: locked ({remaining}s remaining).")
            return False

        tenant = resolve_identity(self.db, username)
        if not tenant or not tenant.get("is_active"):
            self.db.log_event("LOGIN_KEY_FAIL", None, self.peer_ip, f"Key auth failed: tenant '{username}' not found or disabled.")
            self._record_key_failure_safely(username)
            return False

        if not self._check_account_access(tenant):
            return False

        registered_keys = list_identity_ssh_keys(self.db, tenant)
        key_strings = [r["public_key"] for r in registered_keys]

        if AuthManager.matches_registered_public_keys(key, key_strings):
            self.db.log_event(
                "LOGIN_KEY_SUCCESS",
                tenant["id"],
                self.peer_ip,
                f"SSH Public Key login successful for '{username}' (Fingerprint: {key.get_fingerprint()})",
                org_id=tenant.get("org_id"),
            )
            self._record_auth_success(username)
            self._record_session(username, tenant, "SSH_PUBLIC_KEY")
            return True

        self.db.log_event("LOGIN_KEY_FAIL", tenant["id"], self.peer_ip, f"Unrecognized SSH public key presented by '{username}'", org_id=tenant.get("org_id"))
        self._record_key_failure_safely(username)
        return False

    # --- Password Authentication ---
    def password_auth_supported(self) -> bool:
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        is_locked, remaining = self._is_rate_locked(username)
        if is_locked:
            self.db.log_event("BRUTE_FORCE_BLOCKED", None, self.peer_ip, f"Password auth rejected: locked ({remaining}s remaining).")
            return False

        tenant = resolve_identity(self.db, username)
        if not tenant or not tenant.get("is_active"):
            self.db.log_event("LOGIN_FAIL", None, self.peer_ip, f"Login failed: invalid tenant '{username}'")
            self._record_auth_failure(username)
            return False

        if not self._check_account_access(tenant):
            return False

        totp_required = bool(tenant.get("totp_enabled") and tenant.get("totp_secret"))
        if totp_required:
            clean_pwd, inline_totp = AuthManager.parse_inline_auth(password)
        else:
            # Never strip trailing 6 digits (e.g. '@123456') when MFA is disabled
            clean_pwd, inline_totp = password, None

        # 1. Verify primary password off-loop (prevents 600k PBKDF2 from blocking event loop)
        pwd_ok = await asyncio.to_thread(
            AuthManager.verify_password, clean_pwd, tenant["password_hash"], tenant["salt"]
        )
        if not pwd_ok:
            self.db.log_event("LOGIN_FAIL", tenant["id"], self.peer_ip, f"Invalid password for tenant '{username}'", org_id=tenant.get("org_id"))
            self._record_auth_failure(username)
            return False

        # 2. Verify TOTP if enabled
        if totp_required:
            if not inline_totp or not AuthManager.verify_totp(tenant["totp_secret"], inline_totp):
                self.db.log_event("LOGIN_FAIL", tenant["id"], self.peer_ip, f"MFA TOTP challenge failed or missing for '{username}'", org_id=tenant.get("org_id"))
                self._record_auth_failure(username)
                return False

        self.db.log_event("LOGIN_SUCCESS", tenant["id"], self.peer_ip, f"SFTP {'password+TOTP' if totp_required else 'password'} login successful for '{username}'", org_id=tenant.get("org_id"))
        self._record_auth_success(username)
        self._record_session(username, tenant, "PASSWORD_MFA" if totp_required else "PASSWORD")
        return True

    # --- Keyboard-Interactive Authentication ---
    def kbdint_auth_supported(self) -> bool:
        return True

    def get_kbdint_challenge(self, username: str, lang: str, submethods: str):
        tenant = resolve_identity(self.db, username)
        if not tenant or not tenant.get("is_active"):
            return False

        if not self._check_account_access(tenant):
            return False

        prompts = [
            ("Password: ", False),
            ("One-Time TOTP Code (6 digits): ", True)
        ]
        return (
            "OSI Vault Multi-Factor Authentication",
            "Enter your vault password and current 6-digit Google Authenticator code.",
            "",
            prompts
        )

    async def validate_kbdint_response(self, username: str, responses: Sequence[str]) -> bool:
        is_locked, remaining = self.rate_limiter.is_locked(self.peer_ip)
        if is_locked:
            self.db.log_event("BRUTE_FORCE_BLOCKED", None, self.peer_ip, f"KBDINT auth rejected: IP locked ({remaining}s remaining).")
            return False

        if len(responses) < 2:
            self.rate_limiter.record_failure(self.peer_ip)
            return False

        password = responses[0]
        totp_code = responses[1]

        tenant = resolve_identity(self.db, username)
        if not tenant or not tenant.get("is_active"):
            self.db.log_event("LOGIN_FAIL", None, self.peer_ip, f"KBDINT login failed: invalid user '{username}'")
            self.rate_limiter.record_failure(self.peer_ip)
            return False

        if not self._check_account_access(tenant):
            return False

        # 1. Check password off-loop
        pwd_ok = await asyncio.to_thread(
            AuthManager.verify_password, password, tenant["password_hash"], tenant["salt"]
        )
        if not pwd_ok:
            self.db.log_event("LOGIN_FAIL", tenant["id"], self.peer_ip, f"KBDINT invalid password for user '{username}'", org_id=tenant.get("org_id"))
            self.rate_limiter.record_failure(self.peer_ip)
            return False

        # 2. Check TOTP
        if tenant.get("totp_enabled") and tenant.get("totp_secret"):
            if not AuthManager.verify_totp(tenant["totp_secret"], totp_code):
                self.db.log_event("LOGIN_FAIL", tenant["id"], self.peer_ip, f"KBDINT invalid TOTP for user '{username}'", org_id=tenant.get("org_id"))
                self.rate_limiter.record_failure(self.peer_ip)
                return False

        self.db.log_event("LOGIN_SUCCESS", tenant["id"], self.peer_ip, f"KBDINT MFA verified for '{username}'", org_id=tenant.get("org_id"))
        self.rate_limiter.record_success(self.peer_ip)
        self._record_session(username, tenant, "KBDINT_MFA")
        return True


class SFTPServer:
    """
    Public, plug-and-play Carrier-Grade SFTP Server interface.
    Can be instantiated inside any Python codebase.
    """
    def __init__(
        self,
        host: str = "0.0.0.0",
        sftp_port: int = 2222,
        web_port: int = 8081,
        storage_dir: Optional[str] = None,
        db_path: Optional[str] = None,
        database_url: Optional[str] = None,
        pg_schema: Optional[str] = None,
        storage_backend: Optional[StorageBackend] = None,
    ):
        base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        if not storage_dir:
            storage_dir = os.path.join(base_dir, "storage")

        self.host = host
        self.sftp_port = sftp_port
        self.web_port = web_port
        self.storage_dir = os.path.abspath(storage_dir)
        self.vault_root = os.path.join(self.storage_dir, "vault")
        self.keys_dir = os.path.join(self.storage_dir, "keys")

        os.makedirs(self.vault_root, exist_ok=True)
        os.makedirs(self.keys_dir, exist_ok=True)

        self.db = DatabaseManager(db_path=db_path, database_url=database_url, pg_schema=pg_schema)
        self.storage = storage_backend or get_storage_backend(self.vault_root)
        self.storage_sync = VaultStorageSync(self.storage, self.vault_root)
        self.crypto = VaultCryptoEngine(
            master_key_path=os.path.join(self.keys_dir, "vault_master.key"),
            storage_sync=self.storage_sync,
        )
        self.key_mgr = SSHKeyManager(key_path=os.path.join(self.keys_dir, "ssh_host_key"))
        self.rate_limiter = RateLimiter(max_failures=5, window_seconds=120, lockout_seconds=300, db_manager=self.db)
        self.ip_flood_limiter = RateLimiter(max_failures=50, window_seconds=120, lockout_seconds=300, db_manager=self.db)
        self.web_rate_limiter = RateLimiter(max_failures=5, window_seconds=120, lockout_seconds=300, db_manager=self.db)
        self.active_sessions: Dict[str, Any] = {}
        self.scheduler = ScheduledTransferManager(self.db, self.crypto, self.vault_root)

        # Default Super Admin credentials if not created + production security validation
        self._ensure_default_admin()
        self.validate_production_readiness()

    def _ensure_default_admin(self):
        env_mode = os.environ.get("OSI_ENV", "development").strip().lower()
        admin = self.db.get_admin("admin")
        if not admin:
            default_pw = os.environ.get("OSI_DEFAULT_ADMIN_PASSWORD", "Admin@123456")
            if env_mode == "production" and default_pw == "Admin@123456" and os.environ.get("OSI_ALLOW_DEFAULT_ADMIN", "0") != "1":
                raise RuntimeError(
                    "Production startup blocked: set strong OSI_DEFAULT_ADMIN_PASSWORD before launching with OSI_ENV=production."
                )
            p_hash, salt = AuthManager.hash_password(default_pw)
            self.db.create_admin_if_not_exists("admin", p_hash, salt)

    def validate_production_readiness(self) -> Dict[str, Any]:
        """Validates mandatory production security invariants when OSI_ENV=production."""
        env_mode = os.environ.get("OSI_ENV", "development").strip().lower()
        admin = self.db.get_admin("admin")
        uses_default_pw = bool(
            admin and AuthManager.verify_password("Admin@123456", admin.get("password_hash", ""), admin.get("salt", ""))
        )
        if env_mode == "production" and uses_default_pw and os.environ.get("OSI_ALLOW_DEFAULT_ADMIN", "0") != "1":
            raise RuntimeError(
                "Production startup blocked: default Super Admin password 'Admin@123456' must be rotated first."
            )
        return {
            "env": env_mode,
            "default_admin_active": uses_default_pw,
            "db_backend": self.db.backend_name,
            "storage_backend": getattr(self.storage, "backend_name", "local"),
        }

    def _sftp_factory(self, chan: asyncssh.SSHServerChannel):
        return VaultSFTPServer(
            chan=chan,
            crypto_engine=self.crypto,
            db_manager=self.db,
            vault_root=self.vault_root
        )

    def _server_factory(self):
        return VaultSSHServer(
            db_manager=self.db,
            crypto_engine=self.crypto,
            vault_root=self.vault_root,
            session_tracker=self.active_sessions,
            rate_limiter=self.rate_limiter,
            ip_flood_limiter=self.ip_flood_limiter,
        )

    def get_active_sessions(self) -> List[Dict[str, Any]]:
        now = time.time()
        results = []
        for sess in list(self.active_sessions.values()):
            item = {k: v for k, v in sess.items() if k != "_conn"}
            item["duration_seconds"] = int(now - sess.get("connected_at", now))
            results.append(item)
        return results

    def kick_session(self, session_id: str) -> bool:
        """Immediately terminates an active SFTP/SSH client channel."""
        sess = self.active_sessions.pop(session_id, None)
        if not sess:
            return False
        conn = sess.get("_conn")
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        return True

    def kick_org_sessions(self, org_id: str) -> int:
        """Immediately terminates all active SFTP channels belonging to a suspended Organization."""
        if not org_id:
            return 0
        sids = [sid for sid, s in list(self.active_sessions.items()) if s.get("org_id") == org_id]
        return sum(1 for sid in sids if self.kick_session(sid))

    def kick_user_sessions(self, user_id: str) -> int:
        """Immediately terminates all active SFTP channels belonging to a suspended User/Tenant."""
        if not user_id:
            return 0
        sids = [sid for sid, s in list(self.active_sessions.items()) if s.get("tenant_id") == user_id]
        return sum(1 for sid in sids if self.kick_session(sid))

    async def start_sftp(self):
        host_key = self.key_mgr.get_or_create_host_key()
        sftp_backlog = max(128, int(os.environ.get("OSI_SFTP_BACKLOG", "2048")))
        server = await asyncssh.create_server(
            self._server_factory,
            self.host,
            self.sftp_port,
            server_host_keys=[host_key],
            sftp_factory=self._sftp_factory,
            backlog=sftp_backlog,
            reuse_address=(os.name != "nt"),
            tcp_keepalive=True,
            login_timeout=60,
            keepalive_interval=30,
            keepalive_count_max=4
        )
        return server

    @staticmethod
    def _install_windows_proactor_handler(loop: asyncio.AbstractEventLoop):
        """
        Suppresses benign Windows ProactorEventLoop ConnectionResetError (WinError 10054)
        raised during _call_connection_lost() when a peer closes a socket abruptly.
        """
        if os.name != "nt":
            return
        prev_handler = loop.get_exception_handler()

        def _handler(ev_loop: asyncio.AbstractEventLoop, context: Dict[str, Any]):
            exc = context.get("exception")
            handle = context.get("handle")
            if (
                isinstance(exc, ConnectionResetError)
                and getattr(exc, "winerror", 10054) == 10054
                and handle is not None
                and "_call_connection_lost" in repr(handle)
            ):
                return
            if prev_handler is not None:
                prev_handler(ev_loop, context)
            else:
                ev_loop.default_exception_handler(context)

        loop.set_exception_handler(_handler)

    def run(self):
        """Runs the SFTP Server and Web Dashboard simultaneously."""
        import uvicorn
        from ..web.app import create_web_app

        app = create_web_app(self)

        async def main():
            loop = asyncio.get_running_loop()
            worker_count = max(16, int(os.environ.get("OSI_THREAD_WORKERS", "64")))
            executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="osi-worker")
            loop.set_default_executor(executor)
            self._install_windows_proactor_handler(loop)
            sftp_srv = await self.start_sftp()
            await self.scheduler.start()
            trusted_proxies = os.environ.get("OSI_TRUSTED_PROXIES", "127.0.0.1,::1")
            config = uvicorn.Config(
                app,
                host=self.host,
                port=self.web_port,
                log_level="warning",
                proxy_headers=True,
                forwarded_allow_ips=trusted_proxies
            )
            web_srv = uvicorn.Server(config)

            print(f"[+] ========================================================")
            print(f"[+]  OSI SECURE SFTP VAULT (Zero-Trust SaaS Gateway 2.0)")
            print(f"[+] ========================================================")
            print(f"[+] SFTP Service listening on    : sftp://{self.host}:{self.sftp_port}")
            print(f"[+] Super Admin & Web UI portal : http://localhost:{self.web_port}")
            print(f"[+] Default Super Admin login   : admin / Admin@123456")
            print(f"[+] Client Web Portal login     : http://localhost:{self.web_port}/client/login")
            print(f"[+] Vault Storage Directory     : {self.vault_root}")
            print(f"[+] Database Engine             : {self.db.backend_name.upper()} (schema={self.db.pg_schema if self.db.is_postgres else self.db.db_path})")
            print(f"[+] Scheduler & Worker Pool     : Active ({worker_count} workers, backlog=2048)")
            print(f"[+] ========================================================")

            try:
                await asyncio.gather(
                    sftp_srv.wait_closed(),
                    web_srv.serve()
                )
            finally:
                await self.scheduler.stop()
                executor.shutdown(wait=False)

        try:
            asyncio.run(main())
        except (KeyboardInterrupt, SystemExit):
            print("\n[*] Server shutdown cleanly.")
