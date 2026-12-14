"""
OSI Secure SFTP Vault — FastAPI Web Gateway & Carrier-Grade Dashboard
Provides:
  1. Super Admin Authentication with Brute-Force Rate Limiting & Password Rotation
  2. Multi-Tenant Security Rules (IP Whitelisting, Real Quota Telemetry, Granular Permissions, Webhooks)
  3. Live Active Session Monitoring & Full Audit Log Pagination + CSV Exporter
  4. Client Self-Service Onboarding with Strict Invitation Expiry & TOTP Setup
  5. Client Web File Explorer (Subfolders, Streaming Encrypted Upload/Download, Safe Inline Preview & Delete)
  6. Client SSH Public Key Self-Management (Passwordless SFTP)
  7. Persistent SQLite Session Management & Trusted Reverse-Proxy IP Resolution
"""

import os
import io
import csv
import uuid
import shutil
import asyncio
import datetime
import posixpath
import secrets
import hashlib
import tempfile
import mimetypes
import urllib.parse
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, Request, Response, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, StreamingResponse, FileResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, EmailStr

from ..security.auth import AuthManager
from ..security.vfs import VFSJail
from ..core.webhooks import WebhookDispatcher
from ..core.plans import list_plans, get_plan_spec, normalize_plan_tier, is_plan_expired
from ..core.identity import (
    resolve_identity,
    resolve_org_slug_from_host,
    make_identity_usage_fn,
    make_identity_existing_size_fn,
    check_identity_ip_allowed,
    evaluate_folder_permission,
    list_identity_ssh_keys,
    save_identity_file_metadata,
    get_identity_file_metadata,
    delete_identity_file_metadata,
    delete_identity_directory_metadata,
    list_identity_files_metadata,
    to_org_vpath,
)
from ..core.automations import AutomationEngine
from ..core.mailer import InviteMailer
from ..storage.sync import resolve_vault_target, delete_vault_target
from .org_routes import create_org_router
from .share_routes import create_share_router


def create_web_app(sftp_server_instance) -> FastAPI:
    app = FastAPI(title="OSI Secure SFTP Vault", docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return resp

    current_dir = os.path.dirname(os.path.abspath(__file__))
    templates_dir = os.path.join(current_dir, "templates")
    templates = Jinja2Templates(directory=templates_dir)

    db = sftp_server_instance.db
    crypto = sftp_server_instance.crypto
    web_rate_limiter = getattr(sftp_server_instance, "web_rate_limiter", sftp_server_instance.rate_limiter)

    # --- Pydantic Models ---
    class InviteRequest(BaseModel):
        email: EmailStr
        quota_gb: float = 5.0
        organization_name: str = ""
        plan_tier: str = "starter"
        max_connections: Optional[int] = None
        plan_expires_at: str = ""

    class ToggleTenantRequest(BaseModel):
        tenant_id: str
        is_active: bool

    class UpdateTenantSecurityRequest(BaseModel):
        tenant_id: str
        allowed_ips: str
        webhook_url: str = ""
        permissions: Dict[str, bool]
        quota_gb: Optional[float] = None
        organization_name: Optional[str] = None
        plan_tier: Optional[str] = None
        max_connections: Optional[int] = None
        plan_expires_at: Optional[str] = None

    class UpdateTenantQuotaRequest(BaseModel):
        tenant_id: str
        quota_gb: float

    class UpdateTenantPlanRequest(BaseModel):
        tenant_id: str
        organization_name: str = ""
        plan_tier: str = "starter"
        quota_gb: float = 5.0
        max_connections: int = 0
        plan_expires_at: str = ""

    class DeleteTenantRequest(BaseModel):
        tenant_id: str
        purge_files: bool = False

    class KickSessionRequest(BaseModel):
        session_id: str

    class AdminMfaVerifyRequest(BaseModel):
        totp_secret: str
        totp_code: str

    class RenameFileRequest(BaseModel):
        old_path: str
        new_path: str

    class ChangeAdminPasswordRequest(BaseModel):
        current_password: str
        new_password: str

    class OnboardSubmitRequest(BaseModel):
        token: str
        username: str
        password: str
        totp_secret: str
        totp_code: str

    class DeleteFileRequest(BaseModel):
        virtual_path: str

    class MkdirRequest(BaseModel):
        folder_path: str

    class AddKeyRequest(BaseModel):
        key_title: str
        public_key: str

    class DeleteKeyRequest(BaseModel):
        key_id: int

    # --- Security & Proxy Helpers ---
    def get_client_ip(request: Request) -> str:
        """
        Extracts real client IP safely. Only honors X-Forwarded-For / X-Real-IP
        when the immediate peer connection comes from a trusted reverse proxy (e.g. Nginx).
        """
        peer_ip = request.client.host if request.client else "127.0.0.1"
        if peer_ip == "testclient":
            peer_ip = "127.0.0.1"

        norm_peer = AuthManager.normalize_ip(peer_ip)
        trusted_env = os.environ.get("OSI_TRUSTED_PROXIES", "127.0.0.1,::1")
        trusted_list = [p.strip() for p in trusted_env.split(",") if p.strip()]

        is_trusted_proxy = False
        if norm_peer is not None:
            if norm_peer.is_loopback or str(norm_peer) in trusted_list or peer_ip in trusted_list:
                is_trusted_proxy = True

        if is_trusted_proxy:
            xff = request.headers.get("x-forwarded-for", "")
            if xff:
                candidate = xff.split(",")[0].strip()
                if AuthManager.normalize_ip(candidate) is not None:
                    return candidate
            xri = request.headers.get("x-real-ip", "").strip()
            if xri and AuthManager.normalize_ip(xri) is not None:
                return xri

        return peer_ip

    def verify_same_origin(request: Request):
        """CSRF defense for cookie-authenticated POST routes when Origin/Referer is sent by a browser."""
        host_hdr = (request.headers.get("host") or "").strip().lower()
        origin = (request.headers.get("origin") or "").strip()
        referer = (request.headers.get("referer") or "").strip()
        candidate = origin or referer
        if not candidate or not host_hdr:
            return
        parsed = urllib.parse.urlparse(candidate)
        if parsed.netloc and parsed.netloc.lower() != host_hdr:
            raise HTTPException(status_code=403, detail="CSRF validation failed: Origin mismatch.")

    def set_secure_cookie(resp: Response, key: str, value: str, request: Request):
        forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
        is_https = (request.url.scheme == "https") or (forwarded_proto == "https")
        resp.set_cookie(
            key,
            value,
            httponly=True,
            samesite="lax",
            secure=is_https,
            max_age=43200
        )

    def encode_content_disposition(disposition: str, filename: str) -> str:
        clean_name = filename.replace("\r", "").replace("\n", "")
        ascii_fallback = clean_name.encode("ascii", "ignore").decode("ascii").replace('"', "_") or "file"
        utf8_quoted = urllib.parse.quote(clean_name)
        return f'{disposition}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_quoted}'

    def is_invitation_expired(invitation: Dict[str, Any]) -> bool:
        exp_raw = invitation.get("expires_at")
        if not exp_raw:
            return False
        try:
            exp_dt = datetime.datetime.fromisoformat(str(exp_raw))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
            return datetime.datetime.now(datetime.timezone.utc) > exp_dt
        except Exception:
            return True

    def list_tenant_folders(vault_root: str, scope_id: str, home_dir: str = "/") -> List[str]:
        vfs_tmp = VFSJail(vault_root, scope_id, 0, home_dir=home_dir)
        tenant_root = vfs_tmp.tenant_root
        folders = ["/"]
        if not os.path.exists(tenant_root):
            return folders
        for dirpath, dirnames, _ in os.walk(tenant_root):
            dirnames.sort()
            rel = os.path.relpath(dirpath, tenant_root)
            if rel != ".":
                vfolder = "/" + rel.replace("\\", "/")
                folders.append(vfolder)
        return folders

    def _resolve_target_file(vfs: VFSJail, vpath: str) -> Optional[str]:
        """Resolves an existing encrypted (.osi) or legacy raw file cleanly inside tenant VFS."""
        return resolve_vault_target(vfs, getattr(crypto, "storage_sync", None), vpath)

    # --- Auth Session Helpers ---
    def get_authenticated_admin_username(request: Request) -> Optional[str]:
        session_token = request.cookies.get("osi_admin_session")
        return db.get_web_session(session_token, "admin")

    def is_authenticated_admin(request: Request) -> bool:
        return get_authenticated_admin_username(request) is not None

    def get_authenticated_tenant(request: Request) -> Optional[Dict[str, Any]]:
        token = request.cookies.get("osi_client_session")
        if not token:
            return None
        subj = db.get_web_session(token, "client")
        if not subj:
            return None

        if subj.startswith("org:") and hasattr(db, "orgs"):
            user_id = subj[4:]
            user = db.orgs.get_org_user_by_id(user_id)
            if not user:
                db.delete_web_session(token)
                return None
            org = db.orgs.get_organization_by_id(user["org_id"])
            if not org:
                db.delete_web_session(token)
                return None
            tenant = resolve_identity(db, f"{org['slug']}/{user['username']}")
        else:
            raw_t = db.get_tenant_by_id(subj)
            tenant = resolve_identity(db, raw_t["username"]) if raw_t else None

        # Instant killswitch: revoked/suspended/expired accounts are rejected immediately even with valid cookie
        if not tenant or not tenant.get("is_active") or is_plan_expired(tenant.get("plan_expires_at")):
            db.delete_web_session(token)
            return None
        return tenant

    # Mount 3-Tier Organization Admin Router (Files.com-Grade Multi-Org)
    app.include_router(
        create_org_router(
            sftp_server_instance=sftp_server_instance,
            templates=templates,
            get_authenticated_admin=get_authenticated_admin_username,
            verify_same_origin=verify_same_origin,
            get_client_ip=get_client_ip,
            web_rate_limiter=web_rate_limiter,
        )
    )

    # Mount External Share Links Router
    app.include_router(
        create_share_router(
            sftp_server_instance=sftp_server_instance,
            templates=templates,
            get_authenticated_tenant=get_authenticated_tenant,
            verify_same_origin=verify_same_origin,
            get_client_ip=get_client_ip,
            encode_content_disposition=encode_content_disposition,
        )
    )

    # --- Health Check Endpoint ---
    @app.get("/healthz")
    @app.get("/api/health")
    async def health_check():
        active_sessions = sftp_server_instance.get_active_sessions()
        tenants = db.list_all_tenants()
        return JSONResponse({
            "status": "healthy",
            "service": "OSI Secure SFTP Vault",
            "version": "2.0.0",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "sftp_port": sftp_server_instance.sftp_port,
            "web_port": sftp_server_instance.web_port,
            "active_sftp_connections": len(active_sessions),
            "total_tenants": len(tenants)
        })

    @app.get("/readyz")
    @app.get("/api/ready")
    async def readiness_check():
        db_ok = False
        vault_ok = os.path.isdir(sftp_server_instance.vault_root) and os.access(sftp_server_instance.vault_root, os.W_OK)
        err_msg = ""
        try:
            with db._get_connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT 1")
                cur.fetchone()
            db_ok = True
        except Exception as exc:
            err_msg = type(exc).__name__

        status_code = 200 if (db_ok and vault_ok) else 503
        return JSONResponse(
            {
                "status": "ready" if status_code == 200 else "degraded",
                "db_ready": db_ok,
                "db_backend": db.backend_name,
                "vault_writable": vault_ok,
                "storage_backend": getattr(getattr(sftp_server_instance, "storage", None), "backend_name", "local"),
                "error": err_msg,
            },
            status_code=status_code,
        )

    # --- Root Route ---
    @app.get("/", response_class=HTMLResponse)
    async def root_route(request: Request):
        if is_authenticated_admin(request):
            return RedirectResponse(url="/admin", status_code=302)
        if get_authenticated_tenant(request):
            return RedirectResponse(url="/client/portal", status_code=302)
        return RedirectResponse(url="/login", status_code=302)

    # --- OneSmarter Multi-OS SFTP Desktop Client Download Hub ---
    def _load_release_manifest() -> Dict[str, Any]:
        import json as _json
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        default_rel = os.path.join(project_root, "sftp_client", "dist_releases")
        if not os.path.isdir(default_rel):
            suite_rel = os.path.join(project_root, "onesmarter_platform_suite", "sftp_client", "dist_releases")
            if os.path.isdir(suite_rel):
                default_rel = suite_rel
        release_dir = os.environ.get("OSI_CLIENT_RELEASES_DIR", default_rel)
        manifest_path = os.path.join(release_dir, "manifest.json")
        manifest: Dict[str, Any] = {
            "version": "1.0.0",
            "company": "OneSmarter",
            "website": "https://www.onesmarter.com/",
            "platforms": {
                "windows": {
                    "os_label": "Windows 10 / 11 (64-bit)",
                    "filename": "OneSmarter-SFTP-Client.exe",
                    "size_bytes": 0,
                    "sha256": "",
                    "launch_hint": "Double-click OneSmarter-SFTP-Client.exe to launch immediately.",
                },
                "macos": {
                    "os_label": "macOS (Apple Silicon & Intel)",
                    "filename": "OneSmarter-SFTP-Client-macOS.tar.gz",
                    "size_bytes": 0,
                    "sha256": "",
                    "launch_hint": "Extract tarball and run ./sftp_client/packaging/build_macos.sh (or python3 -m sftp_client).",
                },
                "linux": {
                    "os_label": "Linux (Ubuntu / Debian / RHEL)",
                    "filename": "OneSmarter-SFTP-Client-Linux.tar.gz",
                    "size_bytes": 0,
                    "sha256": "",
                    "launch_hint": "Extract tarball and run ./sftp_client/packaging/build_linux.sh (or python3 -m sftp_client).",
                },
            },
        }
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    disk_data = _json.load(mf)
                if isinstance(disk_data, dict):
                    manifest.update(disk_data)
            except Exception:
                pass
        for spec in manifest.get("platforms", {}).values():
            fn = os.path.basename(spec.get("filename", ""))
            fp = os.path.join(release_dir, fn) if fn else ""
            spec["available"] = bool(fn and os.path.isfile(fp))
            if spec["available"]:
                spec["size_bytes"] = os.path.getsize(fp)
        manifest["_release_dir"] = release_dir
        return manifest

    @app.get("/downloads", response_class=HTMLResponse)
    async def client_downloads_hub(request: Request):
        manifest = _load_release_manifest()
        public_manifest = {k: v for k, v in manifest.items() if k != "_release_dir"}
        host_ip = request.headers.get("host", "localhost").split(":")[0]
        return templates.TemplateResponse(request=request, name="downloads.html", context={
            "manifest": public_manifest,
            "sftp_host": host_ip,
            "sftp_port": sftp_server_instance.sftp_port,
        })

    @app.get("/api/downloads/manifest")
    async def api_downloads_manifest():
        manifest = _load_release_manifest()
        return JSONResponse({k: v for k, v in manifest.items() if k != "_release_dir"})

    @app.get("/downloads/file/{artifact_name}")
    async def download_client_artifact(artifact_name: str):
        clean_name = os.path.basename(artifact_name)
        manifest = _load_release_manifest()
        allowed_files = {
            os.path.basename(spec.get("filename", ""))
            for spec in manifest.get("platforms", {}).values()
            if spec.get("filename")
        }
        if not clean_name or clean_name != artifact_name or clean_name not in allowed_files:
            raise HTTPException(status_code=404, detail="Requested client package not found.")
        full_path = os.path.join(manifest["_release_dir"], clean_name)
        if not os.path.isfile(full_path):
            raise HTTPException(status_code=404, detail="Client artifact has not been built yet.")
        return FileResponse(
            path=full_path,
            filename=clean_name,
            media_type="application/octet-stream",
            headers={"X-Content-Type-Options": "nosniff"},
        )

    # --- Admin Authentication ---
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, error: Optional[str] = None):
        if is_authenticated_admin(request):
            return RedirectResponse(url="/admin", status_code=302)
        return templates.TemplateResponse(request=request, name="login.html", context={"error": error})

    @app.post("/login")
    async def login_submit(
        request: Request,
        response: Response,
        username: str = Form(...),
        password: str = Form(...),
        totp_code: str = Form("")
    ):
        client_ip = get_client_ip(request)
        rate_key = f"admin:{client_ip}"

        is_locked, remaining = web_rate_limiter.is_locked(rate_key)
        if is_locked:
            db.log_event("ADMIN_BRUTE_FORCE_BLOCKED", None, client_ip, f"Admin login locked out ({remaining}s remaining).")
            return templates.TemplateResponse(
                request=request,
                name="login.html",
                context={"error": f"Too many failed attempts. IP temporarily locked out ({remaining}s remaining)."},
                status_code=429
            )

        clean_user = username.strip()
        admin = db.get_admin(clean_user)
        superuser = None if admin else db.get_superuser(clean_user)
        if superuser and not superuser.get("is_active", 1):
            superuser = None

        auth_record = admin or superuser
        pwd_valid = False
        if auth_record:
            pwd_valid = await asyncio.to_thread(
                AuthManager.verify_password, password, auth_record["password_hash"], auth_record["salt"]
            )

        if auth_record and pwd_valid:
            is_superuser_login = superuser is not None
            requires_totp = is_superuser_login or bool(auth_record.get("totp_enabled") and auth_record.get("totp_secret"))
            if requires_totp:
                clean_otp = "".join(ch for ch in (totp_code or "").strip() if ch.isdigit())
                if not clean_otp or not AuthManager.verify_totp(auth_record.get("totp_secret", ""), clean_otp):
                    locked_now = web_rate_limiter.record_failure(rate_key)
                    db.log_event("ADMIN_LOGIN_FAIL", None, client_ip, f"Admin/Superuser 2FA TOTP failed or missing for '{clean_user}'")
                    if locked_now:
                        msg = "Too many failed attempts. Temporarily locked out."
                    elif is_superuser_login:
                        msg = "Superuser 2FA Authenticator code required (enter the 6-digit code from your Authenticator app)."
                    else:
                        msg = "2FA Authenticator code required or invalid."
                    return templates.TemplateResponse(
                        request=request,
                        name="login.html",
                        context={"error": msg, "require_totp": True, "submitted_username": clean_user},
                        status_code=429 if locked_now else 200
                    )
                replay_scope = f"web_superuser:{auth_record['username']}" if is_superuser_login else f"web_admin:{auth_record['username']}"
                if not db.consume_totp_code(replay_scope, clean_otp):
                    return templates.TemplateResponse(
                        request=request,
                        name="login.html",
                        context={"error": "TOTP code already used. Wait for the next 6-digit code.", "require_totp": True, "submitted_username": clean_user},
                        status_code=200
                    )

            subject_user = auth_record["username"]
            web_rate_limiter.record_success(rate_key)
            token = secrets.token_hex(32)
            db.create_web_session(token, "admin", subject_user, ttl_seconds=43200)
            role_label = "Superuser" if is_superuser_login else "Super Admin"
            db.log_event("ADMIN_LOGIN", None, client_ip, f"{role_label} '{subject_user}' logged in.")
            resp = RedirectResponse(url="/admin", status_code=302)
            set_secure_cookie(resp, "osi_admin_session", token, request)
            return resp

        locked_now = web_rate_limiter.record_failure(rate_key)
        db.log_event("ADMIN_LOGIN_FAIL", None, client_ip, f"Failed admin login for '{clean_user}'")
        err_msg = "Too many failed attempts. Temporarily locked out." if locked_now else "Invalid username or master password."
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": err_msg, "submitted_username": clean_user},
            status_code=429 if locked_now else 200
        )

    @app.get("/logout")
    async def logout_route(request: Request):
        token = request.cookies.get("osi_admin_session")
        if token:
            db.delete_web_session(token)
        resp = RedirectResponse(url="/login", status_code=302)
        resp.delete_cookie("osi_admin_session")
        return resp

    # --- Super Admin Console ---
    @app.get("/admin", response_class=HTMLResponse)
    async def admin_dashboard(request: Request):
        admin_username = get_authenticated_admin_username(request)
        if not admin_username:
            return RedirectResponse(url="/login", status_code=302)

        tenants = db.list_all_tenants()
        logs = db.get_recent_audit_logs(limit=500)
        active_sessions = sftp_server_instance.get_active_sessions()

        total_storage_bytes = 0
        for t in tenants:
            used_b = 0
            try:
                vfs = VFSJail(sftp_server_instance.vault_root, t["id"], t["quota_bytes"])
                used_b = vfs.get_used_storage_bytes()
            except Exception:
                pass
            t["used_bytes"] = used_b
            t["used_mb"] = round(used_b / (1024 * 1024), 2)
            total_storage_bytes += used_b

        total_storage_mb = round(total_storage_bytes / (1024 * 1024), 2)

        # Warn Admin UI if still running hardcoded default master password
        is_default_password = False
        admin_totp_enabled = False
        admin_rec = db.get_admin(admin_username)
        if admin_rec:
            is_default_password = await asyncio.to_thread(
                AuthManager.verify_password, "Admin@123456", admin_rec["password_hash"], admin_rec["salt"]
            )
            admin_totp_enabled = bool(admin_rec.get("totp_enabled"))
        else:
            su_rec = db.get_superuser(admin_username)
            if su_rec:
                admin_totp_enabled = True

        return templates.TemplateResponse(request=request, name="admin.html", context={
            "total_tenants": len(tenants),
            "total_storage_mb": total_storage_mb,
            "sftp_port": sftp_server_instance.sftp_port,
            "tenants": tenants,
            "active_sessions": active_sessions,
            "logs": logs,
            "plans": list_plans(),
            "admin_username": admin_username,
            "is_default_password": is_default_password,
            "admin_totp_enabled": admin_totp_enabled
        })

    @app.post("/admin/api/change-password")
    async def api_change_admin_password(req: ChangeAdminPasswordRequest, request: Request):
        verify_same_origin(request)
        admin_username = get_authenticated_admin_username(request)
        if not admin_username:
            raise HTTPException(status_code=401, detail="Unauthorized")

        if len(req.new_password) < 8:
            return JSONResponse({"success": False, "error": "New password must be at least 8 characters long."})

        admin_rec = db.get_admin(admin_username)
        su_rec = None if admin_rec else db.get_superuser(admin_username)
        auth_rec = admin_rec or su_rec
        if not auth_rec:
            raise HTTPException(status_code=401, detail="Unauthorized")

        current_ok = await asyncio.to_thread(
            AuthManager.verify_password, req.current_password, auth_rec["password_hash"], auth_rec["salt"]
        )
        if not current_ok:
            return JSONResponse({"success": False, "error": "Current master password is incorrect."})

        new_hash, new_salt = await asyncio.to_thread(AuthManager.hash_password, req.new_password)
        if admin_rec:
            db.update_admin_password(admin_username, new_hash, new_salt)
        else:
            db.update_superuser_password(admin_username, new_hash, new_salt)
        db.log_event("ADMIN_PASSWORD_CHANGED", None, get_client_ip(request), f"Console operator '{admin_username}' rotated password.")
        return JSONResponse({"success": True})

    @app.post("/admin/api/invite")
    async def api_create_invite(req: InviteRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        if req.quota_gb < 0:
            return JSONResponse({"success": False, "error": "Quota must be non-negative."})

        existing = db.get_tenant_by_username_or_email(req.email)
        if existing:
            return JSONResponse({"success": False, "error": "A client with this email already exists."})

        plan_tier = normalize_plan_tier(req.plan_tier)
        plan_spec = get_plan_spec(plan_tier)
        max_conns = req.max_connections if req.max_connections is not None else plan_spec["max_connections"]

        token = secrets.token_urlsafe(32)
        quota_bytes = int(req.quota_gb * 1024 * 1024 * 1024)
        expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=48)

        db.create_invitation(
            token,
            req.email,
            quota_bytes,
            expires_at,
            organization_name=req.organization_name,
            plan_tier=plan_tier,
            max_connections=max_conns,
            plan_expires_at=req.plan_expires_at
        )
        db.log_event(
            "INVITE_CREATED",
            None,
            get_client_ip(request),
            f"Pre-registered '{req.email}' (Plan: {plan_tier}, Quota: {req.quota_gb} GB, Org: {req.organization_name or '-'})."
        )

        base_url = str(request.base_url).rstrip("/")
        onboarding_url = f"{base_url}/onboard?token={token}"
        mail_status = await asyncio.to_thread(
            InviteMailer.from_env().send_invitation_email,
            req.email,
            onboarding_url,
            req.organization_name or "OSI Secure SFTP Vault",
            "client",
        )

        return JSONResponse({"success": True, "onboarding_url": onboarding_url, "token": token, "email_sent": mail_status["sent"]})

    @app.post("/admin/api/tenant/toggle")
    async def api_toggle_tenant(req: ToggleTenantRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")

        db.update_tenant_status(req.tenant_id, req.is_active)
        if not req.is_active:
            db.delete_subject_web_sessions("client", req.tenant_id)
            for sess in sftp_server_instance.get_active_sessions():
                if sess.get("tenant_id") == req.tenant_id:
                    sftp_server_instance.kick_session(sess["session_id"])
        status_str = "activated" if req.is_active else "suspended"
        db.log_event("TENANT_STATUS_CHANGE", req.tenant_id, get_client_ip(request), f"Tenant status set to {status_str}.")
        return JSONResponse({"success": True})

    @app.post("/admin/api/tenant/security")
    async def api_update_tenant_security(req: UpdateTenantSecurityRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")

        clean_webhook = (req.webhook_url or "").strip()
        if clean_webhook and not WebhookDispatcher._is_safe_webhook_url(clean_webhook):
            return JSONResponse({"success": False, "error": "Unsafe or invalid webhook URL (blocked link-local / metadata target)."})

        db.update_tenant_security(
            tenant_id=req.tenant_id,
            permissions=req.permissions,
            allowed_ips=req.allowed_ips,
            webhook_url=clean_webhook
        )
        if req.quota_gb is not None and req.quota_gb >= 0:
            quota_bytes = int(req.quota_gb * 1024 * 1024 * 1024)
            db.update_tenant_quota(req.tenant_id, quota_bytes)

        if any(v is not None for v in (req.organization_name, req.plan_tier, req.max_connections, req.plan_expires_at)):
            t_cur = db.get_tenant_by_id(req.tenant_id)
            if t_cur:
                new_quota_b = int(req.quota_gb * 1024 * 1024 * 1024) if (req.quota_gb is not None and req.quota_gb >= 0) else t_cur["quota_bytes"]
                db.update_tenant_plan(
                    tenant_id=req.tenant_id,
                    organization_name=req.organization_name if req.organization_name is not None else (t_cur.get("organization_name") or ""),
                    plan_tier=normalize_plan_tier(req.plan_tier if req.plan_tier is not None else t_cur.get("plan_tier")),
                    quota_bytes=new_quota_b,
                    max_connections=req.max_connections if req.max_connections is not None else int(t_cur.get("max_connections") or 0),
                    plan_expires_at=req.plan_expires_at if req.plan_expires_at is not None else (t_cur.get("plan_expires_at") or ""),
                )

        db.log_event("TENANT_SECURITY_UPDATE", req.tenant_id, get_client_ip(request), "Updated security & plan policy for tenant.")
        return JSONResponse({"success": True})

    @app.post("/admin/api/tenant/quota")
    async def api_update_tenant_quota(req: UpdateTenantQuotaRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        if req.quota_gb < 0:
            return JSONResponse({"success": False, "error": "Quota must be non-negative."})
        quota_bytes = int(req.quota_gb * 1024 * 1024 * 1024)
        db.update_tenant_quota(req.tenant_id, quota_bytes)
        db.log_event("TENANT_QUOTA_UPDATE", req.tenant_id, get_client_ip(request), f"Updated quota to {req.quota_gb} GB.")
        return JSONResponse({"success": True, "quota_bytes": quota_bytes})

    @app.post("/admin/api/tenant/plan")
    async def api_update_tenant_plan(req: UpdateTenantPlanRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        if req.quota_gb < 0:
            return JSONResponse({"success": False, "error": "Quota must be non-negative."})
        tier = normalize_plan_tier(req.plan_tier)
        quota_bytes = int(req.quota_gb * 1024 * 1024 * 1024)
        db.update_tenant_plan(req.tenant_id, req.organization_name, tier, quota_bytes, req.max_connections, req.plan_expires_at)
        db.log_event("TENANT_PLAN_UPDATE", req.tenant_id, get_client_ip(request), f"Updated plan to '{tier}' ({req.quota_gb} GB, max_conns={req.max_connections}).")
        return JSONResponse({"success": True})

    @app.post("/admin/api/tenant/delete")
    async def api_delete_tenant(req: DeleteTenantRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        tenant = db.get_tenant_by_id(req.tenant_id)
        if not tenant:
            return JSONResponse({"success": False, "error": "Tenant not found."})
        for sess in sftp_server_instance.get_active_sessions():
            if sess.get("tenant_id") == req.tenant_id:
                sftp_server_instance.kick_session(sess["session_id"])
        deleted = db.delete_tenant(req.tenant_id)
        if deleted and req.purge_files:
            vfs = VFSJail(sftp_server_instance.vault_root, req.tenant_id, tenant.get("quota_bytes", 0))
            if os.path.exists(vfs.tenant_root):
                shutil.rmtree(vfs.tenant_root, ignore_errors=True)
        db.log_event("TENANT_DELETED", None, get_client_ip(request), f"Removed tenant '{tenant.get('username')}' (purge_files={req.purge_files}).")
        return JSONResponse({"success": deleted})

    @app.post("/admin/api/session/kick")
    async def api_kick_session(req: KickSessionRequest, request: Request):
        verify_same_origin(request)
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        kicked = sftp_server_instance.kick_session(req.session_id)
        if kicked:
            db.log_event("ADMIN_SESSION_KICKED", None, get_client_ip(request), f"Disconnected active SFTP channel '{req.session_id[:12]}...'.")
        return JSONResponse({"success": kicked})

    @app.get("/admin/api/telemetry")
    async def api_admin_telemetry(request: Request):
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        return JSONResponse({
            "success": True,
            "active_sessions": sftp_server_instance.get_active_sessions(),
            "logs": db.get_recent_audit_logs(limit=500),
            "audit_chain": db.verify_audit_chain()
        })

    @app.get("/admin/api/audit-logs/verify")
    async def api_verify_audit_chain(request: Request):
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        return JSONResponse({"success": True, **db.verify_audit_chain()})

    @app.post("/admin/api/mfa/setup")
    async def api_admin_mfa_setup(request: Request):
        verify_same_origin(request)
        admin_username = get_authenticated_admin_username(request)
        if not admin_username:
            raise HTTPException(status_code=401, detail="Unauthorized")
        secret = AuthManager.generate_totp_secret()
        uri = AuthManager.get_totp_uri(secret, f"{admin_username}@osi-admin", issuer_name="OSI Vault Super Admin")
        qr_b64 = AuthManager.generate_totp_qr_base64(uri)
        return JSONResponse({"success": True, "totp_secret": secret, "qr_code_base64": qr_b64})

    @app.post("/admin/api/mfa/enable")
    async def api_admin_mfa_enable(req: AdminMfaVerifyRequest, request: Request):
        verify_same_origin(request)
        admin_username = get_authenticated_admin_username(request)
        if not admin_username:
            raise HTTPException(status_code=401, detail="Unauthorized")
        ok_s, clean_s = AuthManager.validate_totp_secret(req.totp_secret)
        if not ok_s:
            return JSONResponse({"success": False, "error": clean_s})
        if not AuthManager.verify_totp(clean_s, req.totp_code):
            return JSONResponse({"success": False, "error": "Invalid 6-digit TOTP verification code."})
        db.set_admin_totp(admin_username, clean_s, True)
        db.log_event("ADMIN_MFA_ENABLED", None, get_client_ip(request), f"Super Admin '{admin_username}' enabled Console TOTP 2FA.")
        return JSONResponse({"success": True})

    @app.post("/admin/api/mfa/disable")
    async def api_admin_mfa_disable(request: Request):
        verify_same_origin(request)
        admin_username = get_authenticated_admin_username(request)
        if not admin_username:
            raise HTTPException(status_code=401, detail="Unauthorized")
        if not db.get_admin(admin_username) and db.get_superuser(admin_username):
            return JSONResponse({"success": False, "error": "SFTP Superuser accounts enforce mandatory RFC 6238 2FA."})
        db.set_admin_totp(admin_username, "", False)
        db.log_event("ADMIN_MFA_DISABLED", None, get_client_ip(request), f"Super Admin '{admin_username}' disabled Console TOTP 2FA.")
        return JSONResponse({"success": True})

    @app.get("/admin/api/audit-logs/export.csv")
    async def export_audit_logs_csv(request: Request):
        if not is_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")

        logs = db.get_recent_audit_logs(limit=1000)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Log ID", "Action", "Tenant Email", "Username", "Client IP", "Details", "Timestamp"])
        for l in logs:
            writer.writerow([l["id"], l["action"], l.get("email") or "", l.get("username") or "", l["ip_address"] or "", l["details"] or "", l["created_at"]])

        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=osi_audit_logs.csv"}
        )

    # --- Client Onboarding Flow ---
    @app.get("/onboard", response_class=HTMLResponse)
    async def onboard_page(request: Request, token: str):
        invitation = db.get_invitation(token)
        if not invitation:
            return HTMLResponse("<h3 style='color:red;font-family:sans-serif;'>Invalid or expired onboarding invitation.</h3>", status_code=404)

        if invitation.get("is_used"):
            return HTMLResponse("<h3 style='color:orange;font-family:sans-serif;'>This onboarding invitation link has already been used.</h3>", status_code=400)

        if is_invitation_expired(invitation):
            return HTMLResponse("<h3 style='color:red;font-family:sans-serif;'>This onboarding invitation link has expired. Please ask your administrator for a new invite.</h3>", status_code=410)

        totp_secret = AuthManager.generate_totp_secret()
        totp_uri = AuthManager.get_totp_uri(totp_secret, invitation["email"])
        qr_code_base64 = AuthManager.generate_totp_qr_base64(totp_uri)

        return templates.TemplateResponse(request=request, name="onboard.html", context={
            "token": token,
            "email": invitation["email"],
            "totp_secret": totp_secret,
            "qr_code_base64": qr_code_base64
        })

    @app.post("/api/onboard/submit")
    async def api_onboard_submit(req: OnboardSubmitRequest, request: Request):
        client_ip = get_client_ip(request)
        rate_key = f"onboard:{client_ip}"
        is_locked, remaining = web_rate_limiter.is_locked(rate_key)
        if is_locked:
            return JSONResponse({"success": False, "error": f"Too many failed onboarding attempts. Try again in {remaining}s."}, status_code=429)

        invitation = db.get_invitation(req.token)
        if not invitation or invitation.get("is_used"):
            web_rate_limiter.record_failure(rate_key)
            return JSONResponse({"success": False, "error": "Invalid or already used invitation token."})

        if is_invitation_expired(invitation):
            return JSONResponse({"success": False, "error": "Invitation link has expired. Please request a fresh invite."})

        clean_username = req.username.strip()
        if not clean_username:
            return JSONResponse({"success": False, "error": "Username cannot be empty."})

        existing = db.get_tenant_by_username_or_email(clean_username)
        if existing:
            return JSONResponse({"success": False, "error": f"Username '{clean_username}' is already taken. Please choose another."})

        if len(req.password) < 8:
            return JSONResponse({"success": False, "error": "Password must be at least 8 characters long."})

        secret_ok, secret_or_err = AuthManager.validate_totp_secret(req.totp_secret)
        if not secret_ok:
            web_rate_limiter.record_failure(rate_key)
            return JSONResponse({"success": False, "error": f"Invalid MFA setup secret: {secret_or_err}"})
        canonical_secret = secret_or_err

        if not AuthManager.verify_totp(canonical_secret, req.totp_code):
            web_rate_limiter.record_failure(rate_key)
            return JSONResponse({"success": False, "error": "Invalid 6-digit TOTP code. Ensure your phone clock is synchronized."})

        web_rate_limiter.record_success(rate_key)
        p_hash, salt = await asyncio.to_thread(AuthManager.hash_password, req.password)
        tenant_id = str(uuid.uuid4())

        db.create_tenant(
            tenant_id=tenant_id,
            email=invitation["email"],
            username=clean_username,
            password_hash=p_hash,
            salt=salt,
            totp_secret=canonical_secret,
            quota_bytes=invitation["quota_bytes"],
            organization_name=invitation.get("organization_name") or "",
            plan_tier=invitation.get("plan_tier") or "starter",
            max_connections=int(invitation.get("max_connections") or 0),
            plan_expires_at=invitation.get("plan_expires_at") or ""
        )

        db.mark_invitation_used(req.token)
        tenant_vault_dir = os.path.join(sftp_server_instance.vault_root, tenant_id)
        os.makedirs(tenant_vault_dir, exist_ok=True)

        db.log_event("CLIENT_ONBOARDED", tenant_id, get_client_ip(request), f"Client '{clean_username}' ({invitation['email']}) successfully activated vault.")
        return JSONResponse({"success": True, "username": clean_username})

    @app.get("/onboard/success", response_class=HTMLResponse)
    async def onboard_success_page(request: Request, username: str):
        host_ip = request.headers.get("host", "localhost").split(":")[0]
        return templates.TemplateResponse(request=request, name="success.html", context={
            "username": username,
            "sftp_host": host_ip,
            "sftp_port": sftp_server_instance.sftp_port
        })

    # --- Client Self-Service Web Portal ---
    @app.get("/client/login", response_class=HTMLResponse)
    async def client_login_page(request: Request, error: Optional[str] = None):
        if get_authenticated_tenant(request):
            return RedirectResponse(url="/client/portal", status_code=302)
        return templates.TemplateResponse(request=request, name="client_login.html", context={"error": error})

    @app.post("/client/login")
    async def client_login_submit(
        request: Request,
        identifier: str = Form(...),
        password: str = Form(...),
        totp_code: str = Form(""),
        org_slug: str = Form("")
    ):
        client_ip = get_client_ip(request)
        host_org_slug = org_slug or resolve_org_slug_from_host(db, request.headers.get("host", "")) or None
        rate_key = f"client:{client_ip}:{(host_org_slug or '')}:{(identifier or '').strip().lower()}"

        is_locked, remaining = web_rate_limiter.is_locked(rate_key)
        if is_locked:
            db.log_event("CLIENT_BRUTE_FORCE_BLOCKED", None, client_ip, f"Client login locked out ({remaining}s remaining).")
            return templates.TemplateResponse(
                request=request,
                name="client_login.html",
                context={"error": f"Too many failed attempts. Temporarily locked out ({remaining}s remaining)."},
                status_code=429
            )

        tenant = resolve_identity(db, identifier, org_slug_hint=host_org_slug)
        if not tenant or not tenant.get("is_active"):
            web_rate_limiter.record_failure(rate_key)
            db.log_event("CLIENT_LOGIN_FAIL", None, client_ip, f"Login failed for invalid client '{identifier}'")
            return templates.TemplateResponse(request=request, name="client_login.html", context={"error": "Invalid account or inactive."})

        if is_plan_expired(tenant.get("plan_expires_at")):
            db.log_event("PLAN_EXPIRED", tenant["id"], client_ip, "Web login rejected: subscription plan expired.", org_id=tenant.get("org_id"))
            return templates.TemplateResponse(request=request, name="client_login.html", context={"error": "Your organization subscription plan has expired. Contact your administrator."})

        # Check IP Whitelist
        if not check_identity_ip_allowed(tenant, client_ip):
            db.log_event("IP_BLOCKED", tenant["id"], client_ip, "Web portal access blocked by IP whitelist.", org_id=tenant.get("org_id"))
            return templates.TemplateResponse(request=request, name="client_login.html", context={"error": "Access denied: Your IP is not whitelisted for this account."})

        # Check Password off-loop
        pwd_ok = await asyncio.to_thread(
            AuthManager.verify_password, password, tenant["password_hash"], tenant["salt"]
        )
        if not pwd_ok:
            locked_now = web_rate_limiter.record_failure(rate_key)
            db.log_event("CLIENT_LOGIN_FAIL", tenant["id"], client_ip, "Invalid password attempt.", org_id=tenant.get("org_id"))
            msg = "Too many failed attempts. Temporarily locked out." if locked_now else "Invalid username or password."
            return templates.TemplateResponse(
                request=request,
                name="client_login.html",
                context={"error": msg},
                status_code=429 if locked_now else 200
            )

        # Check TOTP + Replay Guard
        if tenant.get("totp_enabled") and tenant.get("totp_secret"):
            if not AuthManager.verify_totp(tenant["totp_secret"], totp_code):
                locked_now = web_rate_limiter.record_failure(rate_key)
                db.log_event("CLIENT_LOGIN_FAIL", tenant["id"], client_ip, "Invalid TOTP verification code.", org_id=tenant.get("org_id"))
                msg = "Too many failed attempts. Temporarily locked out." if locked_now else "Invalid 6-digit TOTP code."
                return templates.TemplateResponse(
                    request=request,
                    name="client_login.html",
                    context={"error": msg},
                    status_code=429 if locked_now else 200
                )
            if not db.consume_totp_code(f"web_client:{tenant['id']}", totp_code):
                db.log_event("CLIENT_TOTP_REPLAY", tenant["id"], client_ip, "Blocked replayed TOTP verification code.", org_id=tenant.get("org_id"))
                return templates.TemplateResponse(
                    request=request,
                    name="client_login.html",
                    context={"error": "TOTP code already used. Wait for the next 6-digit code."}
                )

        web_rate_limiter.record_success(rate_key)
        token = secrets.token_hex(32)
        sess_subject = f"org:{tenant['id']}" if tenant.get("mode") == "org_user" else tenant["id"]
        db.create_web_session(token, "client", sess_subject, ttl_seconds=43200)
        db.log_event("CLIENT_LOGIN_SUCCESS", tenant["id"], client_ip, "Client signed into Web Portal.", org_id=tenant.get("org_id"))

        resp = RedirectResponse(url="/client/portal", status_code=302)
        set_secure_cookie(resp, "osi_client_session", token, request)
        return resp

    @app.get("/client/logout")
    async def client_logout_route(request: Request):
        token = request.cookies.get("osi_client_session")
        if token:
            db.delete_web_session(token)
        resp = RedirectResponse(url="/client/login", status_code=302)
        resp.delete_cookie("osi_client_session")
        return resp

    @app.get("/client/portal", response_class=HTMLResponse)
    async def client_portal_dashboard(request: Request):
        tenant = get_authenticated_tenant(request)
        if not tenant:
            return RedirectResponse(url="/client/login", status_code=302)

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        home_dir = tenant.get("home_dir", "/")
        vfs = VFSJail(
            sftp_server_instance.vault_root,
            scope_id,
            tenant["quota_bytes"],
            home_dir=home_dir,
            usage_fn=make_identity_usage_fn(db, tenant),
        )
        used_bytes = vfs.get_used_storage_bytes()
        used_mb = round(used_bytes / (1024 * 1024), 2)
        quota_gb = round(tenant["quota_bytes"] / (1024 * 1024 * 1024), 1)
        used_pct = round((used_bytes / tenant["quota_bytes"]) * 100, 1) if tenant["quota_bytes"] > 0 else 0

        if tenant.get("mode") == "org_user":
            files_map = list_identity_files_metadata(db, tenant)
            files = [
                {"virtual_path": vp, **meta}
                for vp, meta in files_map.items()
                if evaluate_folder_permission(db, tenant, posixpath.dirname(vp) or "/", "list")
            ]
        else:
            files = db.list_files_metadata(tenant["id"])
        raw_folders = list_tenant_folders(sftp_server_instance.vault_root, scope_id, home_dir=home_dir)
        folders = [
            fld for fld in raw_folders
            if fld == "/" or evaluate_folder_permission(db, tenant, fld, "list")
        ]
        ssh_keys = list_identity_ssh_keys(db, tenant)
        host_ip = request.headers.get("host", "localhost").split(":")[0]

        return templates.TemplateResponse(request=request, name="client_portal.html", context={
            "tenant": tenant,
            "used_mb": used_mb,
            "quota_gb": quota_gb,
            "used_pct": used_pct,
            "files": files,
            "folders": folders,
            "ssh_keys": ssh_keys,
            "sftp_host": host_ip,
            "sftp_port": sftp_server_instance.sftp_port
        })

    # --- Client File Operations via Web ---
    @app.post("/client/api/mkdir")
    async def client_web_mkdir(req: MkdirRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(req.folder_path)
        if vpath == "/":
            return JSONResponse({"success": False, "error": "Invalid directory name."})
        if not evaluate_folder_permission(db, tenant, vpath, "mkdir"):
            return JSONResponse({"success": False, "error": "Directory creation permission is disabled for this folder/account."})

        physical_dir = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        physical_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        if os.path.exists(physical_enc) and os.path.isfile(physical_enc):
            return JSONResponse({"success": False, "error": "A file with this name already exists."})

        os.makedirs(physical_dir, exist_ok=True)
        db.log_event("DIR_CREATE_WEB", tenant["id"], get_client_ip(request), f"Created folder '{to_org_vpath(tenant, vpath)}' via Web Portal", org_id=tenant.get("org_id"))
        return JSONResponse({"success": True, "folder_path": vpath})

    @app.post("/client/api/upload")
    async def client_web_upload(request: Request, file: UploadFile = File(...), folder: str = Form("/")):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(
            sftp_server_instance.vault_root,
            scope_id,
            tenant["quota_bytes"],
            home_dir=tenant.get("home_dir", "/"),
            usage_fn=make_identity_usage_fn(db, tenant),
            existing_size_fn=make_identity_existing_size_fn(db, tenant),
        )
        safe_folder = vfs.sanitize_virtual_path(folder or "/")
        folder_physical = vfs.resolve_physical_path(safe_folder, is_encrypted_file=False)
        if safe_folder != "/" and not os.path.isdir(folder_physical):
            if os.path.exists(folder_physical) or os.path.exists(vfs.resolve_physical_path(safe_folder, is_encrypted_file=True)):
                return JSONResponse({"success": False, "error": "Target folder path conflicts with an existing file."})
            if not evaluate_folder_permission(db, tenant, safe_folder, "mkdir"):
                return JSONResponse({"success": False, "error": "Directory creation permission is disabled for this folder/account."})

        safe_name = os.path.basename((file.filename or "uploaded_file").replace("\x00", ""))
        if not safe_name:
            safe_name = "uploaded_file"
        vpath = vfs.sanitize_virtual_path(posixpath.join(safe_folder, safe_name))
        if not evaluate_folder_permission(db, tenant, vpath, "write"):
            return JSONResponse({"success": False, "error": "Upload permission is disabled for this folder/account."})

        # Pre-compute available remaining quota so oversized streams abort early without filling /tmp
        max_allowed = None
        if vfs.quota_bytes > 0:
            used_now = vfs.get_used_storage_bytes()
            existing_now = vfs.get_existing_file_disk_bytes(vpath)
            max_allowed = max(0, vfs.quota_bytes - max(0, used_now - existing_now))

        # Stream incoming upload into memory-bounded SpooledTemporaryFile (spills > 16 MB)
        spool = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024, mode="w+b")
        total_size = 0
        try:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_size += len(chunk)
                if max_allowed is not None and total_size > max_allowed:
                    return JSONResponse({"success": False, "error": "Storage quota exceeded for your account."})
                spool.write(chunk)

            if not vfs.check_quota(total_size, overwrite_vpath=vpath):
                return JSONResponse({"success": False, "error": "Storage quota exceeded for your account."})

            physical_path = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
            os.makedirs(os.path.dirname(physical_path), exist_ok=True)

            file_size, sha256 = await asyncio.to_thread(
                crypto.encrypt_file_stream, spool, physical_path, scope_id, total_size
            )
        finally:
            try:
                spool.close()
            except Exception:
                pass

        client_ip = get_client_ip(request)
        save_identity_file_metadata(db, tenant, vpath, file_size, sha256)
        org_vpath = to_org_vpath(tenant, vpath)
        db.log_event("FILE_UPLOAD_WEB", tenant["id"], client_ip, f"Uploaded '{org_vpath}' via Web Portal ({file_size} bytes)", org_id=tenant.get("org_id"))

        if tenant.get("org_id"):
            await asyncio.to_thread(
                AutomationEngine.run_upload_automations_sync,
                db, crypto, sftp_server_instance.vault_root,
                tenant["org_id"], org_vpath, file_size, sha256, client_ip
            )

        if tenant.get("webhook_url"):
            await WebhookDispatcher.dispatch(
                webhook_url=tenant["webhook_url"],
                event_name="FILE_UPLOADED",
                tenant_info=tenant,
                file_info={"virtual_path": vpath, "size_bytes": file_size, "sha256": sha256},
                client_ip=client_ip
            )

        return JSONResponse({"success": True, "virtual_path": vpath, "size": file_size})

    @app.get("/client/api/download")
    async def client_web_download(request: Request, path: str):
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(path)
        if not evaluate_folder_permission(db, tenant, vpath, "read"):
            raise HTTPException(status_code=403, detail="Download permission disabled for this folder/account.")
        target = await asyncio.to_thread(_resolve_target_file, vfs, vpath)
        if not target:
            raise HTTPException(status_code=404, detail="File not found in vault.")

        # Validate header & open seekable stream reader upfront before streaming response
        client_ip = get_client_ip(request)
        try:
            reader = await asyncio.to_thread(crypto.open_decrypted_reader, target, scope_id)
        except Exception as e:
            db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Cryptographic verification failed downloading '{vpath}': {type(e).__name__}", org_id=tenant.get("org_id"))
            raise HTTPException(status_code=422, detail="Cryptographic integrity verification failed: file may be corrupted or tampered.")

        db.log_event("FILE_DOWNLOAD_WEB", tenant["id"], client_ip, f"Downloaded '{to_org_vpath(tenant, vpath)}' via Web Portal", org_id=tenant.get("org_id"))

        if tenant.get("webhook_url"):
            await WebhookDispatcher.dispatch(
                webhook_url=tenant["webhook_url"],
                event_name="FILE_DOWNLOADED",
                tenant_info=tenant,
                file_info={"virtual_path": vpath, "size_bytes": reader.total_size},
                client_ip=client_ip
            )

        total_plain_size = reader.total_size

        def stream_chunks():
            try:
                while True:
                    chunk = reader.read(1024 * 1024)
                    if not chunk:
                        break
                    yield chunk
            except Exception as exc:
                db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Mid-stream integrity failure downloading '{vpath}': {type(exc).__name__}")
                raise
            finally:
                reader.close()

        filename = os.path.basename(vpath)
        return StreamingResponse(
            stream_chunks(),
            media_type="application/octet-stream",
            headers={
                "Content-Length": str(total_plain_size),
                "Content-Disposition": encode_content_disposition("attachment", filename),
                "X-Content-Type-Options": "nosniff"
            }
        )

    @app.get("/client/api/preview")
    async def client_web_preview(request: Request, path: str, raw: bool = False):
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(path)
        if not evaluate_folder_permission(db, tenant, vpath, "read"):
            raise HTTPException(status_code=403, detail="Preview permission disabled for this folder/account.")
        physical_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        physical_raw = vfs.resolve_physical_path(vpath, is_encrypted_file=False)

        target = physical_enc if (os.path.exists(physical_enc) and os.path.isfile(physical_enc)) else \
                 (physical_raw if (os.path.exists(physical_raw) and os.path.isfile(physical_raw)) else None)
        if not target:
            raise HTTPException(status_code=404, detail="File not found in vault.")

        filename = os.path.basename(vpath)
        guessed_mime, _ = mimetypes.guess_type(filename)
        mime_type = guessed_mime or "application/octet-stream"
        ext = os.path.splitext(filename)[1].lower()

        img_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff"}
        pdf_exts = {".pdf"}
        text_exts = {
            ".txt", ".md", ".markdown", ".json", ".csv", ".tsv", ".log", ".yaml", ".yml", ".xml",
            ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".jsx", ".tsx", ".py", ".sh",
            ".bash", ".bat", ".cmd", ".ps1", ".sql", ".ini", ".conf", ".cfg", ".env",
            ".toml", ".properties", ".dockerfile", ".gitignore", ".env.example", ".lock"
        }
        audio_exts = {".mp3", ".wav", ".ogg", ".m4a", ".aac"}
        video_exts = {".mp4", ".webm", ".mov"}

        if ext in img_exts:
            category = "image"
        elif ext in pdf_exts:
            category = "pdf"
        elif ext in text_exts or (mime_type.startswith("text/") and ext not in {".bin"}):
            category = "text"
        elif ext in audio_exts:
            category = "audio"
        elif ext in video_exts:
            category = "video"
        else:
            category = "binary"

        client_ip = get_client_ip(request)
        is_enc = crypto.is_encrypted_file(target)

        # Raw Stream for inline media / PDF iframe / direct visual render (with Stored XSS Sandbox CSP!)
        if raw:
            try:
                reader = await asyncio.to_thread(crypto.open_decrypted_reader, target, scope_id)
            except Exception as e:
                db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Cryptographic verification failed previewing '{vpath}': {type(e).__name__}", org_id=tenant.get("org_id"))
                raise HTTPException(status_code=422, detail="Cryptographic integrity verification failed.")

            db.log_event("FILE_PREVIEW_RAW", tenant["id"], client_ip, f"Raw preview of '{vpath}' via Web Portal")

            # Block active JS execution in SVG/HTML/XML inline payloads
            safe_mime = mime_type
            if ext in {".html", ".htm", ".xhtml"}:
                safe_mime = "text/plain; charset=utf-8"

            total_sz = reader.total_size
            base_headers = {
                "Content-Disposition": encode_content_disposition("inline", filename),
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Accept-Ranges": "bytes",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'unsafe-inline';"
            }

            range_hdr = (request.headers.get("range") or "").strip()
            if range_hdr.startswith("bytes=") and total_sz > 0:
                try:
                    spec = range_hdr[6:].split(",", 1)[0].strip()
                    start_s, end_s = spec.split("-", 1)
                    if start_s == "":
                        suffix_len = int(end_s)
                        if suffix_len <= 0:
                            raise ValueError("invalid suffix")
                        start_b = max(0, total_sz - suffix_len)
                        end_b = total_sz - 1
                    else:
                        start_b = int(start_s)
                        end_b = int(end_s) if end_s else total_sz - 1
                    if start_b < 0 or end_b < start_b or start_b >= total_sz:
                        reader.close()
                        raise HTTPException(status_code=416, detail="Requested range not satisfiable.", headers={"Content-Range": f"bytes */{total_sz}"})
                    end_b = min(end_b, total_sz - 1)
                    slice_len = (end_b - start_b) + 1
                    reader.seek(start_b)

                    def stream_range():
                        rem = slice_len
                        try:
                            while rem > 0:
                                piece = reader.read(min(1024 * 1024, rem))
                                if not piece:
                                    break
                                rem -= len(piece)
                                yield piece
                        except Exception as exc:
                            db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Mid-stream integrity failure range-previewing '{vpath}': {type(exc).__name__}")
                            raise
                        finally:
                            reader.close()

                    range_headers = dict(base_headers)
                    range_headers["Content-Length"] = str(slice_len)
                    range_headers["Content-Range"] = f"bytes {start_b}-{end_b}/{total_sz}"
                    return StreamingResponse(
                        stream_range(),
                        status_code=206,
                        media_type=safe_mime,
                        headers=range_headers
                    )
                except HTTPException:
                    raise
                except Exception:
                    reader.close()
                    raise HTTPException(status_code=416, detail="Invalid Range header.", headers={"Content-Range": f"bytes */{total_sz}"})

            def stream_raw():
                try:
                    while True:
                        chunk = reader.read(1024 * 1024)
                        if not chunk:
                            break
                        yield chunk
                except Exception as exc:
                    db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Mid-stream integrity failure previewing '{vpath}': {type(exc).__name__}")
                    raise
                finally:
                    reader.close()

            full_headers = dict(base_headers)
            full_headers["Content-Length"] = str(total_sz)
            return StreamingResponse(
                stream_raw(),
                media_type=safe_mime,
                headers=full_headers
            )

        # JSON Metadata & Optional Text Snippet (Memory-bounded!)
        disk_size = os.path.getsize(target)
        meta_row = get_identity_file_metadata(db, tenant, vpath)

        text_content = None
        if category == "text":
            try:
                def _read_text_bounded():
                    r = crypto.open_decrypted_reader(target, scope_id)
                    try:
                        total_sz = r.total_size
                        if total_sz <= 1_572_864:
                            raw_bytes = r.read(total_sz)
                            return total_sz, raw_bytes, hashlib.sha256(raw_bytes).hexdigest()
                        return total_sz, None, (meta_row["sha256_hash"] if meta_row else "")
                    finally:
                        r.close()

                file_size, raw_bytes, sha256 = await asyncio.to_thread(_read_text_bounded)
            except Exception as e:
                db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Cryptographic verification failed inspecting '{vpath}': {type(e).__name__}", org_id=tenant.get("org_id"))
                raise HTTPException(status_code=422, detail="Cryptographic integrity verification failed.")

            if raw_bytes is not None:
                try:
                    text_content = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    text_content = raw_bytes.decode("latin-1", errors="replace")
        else:
            # For binary/media/PDF, avoid decrypting full multi-GB file just for metadata card
            if meta_row:
                file_size = meta_row["file_size_bytes"]
                sha256 = meta_row["sha256_hash"]
            else:
                try:
                    def _inspect_non_text():
                        r = crypto.open_decrypted_reader(target, scope_id)
                        h = hashlib.sha256()
                        try:
                            while True:
                                c = r.read(1024 * 1024)
                                if not c:
                                    break
                                h.update(c)
                            return r.total_size, h.hexdigest()
                        finally:
                            r.close()
                    file_size, sha256 = await asyncio.to_thread(_inspect_non_text)
                except Exception as e:
                    db.log_event("TAMPER_DETECTED", tenant["id"], client_ip, f"Cryptographic verification failed inspecting '{vpath}': {type(e).__name__}", org_id=tenant.get("org_id"))
                    raise HTTPException(status_code=422, detail="Cryptographic integrity verification failed.")

        res_payload = {
            "success": True,
            "filename": filename,
            "virtual_path": vpath,
            "file_size": file_size,
            "disk_size": disk_size,
            "sha256": sha256,
            "mime_type": mime_type,
            "category": category,
            "extension": ext,
            "is_encrypted_at_rest": is_enc,
            "cipher_suite": "AES-256-GCM AEAD (Hardware Accelerated 256-bit)",
            "download_url": f"/client/api/download?path={urllib.parse.quote(vpath)}",
            "raw_url": f"/client/api/preview?path={urllib.parse.quote(vpath)}&raw=true"
        }

        if category == "text":
            if text_content is not None:
                res_payload["content"] = text_content
                res_payload["lines_count"] = len(text_content.splitlines())
                res_payload["char_count"] = len(text_content)
            else:
                res_payload["content_truncated"] = True
                res_payload["message"] = f"File is {round(file_size/(1024*1024), 2)} MB. Direct inline rendering capped at 1.5 MB for high performance. Download to view full file."

        db.log_event("FILE_PREVIEW_INSPECT", tenant["id"], client_ip, f"Inspected file '{vpath}' via Web Portal")
        return JSONResponse(res_payload)

    @app.post("/client/api/delete")
    async def client_web_delete(req: DeleteFileRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(req.virtual_path)
        if not evaluate_folder_permission(db, tenant, vpath, "delete"):
            return JSONResponse({"success": False, "error": "Delete permission disabled for this folder/account."})
        deleted = await asyncio.to_thread(delete_vault_target, vfs, getattr(crypto, "storage_sync", None), vpath)

        if deleted:
            client_ip = get_client_ip(request)
            delete_identity_file_metadata(db, tenant, vpath)
            db.log_event("FILE_DELETE_WEB", tenant["id"], client_ip, f"Deleted '{to_org_vpath(tenant, vpath)}' via Web Portal", org_id=tenant.get("org_id"))
            if tenant.get("webhook_url"):
                await WebhookDispatcher.dispatch(
                    webhook_url=tenant["webhook_url"],
                    event_name="FILE_DELETED",
                    tenant_info=tenant,
                    file_info={"virtual_path": vpath},
                    client_ip=client_ip
                )
            return JSONResponse({"success": True})
        return JSONResponse({"success": False, "error": "File not found."})

    @app.post("/client/api/rename")
    async def client_web_rename(req: RenameFileRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        v_old = vfs.sanitize_virtual_path(req.old_path)
        v_new = vfs.sanitize_virtual_path(req.new_path)
        if not evaluate_folder_permission(db, tenant, v_old, "rename") or not evaluate_folder_permission(db, tenant, v_new, "write"):
            return JSONResponse({"success": False, "error": "Rename permission is disabled for this folder/account."})
        if v_old == "/" or v_new == "/":
            return JSONResponse({"success": False, "error": "Invalid path."})
        if v_old == v_new:
            return JSONResponse({"success": True, "virtual_path": v_new})

        src = _resolve_target_file(vfs, v_old)
        if not src:
            return JSONResponse({"success": False, "error": "Source file not found."})

        is_enc = src.endswith(".osi")
        dst = vfs.resolve_physical_path(v_new, is_encrypted_file=is_enc)
        dst_dir_conflict = vfs.resolve_physical_path(v_new, is_encrypted_file=False)
        if os.path.exists(dst_dir_conflict) and os.path.isdir(dst_dir_conflict):
            return JSONResponse({"success": False, "error": "Destination conflicts with an existing folder."})
        dst_alt = vfs.resolve_physical_path(v_new, is_encrypted_file=not is_enc)
        if os.path.exists(dst) or os.path.exists(dst_alt):
            return JSONResponse({"success": False, "error": f"A file already exists at '{v_new}'."})

        parent_dst = os.path.dirname(dst)
        if not os.path.isdir(parent_dst):
            if not evaluate_folder_permission(db, tenant, posixpath.dirname(v_new), "mkdir"):
                return JSONResponse({"success": False, "error": "Target parent folder does not exist and directory creation is disabled."})
            os.makedirs(parent_dst, exist_ok=True)

        os.replace(src, dst)
        sync = getattr(crypto, "storage_sync", None)
        if sync and sync.enabled:
            await asyncio.to_thread(sync.rename_path, src, dst, scope_id)
        meta = get_identity_file_metadata(db, tenant, v_old)
        if meta:
            delete_identity_file_metadata(db, tenant, v_old)
            save_identity_file_metadata(db, tenant, v_new, meta["file_size_bytes"], meta["sha256_hash"])
        db.log_event("FILE_RENAME_WEB", tenant["id"], get_client_ip(request), f"Renamed '{to_org_vpath(tenant, v_old)}' to '{to_org_vpath(tenant, v_new)}' via Web Portal", org_id=tenant.get("org_id"))
        return JSONResponse({"success": True, "virtual_path": v_new})

    @app.post("/client/api/rmdir")
    async def client_web_rmdir(req: MkdirRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(req.folder_path)
        if not evaluate_folder_permission(db, tenant, vpath, "delete"):
            return JSONResponse({"success": False, "error": "Delete permission is disabled for this folder/account."})
        if vpath == "/":
            return JSONResponse({"success": False, "error": "Cannot delete root folder."})

        physical_dir = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        if not os.path.isdir(physical_dir):
            return JSONResponse({"success": False, "error": "Folder not found."})

        try:
            os.rmdir(physical_dir)
        except OSError:
            return JSONResponse({"success": False, "error": "Folder is not empty. Delete all files inside first."})

        delete_identity_directory_metadata(db, tenant, vpath)
        db.log_event("DIR_DELETE_WEB", tenant["id"], get_client_ip(request), f"Removed empty folder '{to_org_vpath(tenant, vpath)}' via Web Portal", org_id=tenant.get("org_id"))
        return JSONResponse({"success": True})

    # --- Client SSH Public Key Self-Management ---
    @app.post("/client/api/keys/add")
    async def client_add_key(req: AddKeyRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        try:
            _, fingerprint = AuthManager.parse_and_validate_public_key(req.public_key)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})

        if tenant.get("mode") == "org_user" and hasattr(db, "orgs"):
            key_id = db.orgs.add_org_ssh_public_key(tenant["org_id"], tenant["id"], req.key_title, req.public_key, fingerprint)
        else:
            key_id = db.add_ssh_public_key(tenant["id"], req.key_title, req.public_key, fingerprint)
        db.log_event("SSH_KEY_ADDED", tenant["id"], get_client_ip(request), f"Added SSH public key '{req.key_title}' ({fingerprint})", org_id=tenant.get("org_id"))
        return JSONResponse({"success": True, "key_id": key_id, "fingerprint": fingerprint})

    @app.post("/client/api/keys/delete")
    async def client_delete_key(req: DeleteKeyRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        if tenant.get("mode") == "org_user" and hasattr(db, "orgs"):
            db.orgs.delete_org_ssh_public_key(req.key_id, tenant["id"])
        else:
            db.delete_ssh_public_key(req.key_id, tenant["id"])
        db.log_event("SSH_KEY_DELETED", tenant["id"], get_client_ip(request), f"Removed SSH key ID {req.key_id}", org_id=tenant.get("org_id"))
        return JSONResponse({"success": True})

    return app
